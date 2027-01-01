"""A small, pure-Python ELF reader: just enough to say what a binary needs.

It reads the ELF header, the program headers and the dynamic segment, and
from those the shared libraries a file needs (``DT_NEEDED``), its own soname
(``DT_SONAME``), its program interpreter (``PT_INTERP``) and the symbol
versions it needs (``DT_VERNEED``, i.e. ``.gnu.version_r``), from which the
highest ``GLIBC_x.y`` and ``GLIBCXX_x.y.z`` follow. 32/64-bit, little and big
endian. Everything is found through program headers, so stripped section
tables do not matter.

The file is untrusted: every offset is bounds-checked, every loop is bounded,
symlinks are never followed and nothing is ever executed.
"""

from __future__ import annotations

import mmap
import os
import stat
import struct
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import BinaryIO

from .. import datafile
from ..model import TransposeError

MAGIC = b"\x7fELF"

# Constants from the System V gABI; they are the file format, not facts about distros.
_PT_LOAD, _PT_DYNAMIC, _PT_INTERP = 1, 2, 3
ET_EXEC, ET_DYN = 2, 3  # the only types the dynamic loader runs (ET_REL: .o, .ko)
_DT_NULL, _DT_NEEDED, _DT_STRTAB, _DT_STRSZ, _DT_SONAME = 0, 1, 5, 10, 14
_DT_VERNEED, _DT_VERNEEDNUM = 0x6FFFFFFE, 0x6FFFFFFF
_PN_XNUM = 0xFFFF
_MAX_VERNEED = 4096  # far above any real binary; stops hostile loops
_MAX_STRING = 4096
# A real dynamic section has a few dozen entries; these stop a hostile one from
# turning 16 bytes of file into a 4 KiB string thousands of times over.
_MAX_DYNAMIC = 65536
_MAX_NEEDED = 4096


class ElfError(TransposeError):
    """The file claims to be ELF but its structure is broken or unsupported."""


@dataclass(frozen=True, slots=True)
class ElfInfo:
    bits: int  # 32 or 64
    little_endian: bool
    machine: int  # raw e_machine
    arch: str  # canonical arch name, "" when unknown
    elf_type: int  # ET_EXEC=2, ET_DYN=3, ...
    interp: str = ""
    soname: str = ""
    needed: tuple[str, ...] = ()
    version_needs: tuple[str, ...] = ()  # every vna_name, e.g. "GLIBC_2.34"
    glibc: str = ""  # highest GLIBC_x.y needed, "" when none
    glibcxx: str = ""  # highest GLIBCXX_x.y.z needed, "" when none

    @property
    def dynamic(self) -> bool:
        return bool(self.interp or self.needed)

    @property
    def loadable(self) -> bool:
        """An executable or shared object: code the host's loader runs."""
        return self.elf_type in (ET_EXEC, ET_DYN)

    @property
    def libc(self) -> str:
        """``"musl"``, ``"glibc"`` or ``""`` (static, or no libc evidence)."""
        markers = _data().libc
        for name in ("musl", "glibc"):
            interp, needed = markers[name]
            if any(s in self.interp for s in interp):
                return name
            if any(n.startswith(needed) for n in self.needed):
                return name
        return "glibc" if self.glibc else ""


@dataclass(frozen=True, slots=True)
class _ElfData:
    """deps/data/elf.json, shape-checked once."""

    machines: dict[str, dict[str, str]]  # e_machine -> "64le" ... -> arch
    libc: dict[str, tuple[tuple[str, ...], tuple[str, ...]]]  # -> (interp_contains, needed_prefix)
    device_dirs: tuple[str, ...]


@cache
def _data() -> _ElfData:
    where = "deps/data/elf.json"
    raw = datafile.load("transpose.deps", "data/elf.json")
    machines = {
        key: datafile.text_map(
            datafile.field(datafile.obj(entry, f"machines.{key}"), "arch", where),
            f"machines.{key}.arch",
        )
        for key, entry in datafile.public(datafile.obj(raw.get("machines"), "machines")).items()
    }
    libc = {}
    for name, entry in datafile.public(datafile.obj(raw.get("libc"), "libc")).items():
        m = datafile.obj(entry, f"libc.{name}")
        libc[name] = (
            tuple(datafile.texts(m.get("interp_contains"), f"libc.{name}.interp_contains")),
            tuple(datafile.texts(m.get("needed_prefix"), f"libc.{name}.needed_prefix")),
        )
    if not {"musl", "glibc"} <= libc.keys():
        raise TransposeError(f"data file: {where} libc needs musl and glibc")
    dirs = datafile.obj(raw.get("device_dirs"), "device_dirs")
    return _ElfData(machines, libc, tuple(datafile.texts(dirs.get("dirs"), "device_dirs.dirs")))


def device_dir(path: str) -> bool:
    """True when ``path`` lies in a firmware directory: ELF there is for a device, not the CPU."""
    return any(path.startswith(d.rstrip("/") + "/") for d in _data().device_dirs)


def machine_arch(machine: int, bits: int, little_endian: bool) -> str:
    arch = _data().machines.get(str(machine))
    if arch is None:
        return ""
    return arch.get(f"{bits}{'le' if little_endian else 'be'}", "")


def version_key(text: str) -> tuple[int, ...]:
    """``"2.34"`` -> ``(2, 34)``; non-numeric parts end the key."""
    out: list[int] = []
    for part in text.split("."):
        if not part.isdigit():
            break
        out.append(int(part))
    return tuple(out)


def highest_version(names: Iterable[str], prefix: str) -> str:
    """Highest ``PREFIX_x.y`` in ``names`` (``GLIBC_PRIVATE`` and the like are skipped)."""
    best = ""
    for name in names:
        if not name.startswith(prefix):
            continue
        ver = name[len(prefix) :]
        if version_key(ver) and (not best or version_key(ver) > version_key(best)):
            best = ver
    return best


def _open_regular(path: Path) -> BinaryIO | None:
    """Open ``path`` for reading only if it is a regular file, else None.

    lstat first so FIFOs and device nodes are never opened (opening a FIFO
    blocks, opening some devices has side effects); O_NOFOLLOW and O_NONBLOCK
    plus an fstat re-check close the race if the path is swapped meanwhile.
    """
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    f = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        f.close()
        return None
    return f


def is_elf(path: Path) -> bool:
    """True when ``path`` is a regular file (not a symlink) starting with the ELF magic."""
    f = _open_regular(path)
    if f is None:
        return False
    with f:
        return f.read(4) == MAGIC


def read_elf(path: Path) -> ElfInfo:
    """Parse the ELF file at ``path`` without following symlinks."""
    f = _open_regular(path)
    if f is None:
        raise ElfError(f"{path}: not a regular file")
    with f:
        if os.fstat(f.fileno()).st_size < len(MAGIC):
            raise ElfError(f"{path}: not an ELF file")
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            try:
                return parse_elf(data)
            except ElfError as e:
                raise ElfError(f"{path}: {e}") from e


def parse_elf(data: bytes | mmap.mmap) -> ElfInfo:
    """Parse an ELF image held in memory (bytes or a read-only mmap)."""
    return _Parser(data).run()


class _Parser:
    def __init__(self, data: bytes | mmap.mmap) -> None:
        self.data = data
        self.size = len(data)
        if self.size < 16 or data[:4] != MAGIC:
            raise ElfError("not an ELF file")
        cls, enc = data[4], data[5]
        if cls not in (1, 2) or enc not in (1, 2):
            raise ElfError(f"bad ELF class/encoding {cls}/{enc}")
        self.bits = 32 if cls == 1 else 64
        self.little = enc == 1
        self.end = "<" if self.little else ">"
        w = "I" if self.bits == 32 else "Q"
        self.ehdr = f"{self.end}HHI{w}{w}{w}IHHHHHH"
        if self.bits == 64:
            self.phdr, self.phdr_fields = f"{self.end}IIQQQQQQ", (0, 2, 3, 5)
            self.dyn = f"{self.end}qQ"
        else:
            self.phdr, self.phdr_fields = f"{self.end}IIIIIIII", (0, 1, 2, 4)
            self.dyn = f"{self.end}iI"

    def unpack(self, fmt: str, off: int) -> tuple[int, ...]:
        need = struct.calcsize(fmt)
        if off < 0 or off + need > self.size:
            raise ElfError(f"truncated at offset {off}")
        return struct.unpack_from(fmt, self.data, off)

    def cstr(self, off: int, limit: int) -> str:
        if off < 0 or off >= min(limit, self.size):
            raise ElfError(f"string offset {off} out of range")
        stop = self.data.find(b"\0", off, min(limit, self.size, off + _MAX_STRING))
        if stop < 0:
            raise ElfError(f"unterminated string at {off}")
        return self.data[off:stop].decode("utf-8", "replace")

    def run(self) -> ElfInfo:
        (e_type, e_machine, _v, _entry, phoff, _shoff, _flags, _ehsize, phentsize, phnum) = (
            self.unpack(self.ehdr, 16)[:10]
        )
        if phnum == _PN_XNUM:
            raise ElfError("extended program header count is not supported")
        if phnum and phentsize < struct.calcsize(self.phdr):
            raise ElfError(f"program header entry size {phentsize} too small")
        loads: list[tuple[int, int, int]] = []  # (vaddr, offset, filesz)
        interp, dynamic = "", None
        t, o, va, fs = self.phdr_fields
        for i in range(phnum):
            ph = self.unpack(self.phdr, phoff + i * phentsize)
            p_type, p_offset, p_vaddr, p_filesz = ph[t], ph[o], ph[va], ph[fs]
            if p_type == _PT_LOAD:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == _PT_INTERP:
                interp = self.cstr(p_offset, p_offset + p_filesz)
            elif p_type == _PT_DYNAMIC:
                dynamic = (p_offset, p_filesz)
        base = ElfInfo(
            bits=self.bits,
            little_endian=self.little,
            machine=e_machine,
            arch=machine_arch(e_machine, self.bits, self.little),
            elf_type=e_type,
            interp=interp,
        )
        if dynamic is None:
            return base
        return self.read_dynamic(base, dynamic, loads)

    def to_offset(self, vaddr: int, loads: list[tuple[int, int, int]]) -> int:
        for start, off, filesz in loads:
            if start <= vaddr < start + filesz:
                return off + (vaddr - start)
        raise ElfError(f"address {vaddr:#x} is not in any loaded segment")

    def read_dynamic(
        self, base: ElfInfo, dynamic: tuple[int, int], loads: list[tuple[int, int, int]]
    ) -> ElfInfo:
        off, filesz = dynamic
        step = struct.calcsize(self.dyn)
        needed_at: list[int] = []
        tags: dict[int, int] = {}
        if filesz // step > _MAX_DYNAMIC:
            raise ElfError(f"dynamic section has more than {_MAX_DYNAMIC} entries")
        for i in range(filesz // step):
            tag, val = self.unpack(self.dyn, off + i * step)
            if tag == _DT_NULL:
                break
            if tag == _DT_NEEDED:
                needed_at.append(val)
                if len(needed_at) > _MAX_NEEDED:
                    raise ElfError(f"more than {_MAX_NEEDED} DT_NEEDED entries")
            elif tag in (_DT_STRTAB, _DT_STRSZ, _DT_SONAME, _DT_VERNEED, _DT_VERNEEDNUM):
                tags.setdefault(tag, val)
        if _DT_STRTAB not in tags:
            if needed_at or _DT_SONAME in tags:
                raise ElfError("dynamic section has names but no string table")
            return base
        strtab = self.to_offset(tags[_DT_STRTAB], loads)
        strend = strtab + tags.get(_DT_STRSZ, self.size - strtab)
        # the same offset twice is the same name: decode each one once
        needed = tuple(
            dict.fromkeys(self.cstr(strtab + v, strend) for v in dict.fromkeys(needed_at))
        )
        soname = self.cstr(strtab + tags[_DT_SONAME], strend) if _DT_SONAME in tags else ""
        versions: tuple[str, ...] = ()
        if _DT_VERNEED in tags:
            count = tags.get(_DT_VERNEEDNUM, _MAX_VERNEED)
            vn_off = self.to_offset(tags[_DT_VERNEED], loads)
            versions = self.read_verneed(vn_off, count, strtab, strend)
        return ElfInfo(
            bits=base.bits,
            little_endian=base.little_endian,
            machine=base.machine,
            arch=base.arch,
            elf_type=base.elf_type,
            interp=base.interp,
            soname=soname,
            needed=needed,
            version_needs=versions,
            glibc=highest_version(versions, "GLIBC_"),
            glibcxx=highest_version(versions, "GLIBCXX_"),
        )

    def read_verneed(self, off: int, count: int, strtab: int, strend: int) -> tuple[str, ...]:
        names: list[str] = []
        fmt_need, fmt_aux = f"{self.end}HHIII", f"{self.end}IHHII"
        seen = 0
        for _ in range(min(count, _MAX_VERNEED)):
            _ver, cnt, _file, aux, nxt = self.unpack(fmt_need, off)
            a = off + aux
            for _j in range(cnt):
                seen += 1
                if seen > _MAX_VERNEED:
                    raise ElfError("too many version entries")
                _hash, _flags, _other, name, anext = self.unpack(fmt_aux, a)
                names.append(self.cstr(strtab + name, strend))
                if anext == 0:
                    break
                a += anext
            if nxt == 0:
                break
            off += nxt
        return tuple(dict.fromkeys(names))
