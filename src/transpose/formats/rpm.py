"""RPM packages (Fedora, RHEL and rebuilds, openSUSE, Mageia ...).

Read: pure Python. The file layout is lead (96 bytes), signature header
(padded to 8 bytes), main header, payload; see rpm's ``docs/manual/format_v4.md``,
``format_v6.md``, ``format_header.md`` and ``format_lead.md``. The payload is a
cpio archive, either SVR4 "newc" (``070701``) or rpm's stripped variant
(``07070X`` + an 8-hex-digit index into the header file list; always used by
v6 packages and by v4 packages with files over 4 GiB). It may be gzip, bzip2,
xz/lzma, zstd compressed or plain. File metadata (modes, owners, link targets,
%config flags) is taken from the header, which is what rpm itself trusts;
every payload member must be listed there and goes through transpose.safety.

Write: a spec file is generated and built with ``rpmbuild -bb`` in a private
``_topdir`` (and private ``HOME``, so ``~/rpmbuild`` and ``~/.rpmmacros`` are
never touched). Every value placed into the spec is escaped: rpmbuild expands
``%`` macros (including ``%(shell)``) everywhere, so package text must never
reach it unescaped. Nothing from the package is executed by the build.

Tag numbers and flag bits are rpm's public ABI: ``include/rpm/rpmtag.h``,
``rpmds.h`` (RPMSENSE_*) and ``rpmfiles.h`` (RPMFILE_*), listed in
``docs/manual/tags.md``. The values used here were checked against
``rpm -qp --qf`` output on the fixtures in ``tests/fixtures/rpm``.
"""

from __future__ import annotations

import bz2
import fnmatch
import gzip
import lzma
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import IO, cast

from .. import datafile, distros, safety
from ..model import (
    Dependency,
    FileEntry,
    FileKind,
    Format,
    MissingToolError,
    Package,
    Relation,
    Scriptlets,
    TransposeError,
    UnsafePackageError,
)
from ._tar import ZSTD_MAGIC, zstd_open
from .base import WriteOptions
from .deb import dpkg_phases

# ── format constants ─────────────────────────────────────────────────────────

LEAD_MAGIC = b"\xed\xab\xee\xdb"
LEAD_SIZE = 96
HEADER_MAGIC = b"\x8e\xad\xe8\x01"
# rpm lib/header.c refuses headers beyond these (hdrchkTags / hdrchkData).
MAX_TAGS = 0xFFFF
MAX_DATA = 0x0FFFFFFF

T_CHAR, T_INT8, T_INT16, T_INT32, T_INT64 = 1, 2, 3, 4, 5
T_STRING, T_BIN, T_STRING_ARRAY, T_I18NSTRING = 6, 7, 8, 9
_INT_FMT = {T_CHAR: "B", T_INT8: "B", T_INT16: "H", T_INT32: "I", T_INT64: "Q"}

TAG_NAME, TAG_VERSION, TAG_RELEASE, TAG_EPOCH = 1000, 1001, 1002, 1003
TAG_SUMMARY, TAG_DESCRIPTION = 1004, 1005
TAG_VENDOR, TAG_LICENSE, TAG_PACKAGER, TAG_GROUP = 1011, 1014, 1015, 1016
TAG_URL, TAG_ARCH = 1020, 1022
TAG_PREIN, TAG_POSTIN, TAG_PREUN, TAG_POSTUN = 1023, 1024, 1025, 1026
TAG_OLDFILENAMES = 1027
TAG_FILESIZES, TAG_FILEMODES, TAG_FILEMTIMES = 1028, 1030, 1034
TAG_FILELINKTOS, TAG_FILEFLAGS = 1036, 1037
TAG_FILEUSERNAME, TAG_FILEGROUPNAME = 1039, 1040
TAG_SOURCERPM = 1044
TAG_PROVIDENAME, TAG_REQUIREFLAGS, TAG_REQUIRENAME, TAG_REQUIREVERSION = 1047, 1048, 1049, 1050
TAG_CONFLICTFLAGS, TAG_CONFLICTNAME, TAG_CONFLICTVERSION = 1053, 1054, 1055
TAG_TRIGGERSCRIPTS = 1065
TAG_VERIFYSCRIPT = 1079
TAG_PREINPROG, TAG_POSTINPROG, TAG_PREUNPROG, TAG_POSTUNPROG = 1085, 1086, 1087, 1088
TAG_OBSOLETENAME = 1090
TAG_FILEDEVICES, TAG_FILEINODES = 1095, 1096
TAG_PROVIDEFLAGS, TAG_PROVIDEVERSION = 1112, 1113
TAG_OBSOLETEFLAGS, TAG_OBSOLETEVERSION = 1114, 1115
TAG_DIRINDEXES, TAG_BASENAMES, TAG_DIRNAMES = 1116, 1117, 1118
TAG_PRETRANS, TAG_POSTTRANS = 1151, 1152
TAG_LONGFILESIZES = 5008
TAG_FILECAPS = 5010
TAG_PREINFLAGS, TAG_POSTINFLAGS, TAG_PREUNFLAGS, TAG_POSTUNFLAGS = 5020, 5021, 5022, 5023
TAG_RECOMMENDNAME, TAG_RECOMMENDVERSION, TAG_RECOMMENDFLAGS = 5046, 5047, 5048
TAG_SUGGESTNAME, TAG_SUGGESTVERSION, TAG_SUGGESTFLAGS = 5049, 5050, 5051
TAG_SUPPLEMENTNAME, TAG_ENHANCENAME = 5052, 5055
TAG_FILETRIGGERSCRIPTS, TAG_TRANSFILETRIGGERSCRIPTS = 5066, 5076
TAG_PREUNTRANS, TAG_POSTUNTRANS = 5103, 5104

# RPMSENSE_* (rpmds.h)
SENSE_LESS, SENSE_GREATER, SENSE_EQUAL = 1 << 1, 1 << 2, 1 << 3
# RPMFILE_* (rpmfiles.h)
FILE_CONFIG, FILE_NOREPLACE, FILE_GHOST = 1 << 0, 1 << 4, 1 << 6
# RPMSCRIPT_FLAG_EXPAND / _QFORMAT (rpmscript.h): body is rewritten by rpm at run time
SCRIPT_FLAG_EXPAND, SCRIPT_FLAG_QFORMAT = 1 << 0, 1 << 1

_OPS = {
    SENSE_LESS: "<",
    SENSE_LESS | SENSE_EQUAL: "<=",
    SENSE_EQUAL: "=",
    SENSE_GREATER | SENSE_EQUAL: ">=",
    SENSE_GREATER: ">",
}

# (relation, name tag, version tag, flags tag)
_RELATION_TAGS = (
    (Relation.DEPENDS, TAG_REQUIRENAME, TAG_REQUIREVERSION, TAG_REQUIREFLAGS),
    (Relation.RECOMMENDS, TAG_RECOMMENDNAME, TAG_RECOMMENDVERSION, TAG_RECOMMENDFLAGS),
    (Relation.SUGGESTS, TAG_SUGGESTNAME, TAG_SUGGESTVERSION, TAG_SUGGESTFLAGS),
    (Relation.PROVIDES, TAG_PROVIDENAME, TAG_PROVIDEVERSION, TAG_PROVIDEFLAGS),
    (Relation.CONFLICTS, TAG_CONFLICTNAME, TAG_CONFLICTVERSION, TAG_CONFLICTFLAGS),
    (Relation.REPLACES, TAG_OBSOLETENAME, TAG_OBSOLETEVERSION, TAG_OBSOLETEFLAGS),
)

# (model slot, spec section, body tag, prog tag, flags tag)
_SCRIPT_TAGS = (
    ("pre_install", "%pre", TAG_PREIN, TAG_PREINPROG, TAG_PREINFLAGS),
    ("post_install", "%post", TAG_POSTIN, TAG_POSTINPROG, TAG_POSTINFLAGS),
    ("pre_remove", "%preun", TAG_PREUN, TAG_PREUNPROG, TAG_PREUNFLAGS),
    ("post_remove", "%postun", TAG_POSTUN, TAG_POSTUNPROG, TAG_POSTUNFLAGS),
)

# rpm scripts with no slot in the neutral model; reported when dropped
_UNMAPPED_SCRIPTS = (
    (TAG_PRETRANS, "%pretrans"),
    (TAG_POSTTRANS, "%posttrans"),
    (TAG_PREUNTRANS, "%preuntrans"),
    (TAG_POSTUNTRANS, "%postuntrans"),
    (TAG_VERIFYSCRIPT, "%verifyscript"),
    (TAG_TRIGGERSCRIPTS, "triggers"),
    (TAG_FILETRIGGERSCRIPTS, "file triggers"),
    (TAG_TRANSFILETRIGGERSCRIPTS, "transaction file triggers"),
)

CPIO_NEWC = (b"070701", b"070702")
CPIO_STRIPPED = b"07070X"
CPIO_TRAILER = "TRAILER!!!"
MAX_CPIO_NAME = 65536
SH = "/bin/sh"
LUA = "<lua>"

# ── header parsing ───────────────────────────────────────────────────────────


@dataclass(slots=True)
class _Header:
    """One rpm header (signature or main): an index of tags over a data blob."""

    index: dict[int, tuple[int, int, int]]  # tag -> (type, offset, count)
    data: bytes

    def has(self, tag: int) -> bool:
        return tag in self.index

    def count(self, tag: int) -> int:
        """How many values the index claims for ``tag`` (0 when absent)."""
        entry = self.index.get(tag)
        return entry[2] if entry else 0

    def strings(self, tag: int) -> list[str]:
        entry = self.index.get(tag)
        if entry is None:
            return []
        typ, off, count = entry
        if typ not in (T_STRING, T_STRING_ARRAY, T_I18NSTRING):
            raise TransposeError(f"rpm header tag {tag} is not a string (type {typ})")
        if typ == T_STRING and count != 1:
            raise TransposeError(f"rpm header tag {tag}: STRING with count {count}")
        if count > len(self.data) - off:  # each string takes at least its NUL
            raise TransposeError(f"rpm header tag {tag}: more strings than the header holds")
        out: list[str] = []
        pos = off
        for _ in range(count):
            end = self.data.find(b"\x00", pos)
            if end < 0:
                raise TransposeError(f"rpm header tag {tag}: string runs past the header")
            out.append(self.data[pos:end].decode("utf-8", "surrogateescape"))
            pos = end + 1
        return out

    def string(self, tag: int) -> str:
        values = self.strings(tag)
        return values[0] if values else ""  # i18n strings: first is the untranslated one

    def ints(self, tag: int) -> list[int]:
        entry = self.index.get(tag)
        if entry is None:
            return []
        typ, off, count = entry
        fmt = _INT_FMT.get(typ)
        if fmt is None:
            raise TransposeError(f"rpm header tag {tag} is not an integer (type {typ})")
        size = struct.calcsize(fmt) * count
        if off + size > len(self.data):
            raise TransposeError(f"rpm header tag {tag}: integers run past the header")
        return list(struct.unpack(f">{count}{fmt}", self.data[off : off + size]))

    def int(self, tag: int, default: int = 0) -> int:
        values = self.ints(tag)
        return values[0] if values else default


def _read_exact(fh: IO[bytes], n: int, what: str) -> bytes:
    data = fh.read(n)
    if len(data) != n:
        raise TransposeError(f"truncated rpm: {what}")
    return data


def _read_header(fh: IO[bytes], what: str) -> tuple[_Header, int]:
    """Read a header at the current position; returns it and its byte size."""
    intro = _read_exact(fh, 16, f"{what} header intro")
    if intro[:4] != HEADER_MAGIC:
        raise TransposeError(f"not an rpm: bad {what} header magic")
    il, dl = struct.unpack(">II", intro[8:16])
    if il > MAX_TAGS or dl > MAX_DATA or il == 0:
        raise UnsafePackageError(f"rpm {what} header claims {il} tags / {dl} bytes; refusing")
    raw_index = _read_exact(fh, 16 * il, f"{what} header index")
    data = _read_exact(fh, dl, f"{what} header data")
    index: dict[int, tuple[int, int, int]] = {}
    for i in range(il):
        tag, typ, off, count = struct.unpack(">IIiI", raw_index[16 * i : 16 * i + 16])
        if off < 0 or off > dl or count > dl + 1 or typ < T_CHAR or typ > T_I18NSTRING:
            raise UnsafePackageError(f"rpm {what} header entry for tag {tag} is out of bounds")
        index.setdefault(tag, (typ, off, count))
    return _Header(index, data), 16 + 16 * il + dl


# ── payload (cpio) ───────────────────────────────────────────────────────────


class _Counted:
    """A read-only stream that knows its offset (cpio pads to 4 bytes)."""

    def __init__(self, raw: IO[bytes]) -> None:
        self.raw = raw
        self.pos = 0

    def read(self, n: int, what: str) -> bytes:
        chunks: list[bytes] = []
        left = n
        while left > 0:
            chunk = self.raw.read(min(left, 1 << 20))
            if not chunk:
                raise TransposeError(f"truncated rpm payload: {what}")
            chunks.append(chunk)
            left -= len(chunk)
        self.pos += n
        return b"".join(chunks)

    def copy_to(self, out: IO[bytes], n: int, what: str) -> None:
        left = n
        while left > 0:
            chunk = self.raw.read(min(left, 1 << 20))
            if not chunk:
                raise TransposeError(f"truncated rpm payload: {what}")
            out.write(chunk)
            left -= len(chunk)
        self.pos += n

    def skip(self, n: int, what: str) -> None:
        left = n
        while left > 0:
            got = len(self.raw.read(min(left, 1 << 20)))
            if not got:
                raise TransposeError(f"truncated rpm payload: {what}")
            left -= got
        self.pos += n

    def align(self) -> None:
        self.skip(-self.pos % 4, "padding")


def _decompressed(fh: IO[bytes]) -> IO[bytes]:
    """Wrap the payload stream by its magic bytes, not by the header's claim."""
    start = fh.tell()
    head = fh.read(6)
    fh.seek(start)
    if head.startswith(b"\x1f\x8b"):
        return cast(IO[bytes], gzip.GzipFile(fileobj=fh, mode="rb"))
    if head.startswith(ZSTD_MAGIC):
        return zstd_open(fh)
    if head.startswith(b"\xfd7zXZ\x00") or head.startswith(b"\x5d\x00\x00"):
        return lzma.LZMAFile(fh, mode="rb")
    if head.startswith(b"BZh"):
        return bz2.BZ2File(fh, mode="rb")
    if head.startswith(b"0707"):
        return fh
    raise TransposeError(f"unknown rpm payload compression (starts with {head!r})")


@dataclass(slots=True)
class _HFile:
    """One file as the header describes it."""

    path: str
    mode: int
    size: int
    owner: str
    group: str
    link: str
    flags: int
    mtime: int
    inode: tuple[int, int]
    caps: str

    @property
    def is_reg(self) -> bool:
        return stat.S_ISREG(self.mode)


def _header_files(h: _Header) -> list[_HFile]:
    # Refuse a huge file list from its index count alone, before any column is
    # decoded: every column costs one Python object per claimed entry.
    name_tag = TAG_BASENAMES if h.has(TAG_BASENAMES) else TAG_OLDFILENAMES
    n = h.count(name_tag)
    if n > safety.DEFAULT_MAX_ENTRIES:
        raise UnsafePackageError(f"rpm file list claims {n} files; refusing")
    if h.has(TAG_BASENAMES):
        if h.count(TAG_DIRNAMES) > n:
            raise UnsafePackageError("rpm file list: more directory names than files")
        base = h.strings(TAG_BASENAMES)
        dirs = h.strings(TAG_DIRNAMES)
        idx = h.ints(TAG_DIRINDEXES)
        if len(idx) != len(base) or any(i >= len(dirs) for i in idx):
            raise UnsafePackageError("rpm file list: dirindexes do not match basenames")
        raw_paths = [dirs[i] + b for i, b in zip(idx, base, strict=True)]
    else:
        raw_paths = h.strings(TAG_OLDFILENAMES)
    paths: list[str] = []
    seen: set[str] = set()
    for raw in raw_paths:
        path = safety.normalize_member(raw)
        if path == "/" or path in seen:
            raise UnsafePackageError(f"rpm file list: bad or duplicate path {raw!r}")
        seen.add(path)
        paths.append(path)

    def check(tag: int) -> bool:
        """Whether ``tag`` is present; if so it must hold one value per file."""
        if not h.has(tag):
            return False
        if (got := h.count(tag)) != n:
            raise UnsafePackageError(f"rpm file list: tag {tag} has {got} of {n} values")
        return True

    def ints(tag: int, default: int) -> list[int]:
        return h.ints(tag) if check(tag) else [default] * n

    def strs(tag: int, default: str) -> list[str]:
        return h.strings(tag) if check(tag) else [default] * n

    sizes = ints(TAG_LONGFILESIZES if h.has(TAG_LONGFILESIZES) else TAG_FILESIZES, 0)
    modes = ints(TAG_FILEMODES, 0o100644)
    owners = strs(TAG_FILEUSERNAME, "root")
    groups = strs(TAG_FILEGROUPNAME, "root")
    links = strs(TAG_FILELINKTOS, "")
    flags = ints(TAG_FILEFLAGS, 0)
    mtimes = ints(TAG_FILEMTIMES, 0)
    devices = ints(TAG_FILEDEVICES, 0)
    # without inode data nothing can be a hard link: give every file its own
    inodes = ints(TAG_FILEINODES, 0) if h.has(TAG_FILEINODES) else list(range(1, n + 1))
    caps = strs(TAG_FILECAPS, "")
    return [
        _HFile(
            path=path,
            mode=modes[i] & 0xFFFF,
            size=sizes[i],
            owner=owners[i] or "root",
            group=groups[i] or "root",
            link=links[i],
            flags=flags[i],
            mtime=mtimes[i],
            inode=(devices[i], inodes[i]),
            caps=caps[i],
        )
        for i, path in enumerate(paths)
    ]


def _cpio_entries(
    stream: _Counted, files: list[_HFile], by_path: dict[str, int]
) -> Iterator[tuple[int, int]]:
    """Yield (header file index, bytes of data that follow) per payload member.

    The caller must consume exactly that many bytes, then call ``stream.align()``.
    For the stripped format, data is present only for regular files and
    symlinks, and of a hard-link set only on the last member in payload order
    (rpm lib/rpmfi.c, rpmfiArchiveHasContent).
    """
    groups: dict[tuple[int, int], int] = {}
    for f in files:
        if f.is_reg and not f.flags & FILE_GHOST:
            groups[f.inode] = groups.get(f.inode, 0) + 1
    remaining = dict(groups)
    while True:
        magic = stream.read(6, "cpio magic")
        if magic == CPIO_STRIPPED:
            i = int(stream.read(8, "cpio index"), 16)
            stream.align()
            if i >= len(files):
                raise UnsafePackageError(f"rpm payload refers to file #{i}, header lists fewer")
            f = files[i]
            if f.is_reg:
                remaining[f.inode] = remaining.get(f.inode, 1) - 1
                size = f.size if remaining[f.inode] <= 0 else 0
            elif stat.S_ISLNK(f.mode):
                size = len(f.link.encode("utf-8", "surrogateescape"))
            else:
                size = 0
            yield i, size
            continue
        if magic not in CPIO_NEWC:
            raise TransposeError(f"rpm payload is not cpio (magic {magic!r})")
        fields = stream.read(104, "cpio header")
        try:
            values = [int(fields[k : k + 8], 16) for k in range(0, 104, 8)]
        except ValueError as e:
            raise TransposeError("rpm payload: corrupt cpio header") from e
        filesize, namesize = values[6], values[11]
        if namesize == 0 or namesize > MAX_CPIO_NAME:
            raise UnsafePackageError(f"rpm payload: cpio name of {namesize} bytes; refusing")
        name = stream.read(namesize, "cpio name").rstrip(b"\x00").decode("utf-8", "surrogateescape")
        stream.align()
        if name == CPIO_TRAILER:
            return
        path = safety.normalize_member(name)
        i = by_path.get(path, -1)
        if i < 0:
            raise UnsafePackageError(f"rpm payload member {name!r} is not in the header")
        yield i, filesize


# ── reader ───────────────────────────────────────────────────────────────────


class RpmReader:
    format = Format.RPM

    def sniff(self, path: Path, head: bytes) -> bool:
        return head.startswith(LEAD_MAGIC)

    def read(self, path: Path, staging: Path) -> Package:
        with path.open("rb") as fh:
            lead = _read_exact(fh, LEAD_SIZE, "lead")
            if lead[:4] != LEAD_MAGIC:
                raise TransposeError(f"{path.name}: not an rpm (bad lead magic)")
            _sig, sig_size = _read_header(fh, "signature")
            _read_exact(fh, -sig_size % 8, "signature padding")
            h, _ = _read_header(fh, "main")
            if struct.unpack(">H", lead[6:8])[0] == 1 or not h.has(TAG_SOURCERPM):
                # rpm's own test (headerIsSource): no SOURCERPM tag means a source package
                raise TransposeError(
                    f"{path.name} is a source rpm; transpose repackages binaries only"
                )
            pkg = _package_from_header(h)
            files = _header_files(h)
            pkg.files = _stage_payload(fh, files, staging, pkg)
        pkg.payload_root = staging
        pkg.source_format = Format.RPM
        return pkg


def _package_from_header(h: _Header) -> Package:
    name = h.string(TAG_NAME)
    version = h.string(TAG_VERSION)
    if not name or not version:
        raise TransposeError("rpm header has no name or version")
    pkg = Package(
        name=name,
        version=version,
        release=h.string(TAG_RELEASE),
        epoch=h.int(TAG_EPOCH),
        arch=distros.canonical_arch(h.string(TAG_ARCH) or "noarch"),
        summary=h.string(TAG_SUMMARY),
        description=h.string(TAG_DESCRIPTION),
        license=h.string(TAG_LICENSE),
        url=h.string(TAG_URL),
        maintainer=h.string(TAG_PACKAGER),
        vendor=h.string(TAG_VENDOR),
        group=h.string(TAG_GROUP),
    )
    _read_relations(h, pkg)
    _read_scripts(h, pkg)
    for tag, label in ((TAG_ENHANCENAME, "Enhances"), (TAG_SUPPLEMENTNAME, "Supplements")):
        if h.has(tag):
            pkg.note(f"rpm {label} ({', '.join(h.strings(tag))}) has no equivalent; dropped")
    return pkg


def _dep_from(name: str, flags: int, version: str) -> Dependency:
    op = _OPS.get(flags & (SENSE_LESS | SENSE_GREATER | SENSE_EQUAL), "")
    if op and version:
        return Dependency(name, op, version)
    if name.startswith("(") and name.endswith(")"):
        alts = _split_or(name[1:-1])
        if alts:
            return Dependency(alts[0].name, alts[0].op, alts[0].version, tuple(alts[1:]))
    return Dependency(name)


_SIMPLE_DEP = re.compile(r"^\s*([^\s()<>=]+)(?:\s*(<=|>=|<|>|=)\s*([^\s()]+))?\s*$")


def _split_or(body: str) -> list[Dependency]:
    """``a >= 1 or b`` -> [a >= 1, b]; anything richer returns [] (kept verbatim)."""
    if "(" in body or ")" in body:
        return []
    parts = re.split(r"\s+or\s+", body.strip())
    if len(parts) < 2:
        return []
    out: list[Dependency] = []
    for part in parts:
        m = _SIMPLE_DEP.match(part)
        if m is None or m.group(1) in ("and", "if", "unless", "with", "without", "else"):
            return []
        out.append(Dependency(m.group(1), m.group(2) or "", m.group(3) or ""))
    return out


def _read_relations(h: _Header, pkg: Package) -> None:
    evr_full = pkg.full_version
    evr_plain = f"{pkg.version}-{pkg.release}" if pkg.release else pkg.version
    self_provides: list[str] = []
    for rel, name_tag, ver_tag, flag_tag in _RELATION_TAGS:
        names = h.strings(name_tag)
        if not names:
            continue
        versions = h.strings(ver_tag) or [""] * len(names)
        flags = h.ints(flag_tag) or [0] * len(names)
        if len(versions) != len(names) or len(flags) != len(names):
            raise TransposeError(f"rpm {rel.value}: name/version/flag counts differ")
        deps: list[Dependency] = []
        for n, f, v in zip(names, flags, versions, strict=True):
            dep = _dep_from(n, f, v)
            if rel is Relation.PROVIDES and _is_self_provide(dep, pkg.name, evr_full, evr_plain):
                self_provides.append(str(dep))
                continue
            if dep not in deps:
                deps.append(dep)
        if deps:
            pkg.relations[rel] = deps
    if self_provides:
        pkg.note(
            "rpm self-provides dropped (every package manager adds its own): "
            + ", ".join(self_provides),
            info=True,
        )


def _is_self_provide(dep: Dependency, name: str, evr_full: str, evr_plain: str) -> bool:
    if dep.op != "=" or dep.version not in (evr_full, evr_plain):
        return False
    return dep.name == name or (dep.name.startswith(name + "(") and dep.name.endswith(")"))


def _read_scripts(h: _Header, pkg: Package) -> None:
    found: dict[str, tuple[str, str]] = {}  # slot -> (body, interpreter)
    for slot, section, body_tag, prog_tag, flags_tag in _SCRIPT_TAGS:
        body = h.string(body_tag)
        prog = h.strings(prog_tag)
        if not body.strip() and not prog:
            continue
        interp = prog[0] if prog else SH
        if not body.strip():
            # `%post -p /sbin/ldconfig`: a program, no body; carry it as a shell command
            body = shlex.join(prog) + "\n"
            interp = SH
            pkg.note(f"rpm {section} runs the program {shlex.join(prog)}; kept as a shell command")
        elif len(prog) > 1:
            interp = shlex.join(prog)
        if h.int(flags_tag) & (SCRIPT_FLAG_EXPAND | SCRIPT_FLAG_QFORMAT):
            pkg.note(f"rpm {section} asks rpm to expand macros in it at run time; kept unexpanded")
        found[slot] = (body, interp)
    if found:
        interps = [i for _b, i in found.values()]
        chosen = max(set(interps), key=lambda i: (interps.count(i), i == SH))
        scripts = Scriptlets(interpreter=chosen)
        for slot, (body, interp) in found.items():
            if interp != chosen:
                pkg.note(f"rpm {slot} script is for {interp}, the others for {chosen}")
                if interp != LUA and not body.startswith("#!"):
                    body = f"#!{interp}\n{body}"
            setattr(scripts, slot, body)
        if chosen == LUA:
            pkg.note("rpm scripts are Lua, which only rpm itself can run")
        pkg.scripts = scripts
    dropped = [label for tag, label in _UNMAPPED_SCRIPTS if h.has(tag)]
    if dropped:
        pkg.note(
            "rpm scripts with no equivalent in other formats were dropped: " + ", ".join(dropped)
        )


def _stage_payload(fh: IO[bytes], files: list[_HFile], root: Path, pkg: Package) -> list[FileEntry]:
    root.mkdir(parents=True, exist_ok=True)
    budget = safety.ExtractBudget()
    ghosts = [f.path for f in files if f.flags & FILE_GHOST]
    live = [f for f in files if not f.flags & FILE_GHOST]
    for f in live:
        safety.refuse_special(f.path, f.mode)
        kind = stat.S_IFMT(f.mode)
        if kind not in (stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK):
            raise UnsafePackageError(f"{f.path!r}: unsupported rpm file type {kind:o}")
        if stat.S_ISLNK(f.mode):
            safety.check_symlink_target(f.path, f.link)
    by_path = {f.path: i for i, f in enumerate(files)}
    written: set[int] = set()
    seen: set[int] = set()
    stream = _Counted(_decompressed(fh))
    for i, size in _cpio_entries(stream, files, by_path):
        f = files[i]
        if i in seen or f.flags & FILE_GHOST:
            raise UnsafePackageError(f"rpm payload: {f.path!r} repeated or marked %ghost")
        seen.add(i)
        budget.take(size)
        dest = safety.staged_path(root, f.path)
        if stat.S_ISDIR(f.mode):
            stream.skip(size, f.path)
            if dest.is_symlink():
                raise UnsafePackageError(f"{f.path!r}: directory over a symlink")
            dest.mkdir(parents=True, exist_ok=True)
        elif stat.S_ISLNK(f.mode):
            stream.skip(size, f.path)  # the header's link target is authoritative
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_symlink() or dest.exists():
                raise UnsafePackageError(f"{f.path!r}: symlink over an existing entry")
            os.symlink(f.link, dest)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_symlink():
                raise UnsafePackageError(f"{f.path!r}: file written through a symlink")
            if size:
                if size != f.size:
                    raise UnsafePackageError(f"{f.path!r}: payload size differs from the header")
                with dest.open("wb") as out:
                    stream.copy_to(out, size, f.path)
                written.add(i)
            elif f.size == 0:
                dest.write_bytes(b"")
                written.add(i)
            if i in written:
                dest.chmod(safety.safe_mode(f.mode))
        stream.align()
    return _manifest(files, live, written, seen, root, ghosts, pkg, budget)


def _manifest(
    files: list[_HFile],
    live: list[_HFile],
    written: set[int],
    seen: set[int],
    root: Path,
    ghosts: list[str],
    pkg: Package,
    budget: safety.ExtractBudget,
) -> list[FileEntry]:
    """Create what the payload did not carry, charging every byte and entry to *budget*.

    A header may list many members of one hard-link set while the payload holds
    one copy of the data; each staged copy is real disk use, so it counts.
    """
    index = {id(f): i for i, f in enumerate(files)}
    groups: dict[tuple[int, int], list[int]] = {}
    for f in live:
        if f.is_reg:
            groups.setdefault(f.inode, []).append(index[id(f)])
    primary: dict[int, int] = {}
    for members in groups.values():
        members.sort(key=lambda k: files[k].path)
        source = next((k for k in members if k in written and files[k].size), None)
        for k in members:
            primary[k] = members[0]
            if k in written:
                continue
            dest = safety.staged_path(root, files[k].path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_symlink() or dest.exists():
                raise UnsafePackageError(f"{files[k].path!r}: file over an existing entry")
            if files[k].size == 0:
                budget.take(0)
                dest.write_bytes(b"")
            elif source is not None and files[source].size == files[k].size:
                budget.take(files[k].size)
                shutil.copyfile(safety.staged_path(root, files[source].path), dest)
            else:
                raise UnsafePackageError(f"rpm payload has no data for {files[k].path!r}")
            dest.chmod(safety.safe_mode(files[k].mode))
    entries: list[FileEntry] = []
    for f in live:
        i = index[id(f)]
        dest = safety.staged_path(root, f.path)
        if i not in seen and stat.S_ISDIR(f.mode):
            budget.take(0)
            if dest.is_symlink():
                raise UnsafePackageError(f"{f.path!r}: directory over a symlink")
            dest.mkdir(parents=True, exist_ok=True)
        elif i not in seen and stat.S_ISLNK(f.mode):
            budget.take(0)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_symlink() or dest.exists():
                raise UnsafePackageError(f"{f.path!r}: symlink over an existing entry")
            os.symlink(f.link, dest)
        if stat.S_ISDIR(f.mode):
            kind, link, size = FileKind.DIR, "", 0
        elif stat.S_ISLNK(f.mode):
            kind, link, size = FileKind.SYMLINK, f.link, 0
        elif primary.get(i, i) != i:
            kind, link, size = FileKind.HARDLINK, files[primary[i]].path, f.size
        else:
            kind, link, size = FileKind.FILE, "", f.size
        entries.append(
            FileEntry(
                path=f.path,
                kind=kind,
                mode=stat.S_IMODE(f.mode),
                owner=f.owner,
                group=f.group,
                size=size,
                link_target=link,
                is_config=bool(f.flags & FILE_CONFIG) and kind is not FileKind.DIR,
                mtime=f.mtime,
            )
        )
    plain = [f.path for f in live if f.flags & FILE_CONFIG and not f.flags & FILE_NOREPLACE]
    if plain:
        pkg.note(
            "rpm plain %config files are carried as config files that keep local changes "
            "(%config(noreplace)); on upgrade the new version is saved beside the edited one "
            "(.rpmnew) instead of replacing it and saving the old one (.rpmsave): "
            + ", ".join(plain)
        )
    caps = [f"{f.path} ({f.caps})" for f in live if f.caps]
    if caps:
        pkg.note(
            "rpm file capabilities have no equivalent in the package model and were not "
            "carried over; set them after install with setcap: " + ", ".join(caps)
        )
    if ghosts:
        pkg.note(
            "rpm %ghost files are owned but not shipped and were dropped: " + ", ".join(ghosts)
        )
    return entries


# ── writer ───────────────────────────────────────────────────────────────────

# opts.compression -> rpm IO mode string for %_binary_payload (format_v4.md "Payload").
# "auto" is xz: RHEL 8, the oldest rpm target in data/distros.json, ships xz payloads.
PAYLOAD_IO = {
    "auto": "w6.xzdio",
    "xz": "w6.xzdio",
    "gzip": "w9.gzdio",
    "zstd": "w19.zstdio",
    "none": "w.ufdio",
}

_SPEC_RELATIONS = (
    (Relation.DEPENDS, "Requires"),
    (Relation.RECOMMENDS, "Recommends"),
    (Relation.SUGGESTS, "Suggests"),
    (Relation.PROVIDES, "Provides"),
    (Relation.CONFLICTS, "Conflicts"),
    (Relation.REPLACES, "Obsoletes"),
    (Relation.BREAKS, "Conflicts"),
)

_NAME_OK = re.compile(r"[A-Za-z0-9._+-]")
_EVR_OK = re.compile(r"[A-Za-z0-9._+~^]")
_DEP_NAME = re.compile(r"^[A-Za-z0-9_/.(][^\s,]*$")
_DEP_VERSION = re.compile(r"^[^\s,()]+$")
_ID_OK = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]*$")
_UNSAFE_TMP = re.compile(r"[\s%\"'\\]")


@dataclass(frozen=True, slots=True)
class _RpmData:
    """data/rpm.json, shape-checked once."""

    install_hints: dict[str, str]  # host family (or "unknown") -> how to get rpmbuild
    system_paths: frozenset[str]
    system_patterns: tuple[str, ...]


@cache
def _data() -> _RpmData:
    raw = datafile.load("transpose", "data/rpm.json")
    hints = datafile.text_map(raw.get("rpmbuild_install_hint"), "rpm.json rpmbuild_install_hint")
    if "unknown" not in hints:
        raise TransposeError("data file: rpm.json rpmbuild_install_hint needs 'unknown'")
    dirs = datafile.obj(raw.get("system_dirs"), "rpm.json system_dirs")
    return _RpmData(
        install_hints=hints,
        system_paths=frozenset(datafile.texts(dirs.get("paths"), "system_dirs.paths")),
        system_patterns=tuple(datafile.texts(dirs.get("patterns"), "system_dirs.patterns")),
    )


def install_hint() -> str:
    """How to get rpmbuild on the machine transpose is running on."""
    hints = _data().install_hints
    host = distros.detect_host()
    return hints.get(host.family if host else "unknown", hints["unknown"])


def is_system_dir(path: str) -> bool:
    """Directories the base system owns; a converted package must not own them."""
    data = _data()
    if path in data.system_paths:
        return True
    return any(fnmatch.fnmatchcase(path, pat) for pat in data.system_patterns)


def _macro_escape(text: str) -> str:
    """rpmbuild expands %macros (and %(shell)) in every spec line; %% is a literal %."""
    return text.replace("%", "%%")


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _clean(value: str, ok: re.Pattern[str], repl: str) -> str:
    return "".join(c if ok.fullmatch(c) else repl for c in value)


@dataclass(slots=True)
class _Names:
    name: str
    version: str
    release: str
    arch: str


def _rpm_names(pkg: Package, notes: list[str] | None = None) -> _Names:
    name = _clean(pkg.name, _NAME_OK, "-").lstrip("-.") or "package"
    version = _clean(pkg.version, _EVR_OK, "_") or "0"
    release = _clean(pkg.release or "1", _EVR_OK, "_")
    if notes is not None:
        for label, old, new in (
            ("name", pkg.name, name),
            ("version", pkg.version, version),
            ("release", pkg.release or "1", release),
        ):
            if old != new:
                notes.append(f"rpm {label} {old!r} written as {new!r} (characters rpm forbids)")
    return _Names(name, version, release, distros.arch_for(pkg.arch, Format.RPM))


@dataclass(slots=True)
class _Spec:
    notes: list[str] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)  # spec section -> body


class RpmWriter:
    format = Format.RPM

    def file_name(self, pkg: Package, opts: WriteOptions) -> str:
        n = _rpm_names(pkg)
        return f"{n.name}-{n.version}-{n.release}.{n.arch}.rpm"

    def preview(self, pkg: Package, opts: WriteOptions) -> list[str]:
        spec = _Spec()
        names = _rpm_names(pkg, spec.notes)
        # the work dir only appears in %pre -f lines; nothing is written there
        _spec_text(pkg, names, pkg.files, opts, spec, Path("/nonexistent"))
        return spec.notes

    def write(self, pkg: Package, opts: WriteOptions) -> Path:
        rpmbuild = shutil.which("rpmbuild")
        if rpmbuild is None:
            raise MissingToolError("rpmbuild", install_hint())
        if pkg.payload_root is None:
            raise TransposeError("package has no staged payload")
        payload_io = PAYLOAD_IO.get(opts.compression)
        if payload_io is None:
            raise TransposeError(f"rpm compression must be one of {', '.join(PAYLOAD_IO)}")
        work = Path(tempfile.mkdtemp(prefix="transpose-rpm-"))
        try:
            if _UNSAFE_TMP.search(str(work)):
                raise TransposeError(
                    f"temporary directory {work} has characters rpmbuild cannot take; set TMPDIR"
                )
            return self._build(pkg, opts, Path(rpmbuild), payload_io, work)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _build(
        self, pkg: Package, opts: WriteOptions, rpmbuild: Path, payload_io: str, work: Path
    ) -> Path:
        spec = _Spec()
        names = _rpm_names(pkg, spec.notes)
        tree = work / "tree"
        files = _stage_tree(pkg, tree, spec)
        text = _spec_text(pkg, names, files, opts, spec, work)
        (work / "scripts").mkdir()
        for section, body in spec.scripts.items():
            (work / "scripts" / section.lstrip("%")).write_text(
                _macro_escape(body), "utf-8", errors="surrogateescape"
            )
        spec_path = work / f"{names.name}.spec"
        spec_path.write_text(text, "utf-8", errors="surrogateescape")
        home = work / "home"
        home.mkdir()
        top = work / "top"
        defines = {
            "_topdir": str(top),
            "_tmppath": str(work / "tmp"),
            "_transpose_tree": str(tree),
            "_build_name_fmt": "%%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm",
            "_binary_payload": payload_io,
            # v4 packages: rpm 6 can write v6, which rpm 4.x targets read only partly
            # (docs/manual/format_v6.md); every target in distros.json reads v4.
            "_rpmformat": "4",
            "_buildhost": "localhost",
            # repackaging must not touch the bytes: no strip, no debuginfo, no
            # shebang mangling, no .la removal, no build-id links (the brp-* scripts)
            "debug_package": "%{nil}",
            "_enable_debug_packages": "0",
            "__spec_install_post": "%{nil}",
            "__os_install_post": "%{nil}",
            "__arch_install_post": "%{nil}",
            "_build_id_links": "none",
            "_missing_build_ids_terminate_build": "0",
            "_binaries_in_noarch_packages_terminate_build": "0",
            "source_date_epoch_from_changelog": "0",
        }
        for d in ("tmp", "top"):
            (work / d).mkdir()
        cmd = [str(rpmbuild), "-bb", "--quiet"]
        for k, v in defines.items():
            cmd += ["--define", f"{k} {v}"]
        if names.arch != "noarch":
            cmd += ["--target", names.arch]
        cmd.append(str(spec_path))
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "TMPDIR": str(work / "tmp"),
            "LC_ALL": "C.UTF-8",
        }
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
        built = sorted((top / "RPMS").rglob("*.rpm")) if (top / "RPMS").exists() else []
        if proc.returncode != 0 or len(built) != 1:
            tail = "\n".join((proc.stderr or proc.stdout).strip().splitlines()[-15:])
            raise TransposeError(f"rpmbuild failed (exit {proc.returncode}):\n{tail}")
        opts.out_dir.mkdir(parents=True, exist_ok=True)
        out = opts.out_dir / self.file_name(pkg, opts)
        shutil.move(built[0], out)
        for message in spec.notes:
            pkg.note(message)
        return out


def _stage_tree(pkg: Package, tree: Path, spec: _Spec) -> list[FileEntry]:
    """Copy the manifest (and only the manifest) into a private build tree."""
    assert pkg.payload_root is not None
    tree.mkdir()
    kept: list[FileEntry] = []
    placed: dict[str, Path] = {}
    dropped: list[str] = []
    entries = sorted(pkg.files, key=lambda e: e.path)
    for e in entries:
        path = safety.normalize_member(e.path)
        if "\n" in path or "\r" in path:
            dropped.append(repr(path))
            continue
        dest = safety.staged_path(tree, path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if e.kind is FileKind.DIR:
            dest.mkdir(exist_ok=True)
        elif e.kind is FileKind.SYMLINK:
            safety.check_symlink_target(path, e.link_target)
            os.symlink(e.link_target, dest)
        else:
            target = placed.get(e.link_target) if e.kind is FileKind.HARDLINK else None
            if target is not None:
                os.link(target, dest)  # rpm records the link set from the shared inode
            else:
                src = safety.staged_path(pkg.payload_root, path)
                if src.is_symlink() or not src.is_file():
                    raise TransposeError(f"staged payload is missing {path!r}")
                shutil.copyfile(src, dest)
                dest.chmod(0o644)
            placed[path] = dest
        kept.append(e)
    for e in reversed(kept):  # children first, so setting a file does not bump its dir
        if e.mtime:
            os.utime(safety.staged_path(tree, e.path), (e.mtime, e.mtime), follow_symlinks=False)
    if dropped:
        spec.notes.append(
            "rpm %files cannot name paths with line breaks; dropped: " + ", ".join(dropped)
        )
    return kept


def _spec_text(
    pkg: Package,
    names: _Names,
    files: list[FileEntry],
    opts: WriteOptions,
    spec: _Spec,
    work: Path,
) -> str:
    notes = spec.notes
    summary = _one_line(pkg.summary) or names.name
    if not pkg.summary.strip():
        notes.append("rpm needs a Summary; used the package name")
    license_ = _one_line(pkg.license)
    if not license_:
        license_ = "NOASSERTION"
        notes.append("source package states no license; rpm License set to NOASSERTION")
    head: list[tuple[str, str]] = [
        ("Name", names.name),
        ("Version", names.version),
        ("Release", names.release),
    ]
    if pkg.epoch:
        head.append(("Epoch", str(pkg.epoch)))
    head += [("Summary", summary), ("License", license_)]
    for key, value in (
        ("URL", pkg.url),
        ("Vendor", pkg.vendor),
        ("Packager", pkg.maintainer),
        ("Group", pkg.group),
    ):
        if _one_line(value):
            head.append((key, _one_line(value)))
    if names.arch == "noarch":
        head.append(("BuildArch", "noarch"))
    head.append(("AutoReqProv", "no"))
    lines = [f"{k}: {_macro_escape(v)}" for k, v in head]
    lines += _relation_lines(pkg, notes)
    lines += ["", "%description", *_description(pkg, summary, notes), ""]
    lines += [
        "%install",
        'cp -a -- "%{_transpose_tree}/." "%{buildroot}/"',
        "",
    ]
    lines += _script_lines(pkg, opts, spec, work)
    lines += ["%files", *_files_lines(files, notes), ""]
    return "\n".join(lines) + "\n"


def _description(pkg: Package, summary: str, notes: list[str]) -> list[str]:
    text = pkg.description.strip("\n") or summary
    out: list[str] = []
    indented = False
    for line in text.splitlines():
        line = _macro_escape(line)
        if line.startswith("%"):
            # after expansion rpmbuild would read the line as a new spec section
            line = " " + line
            indented = True
        out.append(line)
    if indented:
        notes.append("description lines starting with % were indented by one space for rpm")
    return out


def _dep_token(d: Dependency) -> str | None:
    if not _DEP_NAME.match(d.name) or (d.version and not _DEP_VERSION.match(d.version)):
        return None
    if d.name.startswith("(") and d.name.count("(") != d.name.count(")"):
        return None
    return f"{d.name} {d.op} {d.version}" if d.op else d.name


def _relation_lines(pkg: Package, notes: list[str]) -> list[str]:
    lines: list[str] = []
    skipped: list[str] = []
    internal: list[str] = []
    conflicting = {
        d.name for r in (Relation.CONFLICTS, Relation.BREAKS) for d in pkg.relations.get(r, [])
    }
    for rel, key in _SPEC_RELATIONS:
        for d in pkg.relations.get(rel, []):
            if d.name.startswith(("rpmlib(", "config(")):
                internal.append(str(d))
                continue
            if (
                rel is Relation.REPLACES
                and pkg.source_format is Format.DEB
                and d.name not in conflicting
            ):
                # Debian Policy 7.6.1: Replaces without Conflicts/Breaks only allows
                # overwriting files; rpm Obsoletes would remove the other package.
                notes.append(
                    f"deb Replaces {d} (file takeover only) has no rpm equivalent; dropped"
                )
                continue
            tokens = [_dep_token(x) for x in (d, *d.alternatives)]
            if any(t is None for t in tokens):
                skipped.append(str(d))
                continue
            value = tokens[0] if len(tokens) == 1 else "(" + " or ".join(map(str, tokens)) + ")"
            lines.append(f"{key}: {_macro_escape(str(value))}")
        if rel is Relation.BREAKS and pkg.relations.get(rel):
            notes.append("deb Breaks written as rpm Conflicts (rpm has no Breaks)")
    if internal:
        notes.append("rpm-internal relations left to rpmbuild: " + ", ".join(internal))
    if skipped:
        notes.append("relations rpm cannot express were dropped: " + ", ".join(skipped))
    return lines


_SHELLS = (SH, "/bin/bash", "/usr/bin/sh", "/usr/bin/bash")


def _shebang(body: str) -> str | None:
    """The interpreter a ``#!`` first line names, or None."""
    if not body.startswith("#!"):
        return None
    return body.split("\n", 1)[0][2:].strip() or None


def _usable_interp(interp: str) -> bool:
    """rpm's ``-p`` takes one program (or ``<lua>``), no arguments and no macros."""
    return " " not in interp and "%" not in interp


def _script_lines(pkg: Package, opts: WriteOptions, spec: _Spec, work: Path) -> list[str]:
    scripts = pkg.scripts
    if not scripts.present():
        return []
    if not opts.keep_scripts:
        spec.notes.append("maintainer scripts not carried over (keep_scripts is off)")
        return []
    if pkg.source_format is Format.DEB:
        scripts = dpkg_phases(scripts, spec.notes)
    interp = scripts.interpreter.strip() or SH
    is_sh = interp in _SHELLS
    split = pkg.source_format in (Format.ARCH, Format.APK) or bool(
        scripts.pre_upgrade.strip() or scripts.post_upgrade.strip()
    )
    # rpm runs %pre/%post with $1 = 1 on install, 2+ on upgrade, and the old
    # package's %preun/%postun with $1 = 0 on removal, 1+ on upgrade.
    plan = (
        ("%pre", (("-gt 1", scripts.pre_upgrade), ("-eq 1", scripts.pre_install))),
        ("%post", (("-gt 1", scripts.post_upgrade), ("-eq 1", scripts.post_install))),
        ("%preun", (("-eq 0", scripts.pre_remove),)),
        ("%postun", (("-eq 0", scripts.post_remove),)),
    )
    lines: list[str] = []
    for section, parts in plan:
        bodies = [(cond, body) for cond, body in parts if body.strip()]
        if split and is_sh:
            # a body for another interpreter cannot go inside the sh wrapper below
            for cond, b in list(bodies):
                other = _shebang(b)
                if other is not None and other not in _SHELLS:
                    bodies.remove((cond, b))
                    spec.notes.append(
                        f"{section}: a script for {other} cannot share an rpm shell scriptlet "
                        "with the install/upgrade test; dropped"
                    )
        if not bodies:
            continue
        section_interp, section_sh = interp, is_sh
        if not split:
            body = bodies[-1][1]  # unsplit: the install/remove body, as written
            other = _shebang(body)
            # rpm runs `<interpreter> <file>`, so a #! line never picks the interpreter
            if other is not None and other != interp and (other not in _SHELLS or not is_sh):
                if other in _SHELLS:
                    section_interp, section_sh = SH, True
                    body = body.split("\n", 1)[1] if "\n" in body else ""
                elif other.startswith("/") and _usable_interp(other):
                    section_interp, section_sh = other, False
                    body = body.split("\n", 1)[1] if "\n" in body else ""
                else:
                    spec.notes.append(
                        f"{section}: script names interpreter {other!r}, which rpm cannot "
                        f"run it with; left for {interp}"
                    )
        elif is_sh:
            body = "".join(
                f'if [ "$1" {cond} ]; then\n(\n{b.rstrip(chr(10))}\n)\nfi\n' for cond, b in bodies
            )
        else:
            body = bodies[-1][1] if parts[-1][1].strip() else ""
            if len(bodies) > 1 or not body:
                spec.notes.append(
                    f"{section}: upgrade script for {interp} cannot be told apart from install "
                    "in rpm; dropped"
                )
            if not body:
                continue
        spec.scripts[section] = body
        head = section
        if not section_sh:
            if not _usable_interp(section_interp):
                spec.notes.append(
                    f"{section}: interpreter {section_interp!r} not usable by rpm; used /bin/sh"
                )
            else:
                head += f" -p {section_interp}"
        lines += [f"{head} -f {work / 'scripts' / section.lstrip('%')}", ""]
    return lines


def _files_lines(files: list[FileEntry], notes: list[str]) -> list[str]:
    lines: list[str] = []
    not_owned: list[str] = []
    fixed_ids: set[str] = set()
    for e in files:
        if e.kind is FileKind.DIR and is_system_dir(e.path):
            not_owned.append(e.path)
            continue
        owner, group = e.owner, e.group
        for who in (owner, group):
            if not _ID_OK.match(who):
                fixed_ids.add(who)
        owner = owner if _ID_OK.match(owner) else "root"
        group = group if _ID_OK.match(group) else "root"
        mode = "-" if e.kind is FileKind.SYMLINK else f"{e.mode & 0o7777:04o}"
        quoted = _macro_escape(e.path.replace("\\", "\\\\").replace('"', '\\"'))
        prefix = ""
        if e.kind is FileKind.DIR:
            prefix = "%dir "
        elif e.is_config and e.kind is not FileKind.SYMLINK:
            prefix = "%config(noreplace) "
        lines.append(f'{prefix}%attr({mode},{owner},{group}) "{quoted}"')
    if not_owned:
        notes.append(
            "system directories left to the base system, not owned by this rpm: "
            + ", ".join(not_owned)
        )
    if fixed_ids:
        notes.append(
            "owners/groups rpm cannot name were set to root: " + ", ".join(sorted(fixed_ids))
        )
    return lines


READER = RpmReader()
WRITER = RpmWriter()
