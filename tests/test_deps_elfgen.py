"""Build tiny synthetic ELF images for tests (no compiler needed).

The image has one PT_LOAD mapping the whole file at ``BASE``, an optional
PT_INTERP, and a PT_DYNAMIC with DT_NEEDED/DT_SONAME/DT_VERNEED entries, which
is all :mod:`transpose.deps.elf` reads. Layout follows the System V gABI.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence

BASE = 0x400000
EM_X86_64, EM_386, EM_AARCH64, EM_PPC64, EM_S390 = 62, 3, 183, 21, 22


def build_elf(
    *,
    bits: int = 64,
    little: bool = True,
    machine: int = EM_X86_64,
    interp: str = "/lib64/ld-linux-x86-64.so.2",
    needed: tuple[str, ...] = ("libc.so.6",),
    soname: str = "",
    verneed: Mapping[str, Sequence[str]] | None = None,
    dynamic: bool = True,
    elf_type: int = 3,  # ET_DYN
) -> bytes:
    e = "<" if little else ">"
    w = "I" if bits == 32 else "Q"
    ehsize = 52 if bits == 32 else 64
    phent = 32 if bits == 32 else 56
    verneed = verneed or {}

    strtab = bytearray(b"\0")

    def s(text: str) -> int:
        off = len(strtab)
        strtab.extend(text.encode() + b"\0")
        return off

    needed_offs = [s(n) for n in needed]
    soname_off = s(soname) if soname else -1
    files = [(s(f), [s(v) for v in vs]) for f, vs in verneed.items()]

    phnum = 1 + (1 if interp else 0) + (1 if dynamic else 0)
    off = ehsize + phnum * phent
    interp_off = off
    interp_bytes = interp.encode() + b"\0" if interp else b""
    off += len(interp_bytes)
    strtab_off = off
    off += len(strtab)
    off = (off + 7) & ~7
    vn_off = off
    vn = bytearray()
    for i, (file_name, vers) in enumerate(files):
        last = i == len(files) - 1
        size = 16 + 16 * len(vers)
        vn += struct.pack(f"{e}HHIII", 1, len(vers), file_name, 16, 0 if last else size)
        for j, name in enumerate(vers):
            nxt = 0 if j == len(vers) - 1 else 16
            vn += struct.pack(f"{e}IHHII", 0, 0, 0, name, nxt)
    off += len(vn)
    dyn_off = off
    tags: list[tuple[int, int]] = [(1, n) for n in needed_offs]
    if soname_off >= 0:
        tags.append((14, soname_off))
    tags += [(5, BASE + strtab_off), (10, len(strtab))]
    if files:
        tags += [(0x6FFFFFFE, BASE + vn_off), (0x6FFFFFFF, len(files))]
    tags.append((0, 0))
    dyn_fmt = f"{e}iI" if bits == 32 else f"{e}qQ"
    dyn = b"".join(struct.pack(dyn_fmt, t, v) for t, v in tags)
    total = dyn_off + (len(dyn) if dynamic else 0)

    ident = b"\x7fELF" + bytes([1 if bits == 32 else 2, 1 if little else 2, 1]) + bytes(9)
    t = elf_type
    ehdr = ident + struct.pack(
        f"{e}HHI{w}{w}{w}IHHHHHH", t, machine, 1, 0, ehsize, 0, 0, ehsize, phent, phnum, 0, 0, 0
    )

    def ph(p_type: int, offset: int, size: int) -> bytes:
        vaddr = BASE + offset
        if bits == 32:
            return struct.pack(f"{e}IIIIIIII", p_type, offset, vaddr, vaddr, size, size, 4, 1)
        return struct.pack(f"{e}IIQQQQQQ", p_type, 4, offset, vaddr, vaddr, size, size, 1)

    phdrs = ph(1, 0, total)
    if interp:
        phdrs += ph(3, interp_off, len(interp_bytes))
    if dynamic:
        phdrs += ph(2, dyn_off, len(dyn))
    image = bytearray(ehdr + phdrs + interp_bytes + strtab)
    image += bytes(vn_off - len(image)) + vn
    if dynamic:
        image += dyn
    return bytes(image)
