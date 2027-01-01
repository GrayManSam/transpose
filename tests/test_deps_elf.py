from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from tests.test_deps_elfgen import EM_386, EM_AARCH64, EM_PPC64, EM_S390, build_elf
from transpose.deps.elf import ElfError, highest_version, is_elf, parse_elf, read_elf

GLIBC_NEEDS = {
    "libc.so.6": ("GLIBC_2.2.5", "GLIBC_2.34", "GLIBC_2.4", "GLIBC_PRIVATE"),
    "libstdc++.so.6": ("GLIBCXX_3.4", "GLIBCXX_3.4.30", "CXXABI_1.3"),
}


@pytest.mark.parametrize(
    "bits,little,machine,arch",
    [
        (64, True, 62, "x86_64"),
        (32, True, EM_386, "i686"),
        (64, True, EM_AARCH64, "aarch64"),
        (64, False, EM_S390, "s390x"),
        (64, True, EM_PPC64, "ppc64le"),
        (32, False, 9999, ""),
    ],
)
def test_classes_and_machines(bits: int, little: bool, machine: int, arch: str) -> None:
    img = build_elf(
        bits=bits,
        little=little,
        machine=machine,
        needed=("libz.so.1", "libc.so.6", "libstdc++.so.6"),
        soname="libfoo.so.2",
        verneed=GLIBC_NEEDS,
    )
    info = parse_elf(img)
    assert (info.bits, info.little_endian, info.arch) == (bits, little, arch)
    assert info.needed == ("libz.so.1", "libc.so.6", "libstdc++.so.6")
    assert info.soname == "libfoo.so.2"
    assert info.interp == "/lib64/ld-linux-x86-64.so.2"
    assert info.glibc == "2.34"
    assert info.glibcxx == "3.4.30"
    assert info.libc == "glibc"


def test_musl_and_static() -> None:
    musl = parse_elf(
        build_elf(interp="/lib/ld-musl-x86_64.so.1", needed=("libc.musl-x86_64.so.1",))
    )
    assert musl.libc == "musl" and musl.glibc == ""
    static = parse_elf(build_elf(interp="", needed=(), dynamic=False))
    assert not static.dynamic and static.libc == "" and static.needed == ()


def test_highest_version() -> None:
    names = ["GLIBC_2.9", "GLIBC_2.17", "GLIBC_PRIVATE", "GLIBCXX_3.4.9"]
    assert highest_version(names, "GLIBC_") == "2.17"
    assert highest_version(names, "GLIBCXX_") == "3.4.9"
    assert highest_version([], "GLIBC_") == ""


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b[:10],  # truncated header
        lambda b: b[:4] + b"\x07" + b[5:],  # bad class
        lambda b: b[:200],  # cut through the dynamic segment
    ],
)
def test_hostile_images_raise(mutate: object) -> None:
    assert callable(mutate)
    img = build_elf(needed=("libz.so.1",) * 8, verneed=GLIBC_NEEDS)
    with pytest.raises(ElfError):
        parse_elf(mutate(img))


def test_string_offset_out_of_range() -> None:
    img = bytearray(build_elf(needed=("libz.so.1",), interp=""))
    # Point DT_STRSZ at 1 byte so the DT_NEEDED name lies outside the string table.
    i = img.find((10).to_bytes(8, "little"))
    img[i + 8 : i + 16] = (1).to_bytes(8, "little")
    with pytest.raises(ElfError):
        parse_elf(bytes(img))


def test_huge_verneed_count_terminates() -> None:
    img = bytearray(build_elf(verneed={"libc.so.6": ("GLIBC_2.2.5",)}))
    # Claim 65535 auxiliary entries, each 16 bytes further on: the walk must end
    # (at a zero vna_next or at the end of the file), never spin.
    vn = img.find(b"\x01\x00\x01\x00")
    img[vn + 2 : vn + 4] = (0xFFFF).to_bytes(2, "little")
    aux = vn + 16
    img[aux + 12 : aux + 16] = (16).to_bytes(4, "little")
    try:
        info = parse_elf(bytes(img))
    except ElfError:
        return
    assert "GLIBC_2.2.5" in info.version_needs


def test_not_elf(tmp_path: Path) -> None:
    p = tmp_path / "script"
    p.write_text("#!/bin/sh\n")
    assert not is_elf(p)
    with pytest.raises(ElfError):
        read_elf(p)


def test_symlinks_are_not_followed(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.write_bytes(build_elf())
    link = tmp_path / "link"
    link.symlink_to(real)
    assert is_elf(real) and not is_elf(link)
    with pytest.raises(ElfError):
        read_elf(link)


def test_fifo_is_not_opened(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    assert not is_elf(fifo)  # would block forever if it were opened
    with pytest.raises(ElfError):
        read_elf(fifo)


HOST = [Path("/usr/bin/ls"), Path("/usr/bin/bash"), Path("/usr/lib64/libc.so.6")]


@pytest.mark.parametrize("path", HOST, ids=str)
def test_host_binaries(path: Path) -> None:
    if not path.is_file():
        pytest.skip(f"{path} not present on this host")
    info = read_elf(path)
    assert info.arch != "" and info.libc == "glibc"
    if path.name == "libc.so.6":
        assert info.soname == "libc.so.6"
    else:
        assert "libc.so.6" in info.needed and info.glibc


@pytest.mark.skipif(shutil.which("readelf") is None, reason="readelf not installed")
def test_matches_readelf(tmp_path: Path) -> None:
    import re
    import subprocess

    path = Path("/usr/bin/ls")
    if not path.is_file():
        pytest.skip("no /usr/bin/ls")
    out = subprocess.run(["readelf", "-dW", path], capture_output=True, text=True).stdout
    expected = tuple(re.findall(r"\(NEEDED\)\s+Shared library: \[(.*?)\]", out))
    assert read_elf(path).needed == expected


def test_needed_entries_are_capped() -> None:
    with pytest.raises(ElfError, match="DT_NEEDED"):
        parse_elf(build_elf(needed=("libz.so.1",) * 5000))


def test_repeated_needed_is_decoded_once() -> None:
    info = parse_elf(build_elf(needed=("libz.so.1", "libc.so.6", "libz.so.1")))
    assert info.needed == ("libz.so.1", "libc.so.6")
