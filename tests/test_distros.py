from __future__ import annotations

from pathlib import Path

import pytest

from transpose import distros
from transpose.model import Format, TransposeError


@pytest.mark.parametrize(
    "name,canon",
    [
        ("amd64", "x86_64"),
        ("x86_64", "x86_64"),
        ("arm64", "aarch64"),
        ("all", "noarch"),
        ("any", "noarch"),
        ("armhf", "armv7"),
        ("weird", "weird"),
    ],
)
def test_canonical_arch(name: str, canon: str) -> None:
    assert distros.canonical_arch(name) == canon


def test_arch_for() -> None:
    assert distros.arch_for("x86_64", Format.DEB) == "amd64"
    assert distros.arch_for("noarch", Format.ARCH) == "any"


def test_get_and_unknown() -> None:
    assert distros.get("ubuntu:24.04").format is Format.DEB
    with pytest.raises(TransposeError):
        distros.get("nope:1")


def test_detect_host(tmp_path: Path) -> None:
    f = tmp_path / "os-release"
    f.write_text('ID=rocky\nVERSION_ID="9.4"\nID_LIKE="rhel centos fedora"\n')
    host = distros.detect_host(f)
    assert host is not None and host.key == "rhel:9"
    f.write_text("ID=endeavouros\nID_LIKE=arch\n")
    host = distros.detect_host(f)
    assert host is not None and host.key == "arch:rolling"
