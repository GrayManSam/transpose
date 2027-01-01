from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from transpose import safety
from transpose.formats._tar import stage_members
from transpose.model import UnsafePackageError


@pytest.mark.parametrize(
    "name,expected",
    [
        ("./usr/bin/x", "/usr/bin/x"),
        ("usr/bin/x", "/usr/bin/x"),
        ("/usr//bin/./x", "/usr/bin/x"),
        ("./", "/"),
    ],
)
def test_normalize(name: str, expected: str) -> None:
    assert safety.normalize_member(name) == expected


@pytest.mark.parametrize("name", ["../etc/passwd", "usr/../../x", "a\x00b"])
def test_normalize_refuses_escape(name: str) -> None:
    with pytest.raises(UnsafePackageError):
        safety.normalize_member(name)


def _tar(members: list[tuple[tarfile.TarInfo, bytes | None]]) -> tarfile.TarFile:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for ti, data in members:
            t.addfile(ti, io.BytesIO(data) if data is not None else None)
    buf.seek(0)
    return tarfile.open(fileobj=buf, mode="r")


def test_symlink_then_write_is_refused(tmp_path: Path) -> None:
    link = tarfile.TarInfo("./evil")
    link.type = tarfile.SYMTYPE
    link.linkname = str(tmp_path.parent)
    f = tarfile.TarInfo("./evil/owned")
    f.size = 2
    with pytest.raises(UnsafePackageError):
        stage_members(_tar([(link, None), (f, b"hi")]), tmp_path / "root")


def test_device_node_is_refused(tmp_path: Path) -> None:
    dev = tarfile.TarInfo("./dev/sda")
    dev.type = tarfile.BLKTYPE
    with pytest.raises(UnsafePackageError):
        stage_members(_tar([(dev, None)]), tmp_path / "root")


def test_budget_stops_bombs() -> None:
    b = safety.ExtractBudget(max_total=10)
    b.take(5)
    with pytest.raises(UnsafePackageError):
        b.take(6)
