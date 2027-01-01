"""Tar input limits: extended headers bounded before tarfile reads them, special
members refused wherever they appear."""

from __future__ import annotations

import io
import tarfile
import tracemalloc
from pathlib import Path

import pytest

from transpose.formats._tar import EXT_HEADER_MAX, NAME_MAX, open_tar_limited, stage_members
from transpose.formats.tarball import READER as TARBALL_READER
from transpose.model import TransposeError, UnsafePackageError


def _tar_gz(name: str, fmt: int) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz", format=fmt) as tar:
        info = tarfile.TarInfo(name)
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    return raw.getvalue()


@pytest.mark.parametrize("fmt", [tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
def test_huge_longname_is_refused_before_it_is_read(fmt: int) -> None:
    blob = _tar_gz("a" * (8 * 1024**2), fmt)
    tracemalloc.start()
    try:
        with (
            pytest.raises(UnsafePackageError, match="extended header"),
            open_tar_limited(io.BytesIO(blob)) as tar,
        ):
            tar.getmembers()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < EXT_HEADER_MAX  # the 8 MiB name never reached memory


@pytest.mark.parametrize("fmt", [tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
def test_name_longer_than_path_max_is_refused(fmt: int) -> None:
    blob = _tar_gz("d/" * NAME_MAX, fmt)
    with (
        pytest.raises(UnsafePackageError, match="name longer"),
        open_tar_limited(io.BytesIO(blob)) as tar,
    ):
        tar.getmembers()


def test_normal_long_name_still_reads() -> None:
    name = "usr/share/doc/" + "x" * 200
    with open_tar_limited(io.BytesIO(_tar_gz(name, tarfile.GNU_FORMAT))) as tar:
        assert [m.name for m in tar.getmembers()] == [name]


def test_longname_bomb_through_a_reader(tmp_path: Path) -> None:
    src = tmp_path / "hello-1.0.tar.gz"
    src.write_bytes(_tar_gz("a" * (8 * 1024**2), tarfile.GNU_FORMAT))
    with pytest.raises(TransposeError):
        TARBALL_READER.read(src, tmp_path / "stage" / "root")


def test_device_node_is_refused_even_when_skipped(tmp_path: Path) -> None:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        dev = tarfile.TarInfo("./dev-null")
        dev.type = tarfile.CHRTYPE
        tar.addfile(dev)
    raw.seek(0)
    with (
        tarfile.open(fileobj=raw, mode="r|") as tar,
        pytest.raises(UnsafePackageError),
    ):
        stage_members(tar, tmp_path / "root", skip=lambda _p: True)
