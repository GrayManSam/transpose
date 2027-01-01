from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_deps_elfgen import build_elf
from transpose import cli, convert
from transpose.formats import WriteOptions
from transpose.formats.tarball import WRITER
from transpose.model import Dependency, FileEntry, FileKind, Package, Relation


@pytest.fixture
def glibc238_tarball(tmp_path: Path) -> Path:
    """A tarball package holding one binary that needs glibc 2.38."""
    root = tmp_path / "root"
    (root / "usr/bin").mkdir(parents=True)
    elf = build_elf(needed=("libc.so.6", "libz.so.1"), verneed={"libc.so.6": ("GLIBC_2.38",)})
    (root / "usr/bin/app").write_bytes(elf)
    pkg = Package(
        name="app",
        version="1.0",
        files=[
            FileEntry("/usr", FileKind.DIR, 0o755),
            FileEntry("/usr/bin", FileKind.DIR, 0o755),
            FileEntry("/usr/bin/app", FileKind.FILE, 0o755, size=len(elf)),
        ],
        payload_root=root,
        relations={Relation.DEPENDS: [Dependency("libc6", ">=", "2.34"), Dependency("debconf")]},
    )
    return WRITER.write(pkg, WriteOptions(out_dir=tmp_path))


@pytest.fixture
def fake_write(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[Package]:
    """Replace the writer step so the test does not depend on which writers exist."""
    seen: list[Package] = []

    def write(self: convert.Plan, out_dir: Path, *, keep_scripts: bool = True) -> Path:
        seen.append(self.package)
        return out_dir / "written.pkg"

    monkeypatch.setattr(convert.Plan, "write", write)
    return seen


def test_red_report_blocks_writing(
    glibc238_tarball: Path, fake_write: list[Package], capsys: pytest.CaptureFixture[str]
) -> None:
    code = cli.main(["convert", str(glibc238_tarball), "--to", "ubuntu:20.04"])
    out = capsys.readouterr().out
    assert code == cli.EXIT_RED and fake_write == []
    assert "Target Ubuntu 20.04 LTS: RED" in out
    assert "[red] Needs glibc 2.38, Ubuntu 20.04 LTS has 2.31" in out
    assert "Not written" in out


def test_json_report_with_overrides(
    glibc238_tarball: Path, fake_write: list[Package], capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["convert", str(glibc238_tarball), "--to", "ubuntu:20.04", "--json"]
    argv += ["--drop-dep", "debconf", "--map", "libc6=libc6>=2.31"]
    code = cli.main(argv)
    doc = json.loads(capsys.readouterr().out)
    assert code == cli.EXIT_RED
    assert doc["verdict"] == "red" and doc["blocked"] is True and doc["written"] is None
    assert doc["target"] == "ubuntu:20.04" and doc["source_format"] == "tarball"
    rows = {m["source"]: m for m in doc["mapping"]}
    assert rows["debconf"] == {
        "relation": "depends",
        "source": "debconf",
        "target": None,
        "how": "user",
        "note": "--drop-dep",
    }
    assert rows["libc6 >= 2.34"]["target"] == "libc6 >= 2.31"
    assert rows["libz.so.1"]["how"] == "soname" and rows["libz.so.1"]["target"] == "zlib1g"
    assert any(f["verdict"] == "red" for f in doc["findings"])


def test_force_writes_mapped_package(
    glibc238_tarball: Path, fake_write: list[Package], capsys: pytest.CaptureFixture[str]
) -> None:
    code = cli.main(["convert", str(glibc238_tarball), "--to", "fedora:43", "--json", "--force"])
    doc = json.loads(capsys.readouterr().out)
    assert code == cli.EXIT_OK and doc["written"].endswith("written.pkg")
    assert doc["error"] is None
    (pkg,) = fake_write
    # A tarball is not a deb, so debconf is kept (and reported), not dropped as dpkg machinery.
    deps = [str(d) for d in pkg.relations[Relation.DEPENDS]]
    assert deps == ["glibc >= 2.34", "debconf", "zlib-ng-compat"]
    kept = next(f for f in doc["findings"] if "original names" in f["title"])
    assert kept["verdict"] == "yellow" and "debconf" in kept["detail"]


def test_json_reports_write_errors(
    glibc238_tarball: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from transpose.model import TransposeError

    def fail(self: convert.Plan, out_dir: Path, *, keep_scripts: bool = True) -> Path:
        raise TransposeError("no writer")

    monkeypatch.setattr(convert.Plan, "write", fail)
    code = cli.main(["convert", str(glibc238_tarball), "--to", "fedora:43", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert code == cli.EXIT_ERROR and doc["error"] == "no writer" and doc["written"] is None


def test_bad_map_is_a_clean_error(
    glibc238_tarball: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = cli.main(["convert", str(glibc238_tarball), "--to", "fedora:43", "--map", "nope"])
    assert code == cli.EXIT_ERROR
    assert "--map wants OLD=NEW" in capsys.readouterr().err
