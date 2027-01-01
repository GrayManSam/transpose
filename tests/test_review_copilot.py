"""Regression tests for the 2027-01-01 cross-vendor review (Copilot via First Chair)."""

from __future__ import annotations

import gzip
import io
import json
import os
import subprocess
import tarfile
from pathlib import Path

import pytest

from transpose import cli, convert, distros, safety
from transpose.formats import WriteOptions, _tar, detect
from transpose.formats.tarball import READER, WRITER
from transpose.model import (
    Dependency,
    FileEntry,
    FileKind,
    Package,
    TransposeError,
    UnsafePackageError,
)


def _add(t: tarfile.TarFile, name: str, data: bytes | None = None, **kw: object) -> None:
    ti = tarfile.TarInfo(name)
    for k, v in kw.items():
        setattr(ti, k, v)
    if data is not None:
        ti.size = len(data)
    t.addfile(ti, io.BytesIO(data) if data is not None else None)


def _unpacked(pkg: Package, tmp: Path) -> Path:
    out = WRITER.write(pkg, WriteOptions(out_dir=tmp / "dist"))
    with tarfile.open(out) as t:
        t.extractall(tmp / "u", filter="tar")
    return next((tmp / "u").iterdir())


def _sh(
    top: Path, script: str, env: dict[str, str], **kw: object
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", str(top / script)], env={**os.environ, **env}, capture_output=True, text=True, **kw
    )  # type: ignore[call-overload,no-any-return]


# #5 ─ unknown owner must not become a setuid-root binary ───────────────────


def test_attrs_fallback_strips_setuid(sample_package: Package, tmp_path: Path) -> None:
    """Pretend to be root (fake ``id``), with a ``chown`` that only knows 0:0,
    and check the installed file really loses its setuid bit."""
    root = sample_package.payload_root
    assert root is not None
    (root / "usr/bin/su2").write_text("s")
    sample_package.files.append(
        FileEntry("/usr/bin/su2", FileKind.FILE, 0o4755, owner="nosuchuser", size=1)
    )
    top = _unpacked(sample_package, tmp_path)
    fake = tmp_path / "fakebin"
    fake.mkdir()
    (fake / "id").write_text("#!/bin/sh\necho 0\n")
    (fake / "chown").write_text('#!/bin/sh\n[ "$2" = 0:0 ] || [ "$2" = root:root ]\n')
    for f in fake.iterdir():
        f.chmod(0o755)
    prefix = tmp_path / "pfx"
    env = {"PREFIX": str(prefix), "PATH": f"{fake}:{os.environ['PATH']}"}
    r = _sh(top, "install.sh", env)
    assert r.returncode == 0, r.stderr
    assert "nosuchuser" in r.stderr
    assert (prefix / "usr/bin/su2").stat().st_mode & 0o7777 == 0o755
    assert (prefix / "usr/bin/hello").stat().st_mode & 0o7777 == 0o755


# #6 ─ an existing directory where a file goes is a conflict ────────────────


def test_install_refuses_file_over_existing_directory(
    sample_package: Package, tmp_path: Path
) -> None:
    top = _unpacked(sample_package, tmp_path)
    prefix = tmp_path / "pfx"
    (prefix / "usr/bin/hello").mkdir(parents=True)
    r = _sh(top, "install.sh", {"PREFIX": str(prefix)})
    assert r.returncode != 0 and "conflict" in r.stderr
    assert (prefix / "usr/bin/hello").is_dir()


# #11/#12 ─ umask, synthesized parents, config files, re-runs ───────────────


def test_install_uses_umask_022_and_records_parents(
    sample_package: Package, tmp_path: Path
) -> None:
    sample_package.files = [f for f in sample_package.files if f.kind is not FileKind.DIR]
    top = _unpacked(sample_package, tmp_path)
    prefix = tmp_path / "pfx"
    r = subprocess.run(
        ["sh", "-c", f'umask 077; sh "{top / "install.sh"}"'],
        env={**os.environ, "PREFIX": str(prefix)},
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    assert (prefix / "usr/share/doc").stat().st_mode & 0o777 == 0o755
    _sh(top, "uninstall.sh", {"PREFIX": str(prefix)})
    assert not (prefix / "usr").exists()


def test_existing_config_file_is_kept(sample_package: Package, tmp_path: Path) -> None:
    top = _unpacked(sample_package, tmp_path)
    prefix = tmp_path / "pfx"
    (prefix / "etc").mkdir(parents=True)
    (prefix / "etc/hello.conf").write_text("edited by the user\n")
    r = _sh(top, "install.sh", {"PREFIX": str(prefix)})
    assert r.returncode == 0, r.stderr
    assert (prefix / "etc/hello.conf").read_text() == "edited by the user\n"
    assert (prefix / "etc/hello.conf.transpose-new").read_text() == "greeting=hi\n"
    _sh(top, "uninstall.sh", {"PREFIX": str(prefix)})
    assert (prefix / "etc/hello.conf").read_text() == "edited by the user\n"


def test_reinstall_keeps_records(sample_package: Package, tmp_path: Path) -> None:
    top = _unpacked(sample_package, tmp_path)
    prefix = tmp_path / "pfx"
    assert _sh(top, "install.sh", {"PREFIX": str(prefix)}).returncode == 0
    assert _sh(top, "install.sh", {"PREFIX": str(prefix)}).returncode == 0
    _sh(top, "uninstall.sh", {"PREFIX": str(prefix)})
    assert not (prefix / "usr").exists()


# #8 ─ text that writers embed cannot carry line breaks or controls ─────────


@pytest.mark.parametrize("name", ["foo\n%post", "a b", "x\x00", "tab\there"])
def test_dependency_names_are_plain(name: str) -> None:
    with pytest.raises(ValueError):
        Dependency(name)


def test_dependency_versions_are_plain() -> None:
    with pytest.raises(ValueError):
        Dependency("foo", ">=", "1\nRequires: evil")


@pytest.mark.parametrize(
    "field,value",
    [
        ("summary", "one\nline"),
        ("license", "MIT\nX-Evil: 1"),
        ("url", "https://x\r\n"),
        ("maintainer", "a\x07b"),
    ],
)
def test_single_line_fields_are_checked(sample_package: Package, field: str, value: str) -> None:
    setattr(sample_package, field, value)
    with pytest.raises(UnsafePackageError):
        safety.check_identity(sample_package)


def test_description_may_have_lines_but_no_controls(sample_package: Package) -> None:
    sample_package.description = "para one\n\npara two\twith tab"
    safety.check_identity(sample_package)
    sample_package.description = "bell\x07"
    with pytest.raises(UnsafePackageError):
        safety.check_identity(sample_package)


def test_script_interpreter_must_be_absolute(sample_package: Package) -> None:
    sample_package.scripts.interpreter = "sh -c 'evil'"
    with pytest.raises(UnsafePackageError):
        safety.check_identity(sample_package)


def test_rpm_caret_versions_are_allowed(sample_package: Package) -> None:
    sample_package.version = "1.0^20240101git"
    safety.check_identity(sample_package)


# #9/#10 ─ staging robustness ───────────────────────────────────────────────


def test_symlink_loop_is_clean(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        _add(t, "a", type=tarfile.SYMTYPE, linkname="a")
        _add(t, "a/x", b"x")
    buf.seek(0)
    with tarfile.open(fileobj=buf) as t, pytest.raises(UnsafePackageError):
        _tar.stage_members(t, tmp_path / "root")


def test_tar_owner_names_and_mtime_are_sanitised(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        _add(t, "f", b"x", uname="root\nevil", gname="", uid=7, gid=0, mtime=2**50)
    buf.seek(0)
    with tarfile.open(fileobj=buf) as t:
        (e,) = _tar.stage_members(t, tmp_path / "root")
    assert e.owner == "7" and e.group == "root"
    assert 0 <= e.mtime <= 2**40


# #13 ─ corrupt archives are clean errors ───────────────────────────────────


def test_truncated_tarball_is_clean(sample_package: Package, tmp_path: Path) -> None:
    good = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "o"))
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(good.read_bytes()[: good.stat().st_size // 2])
    with pytest.raises(TransposeError):
        READER.read(bad, tmp_path / "s" / "root")


def test_corrupt_gzip_detect_is_clean(tmp_path: Path) -> None:
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(gzip.compress(b"x" * 100)[:20])
    with pytest.raises(TransposeError):
        detect(bad)


def test_deeply_nested_manifest_is_clean(tmp_path: Path) -> None:
    src = tmp_path / "deep.tar"
    data = (
        b'{"transpose_manifest": 1, "name": "p", "version": "1", "x": '
        + b"[" * 100_000
        + b"]" * 100_000
        + b"}"
    )
    with tarfile.open(src, "w") as t:
        _add(t, "top/transpose.json", data)
    with pytest.raises(TransposeError):
        READER.read(src, tmp_path / "s" / "root")


def test_cli_never_prints_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    f = tmp_path / "x.tar"
    f.write_bytes(b"")

    def boom(*_a: object, **_k: object) -> object:
        raise RuntimeError("surprise")

    monkeypatch.setattr(convert, "inspect", boom)
    assert cli.main(["inspect", str(f)]) == cli.EXIT_ERROR
    assert "surprise" in capsys.readouterr().err


# #15 ─ the reader keeps its scratch space private ──────────────────────────


def test_reader_does_not_leave_raw_next_to_staging(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "o"))
    parent = tmp_path / "s"
    (parent / "raw").mkdir(parents=True)
    (parent / "raw" / "unrelated").write_text("mine")
    READER.read(out, parent / "root")
    assert sorted(p.name for p in parent.iterdir()) == ["raw", "root"]
    assert [p.name for p in (parent / "raw").iterdir()] == ["unrelated"]


# #16/#17 ─ arch aliases and host detection ─────────────────────────────────


@pytest.mark.parametrize(
    "name,canon",
    [
        ("i386", "i686"),
        ("i586", "i686"),
        ("armv7l", "armv7"),
        ("loong64", "loong64"),
        ("loongarch64", "loong64"),
    ],
)
def test_arch_aliases(name: str, canon: str) -> None:
    assert distros.canonical_arch(name) == canon


def test_unknown_arch_is_reported(sample_package: Package, tmp_path: Path) -> None:
    sample_package.arch = "pdp11"
    src = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "in"))
    with convert.prepare(src, "ubuntu:24.04", work_dir=tmp_path) as plan:
        assert any("pdp11" in n for n in plan.package.notes)


@pytest.mark.parametrize(
    "text,key",
    [
        ('ID=raspbian\nID_LIKE=debian\nVERSION_ID="12"\n', "debian:12"),
        ('ID=ol\nID_LIKE="fedora"\nVERSION_ID="9.4"\nPLATFORM_ID="platform:el9"\n', "rhel:9"),
    ],
)
def test_detect_more_derivatives(tmp_path: Path, text: str, key: str) -> None:
    f = tmp_path / "os-release"
    f.write_text(text)
    host = distros.detect_host(f)
    assert host is not None and host.key == key


def test_detect_host_falls_back_to_usr_lib(tmp_path: Path) -> None:
    usr_lib = tmp_path / "usr-lib-os-release"
    usr_lib.write_text("ID=fedora\nVERSION_ID=43\n")
    host = distros.detect_host(tmp_path / "missing", fallback=usr_lib)
    assert host is not None and host.key == "fedora:43"


# #19 ─ privilege-relevant payload is surfaced ──────────────────────────────


def test_setuid_and_non_root_owners_are_noted(sample_package: Package, tmp_path: Path) -> None:
    root = sample_package.payload_root
    assert root is not None
    (root / "usr/bin/su2").write_text("s")
    sample_package.files.append(FileEntry("/usr/bin/su2", FileKind.FILE, 0o4755, size=1))
    (root / "var").mkdir()
    sample_package.files.append(FileEntry("/var", FileKind.DIR, 0o755, owner="svc"))
    src = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "in"))
    with convert.prepare(src, "tarball", work_dir=tmp_path) as plan:
        notes = " ".join(plan.package.notes)
    assert "setuid" in notes and "/usr/bin/su2" in notes and "svc" in notes


# #20 ─ writer-side defences tested on their own ────────────────────────────


def test_writer_alone_refuses_symlink_listed_as_file(
    sample_package: Package, tmp_path: Path
) -> None:
    root = sample_package.payload_root
    assert root is not None
    secret = tmp_path / "secret"
    secret.write_text("TOP SECRET")
    (root / "leak").symlink_to(secret)
    sample_package.files.append(FileEntry("/leak", FileKind.FILE, 0o644))
    with pytest.raises(UnsafePackageError):
        WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "o"))
    for leftover in (tmp_path / "o").glob("*.tar.gz"):  # a partial file must not hold the secret
        assert b"TOP SECRET" not in leftover.read_bytes()


# #27/#28 ─ small contract fixes ────────────────────────────────────────────


def test_installed_size_counts_hardlink_copies(sample_package: Package) -> None:
    before = sample_package.installed_size()
    sample_package.files.append(FileEntry("/usr/bin/hello2", FileKind.HARDLINK, 0o755, size=21))
    assert sample_package.installed_size() == before + 21


@pytest.mark.parametrize(
    "extra",
    [
        {"transpose_manifest": True},
        {"files": [{"path": "/x", "kind": "dir", "mode": 493, "is_config": "false"}]},
    ],
)
def test_manifest_types_are_strict(tmp_path: Path, extra: dict[str, object]) -> None:
    m: dict[str, object] = {"transpose_manifest": 1, "name": "p", "version": "1", "arch": "noarch"}
    m.update(extra)
    src = tmp_path / "m.tar"
    with tarfile.open(src, "w") as t:
        _add(t, "top/transpose.json", json.dumps(m).encode())
    with pytest.raises(TransposeError):
        READER.read(src, tmp_path / "s" / "root")


def test_defaults_come_from_data() -> None:
    from transpose.model import Format

    data = distros._data()
    assert data["defaults"]["deb"] == distros.default_for(Format.DEB).key  # type: ignore[union-attr]
    assert "host_aliases" in data and "family_fallbacks" in data
