"""Run the tarball's install.sh / uninstall.sh for real, as a normal user,
into a temporary PREFIX, with every POSIX shell available on this machine."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest

from transpose.formats import WriteOptions
from transpose.formats.tarball import WRITER
from transpose.model import FileEntry, FileKind, Package

SHELLS = [s for s in ("sh", "dash", "bash") if shutil.which(s)]
if shutil.which("busybox"):
    SHELLS.append("busybox sh")


def test_required_shells_are_present() -> None:
    """CI sets TRANSPOSE_REQUIRE_SHELLS so a missing dash or busybox fails
    loudly instead of silently shrinking the matrix."""
    want = os.environ.get("TRANSPOSE_REQUIRE_SHELLS", "").split()
    have = {s.split()[0] for s in SHELLS}
    assert not [s for s in want if s not in have], f"missing shells: {want} vs {sorted(have)}"


def _unpack(pkg: Package, tmp: Path) -> Path:
    out = WRITER.write(pkg, WriteOptions(out_dir=tmp / "dist"))
    with tarfile.open(out) as t:
        t.extractall(tmp / "unpacked", filter="tar")
    return next((tmp / "unpacked").iterdir())


@pytest.mark.parametrize("shell", SHELLS)
def test_install_and_uninstall(sample_package: Package, tmp_path: Path, shell: str) -> None:
    root = sample_package.payload_root
    assert root is not None
    (root / "usr/share/doc/hello/with space.txt").write_text("spaces ok\n")
    sample_package.files.append(
        FileEntry("/usr/share/doc/hello/with space.txt", FileKind.FILE, 0o640, size=10)
    )
    top = _unpack(sample_package, tmp_path)
    prefix = tmp_path / "prefix"
    env = {**os.environ, "PREFIX": str(prefix)}
    run = [*shell.split(), str(top / "install.sh")]
    subprocess.run(run, check=True, env=env, capture_output=True)

    hello = prefix / "usr/bin/hello"
    assert hello.read_text().endswith("echo hello\n")
    assert stat.S_IMODE(hello.stat().st_mode) == 0o755
    assert (prefix / "usr/bin/hi").is_symlink() and os.readlink(prefix / "usr/bin/hi") == "hello"
    spaced = prefix / "usr/share/doc/hello/with space.txt"
    assert stat.S_IMODE(spaced.stat().st_mode) == 0o640
    assert (prefix / "etc/hello.conf").exists()
    assert subprocess.run([str(hello)], capture_output=True, text=True).stdout == "hello\n"

    subprocess.run([*shell.split(), str(top / "uninstall.sh")], check=True, env=env)
    assert not hello.exists() and not (prefix / "usr/bin/hi").is_symlink()
    assert not (prefix / "usr").exists()  # directories it created are removed when empty


def test_install_refuses_root_prefix_as_user(sample_package: Package, tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("running as root")
    top = _unpack(sample_package, tmp_path)
    env = {k: v for k, v in os.environ.items() if k != "PREFIX"}
    r = subprocess.run(["sh", str(top / "install.sh")], env=env, capture_output=True, text=True)
    assert r.returncode == 1 and "sudo" in r.stderr


def test_install_keeps_existing_dirs(sample_package: Package, tmp_path: Path) -> None:
    top = _unpack(sample_package, tmp_path)
    prefix = tmp_path / "prefix"
    (prefix / "usr/bin").mkdir(parents=True)
    (prefix / "usr/bin").chmod(0o750)
    (prefix / "usr/bin/keep").write_text("mine")
    env = {**os.environ, "PREFIX": str(prefix)}
    subprocess.run(["sh", str(top / "install.sh")], check=True, env=env, capture_output=True)
    assert stat.S_IMODE((prefix / "usr/bin").stat().st_mode) == 0o750
    subprocess.run(["sh", str(top / "uninstall.sh")], check=True, env=env, capture_output=True)
    assert (prefix / "usr/bin/keep").read_text() == "mine"  # not ours, not removed
