"""SPEC 7: every readable x writable format pair round-trips ``sample_package``.

Each case writes the fixture in the source format, converts it through the
real pipeline (``convert.prepare`` + ``Plan.write``, so dependency mapping runs
for the target format's default distro), reads the result back and checks
what must survive any conversion. A second set asks each format's native tool
to accept a written package, and skips cleanly when the tool is absent.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from transpose import convert
from transpose.formats import WriteOptions, detect, readable, reader_for, writable, writer_for
from transpose.model import FileKind, Format, MissingToolError, Package, Relation

PAIRS = [(src, dst) for src in readable() for dst in writable()]

# install path -> bytes, as the conftest fixture stages them
CONTENT = {
    "/usr/bin/hello": b"#!/bin/sh\necho hello\n",
    "/usr/share/doc/hello/README": b"hello docs\n",
    "/etc/hello.conf": b"greeting=hi\n",
}


def _write(pkg: Package, fmt: Format, out_dir: Path) -> Path:
    try:
        return writer_for(fmt).write(pkg, WriteOptions(out_dir=out_dir))
    except MissingToolError as e:
        pytest.skip(f"{fmt.value} writer needs a tool that is not installed: {e}")


def _entries(pkg: Package) -> set[tuple[str, FileKind, str, bool]]:
    return {
        (f.path, f.kind, f.link_target, f.is_config)
        for f in pkg.files
        if f.kind is not FileKind.DIR
    }


def _tool(name: str) -> str | None:
    return shutil.which(name)


def _run(*argv: str) -> str:
    done = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, f"{argv[0]} failed:\n{done.stdout}\n{done.stderr}"
    return done.stdout


@pytest.mark.parametrize(("src", "dst"), PAIRS, ids=[f"{s.value}-{d.value}" for s, d in PAIRS])
def test_pair_round_trips_sample_package(
    sample_package: Package, tmp_path: Path, src: Format, dst: Format
) -> None:
    source = _write(sample_package, src, tmp_path / "src")
    assert detect(source) is src
    try:
        plan = convert.prepare(source, dst.value, work_dir=tmp_path)
    except MissingToolError as e:
        pytest.skip(str(e))
    with plan:
        try:
            out = plan.write(tmp_path / "out")
        except MissingToolError as e:
            pytest.skip(str(e))
        assert plan.target_format is dst
    assert detect(out) is dst

    back = reader_for(dst).read(out, tmp_path / "back" / "root")
    assert (back.name, back.version, back.release, back.arch) == ("hello", "1.2.3", "1", "x86_64")
    assert _entries(back) == {
        ("/etc/hello.conf", FileKind.FILE, "", True),
        ("/usr/bin/hello", FileKind.FILE, "", False),
        ("/usr/bin/hi", FileKind.SYMLINK, "hello", False),
        ("/usr/share/doc/hello/README", FileKind.FILE, "", False),
    }
    assert back.payload_root is not None
    for path, data in CONTENT.items():
        assert (back.payload_root / path.lstrip("/")).read_bytes() == data, path
    assert "echo installed" in back.scripts.post_install
    assert "greeter" in [d.name for d in back.relations.get(Relation.PROVIDES, [])]
    # Mapped for a distro: format-internal deps from the source are gone. (rpmbuild
    # adds its own rpmlib() requirements to every rpm it builds; those are native.)
    if plan.target is not None and dst is not Format.RPM:
        names = [d.name for d in back.relations.get(Relation.DEPENDS, [])]
        assert not [n for n in names if n.startswith(("rpmlib(", "config("))], names


@pytest.mark.parametrize("fmt", writable(), ids=[f.value for f in writable()])
def test_native_tool_accepts_the_output(
    sample_package: Package, tmp_path: Path, fmt: Format
) -> None:
    """Ask the format's own tool whether it accepts the file (skips when absent)."""
    out = _write(sample_package, fmt, tmp_path / "out")
    if fmt is Format.DEB:
        if not _tool("dpkg-deb"):
            pytest.skip("dpkg-deb not installed")
        info = _run("dpkg-deb", "--field", str(out), "Package", "Version", "Architecture")
        assert "Package: hello" in info and "Version: 1.2.3-1" in info
        assert "./usr/bin/hello" in _run("dpkg-deb", "--contents", str(out))
    elif fmt is Format.RPM:
        if not _tool("rpm"):
            pytest.skip("rpm not installed")
        qf = "%{NAME} %{VERSION} %{RELEASE} %{ARCH}"
        assert _run("rpm", "-qp", "--nosignature", "--qf", qf, str(out)) == "hello 1.2.3 1 x86_64"
        assert "/etc/hello.conf" in _run("rpm", "-qp", "--nosignature", "--configfiles", str(out))
    elif fmt is Format.ARCH:
        if not _tool("bsdtar"):
            pytest.skip("bsdtar not installed")
        listing = _run("bsdtar", "-tvf", str(out))
        assert ".PKGINFO" in listing and "usr/bin/hello" in listing
        if _tool("pacman"):
            info = _run("pacman", "-Qip", str(out))
            assert "hello" in info and "1.2.3-1" in info
    elif fmt is Format.APK:  # apk itself runs in the CI install matrix (unsigned: untrusted)
        if not _tool("bsdtar"):
            pytest.skip("bsdtar not installed")
        listing = _run("bsdtar", "-tvf", str(out))  # reads both concatenated gzip streams
        assert ".PKGINFO" in listing and ".post-install" in listing
        assert "usr/bin/hi -> hello" in listing
    elif fmt is Format.TARBALL:
        if not _tool("tar"):
            pytest.skip("tar not installed")
        assert "hello-1.2.3-1.x86_64/install.sh" in _run("tar", "-tzf", str(out))
