"""Shared fixtures. `sample_package` builds a small staged Package in a temp
dir, so format tests can round-trip without any real distro package."""

from __future__ import annotations

from pathlib import Path

import pytest

from transpose.model import Dependency, FileEntry, FileKind, Package, Relation, Scriptlets


@pytest.fixture
def sample_package(tmp_path: Path) -> Package:
    root = tmp_path / "root"
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/share/doc/hello").mkdir(parents=True)
    (root / "etc").mkdir()
    (root / "usr/bin/hello").write_text("#!/bin/sh\necho hello\n")
    (root / "usr/share/doc/hello/README").write_text("hello docs\n")
    (root / "etc/hello.conf").write_text("greeting=hi\n")
    (root / "usr/bin/hi").symlink_to("hello")

    def size(rel: str) -> int:
        return (root / rel).stat().st_size

    files = [
        FileEntry("/etc", FileKind.DIR, 0o755),
        FileEntry(
            "/etc/hello.conf", FileKind.FILE, 0o644, size=size("etc/hello.conf"), is_config=True
        ),
        FileEntry("/usr", FileKind.DIR, 0o755),
        FileEntry("/usr/bin", FileKind.DIR, 0o755),
        FileEntry("/usr/bin/hello", FileKind.FILE, 0o755, size=size("usr/bin/hello")),
        FileEntry("/usr/bin/hi", FileKind.SYMLINK, 0o777, link_target="hello"),
        FileEntry("/usr/share", FileKind.DIR, 0o755),
        FileEntry("/usr/share/doc", FileKind.DIR, 0o755),
        FileEntry("/usr/share/doc/hello", FileKind.DIR, 0o755),
        FileEntry(
            "/usr/share/doc/hello/README",
            FileKind.FILE,
            0o644,
            size=size("usr/share/doc/hello/README"),
        ),
    ]
    return Package(
        name="hello",
        version="1.2.3",
        release="1",
        arch="x86_64",
        summary="Say hello",
        description="A tiny test package.\nSecond line.",
        license="MIT",
        url="https://example.org/hello",
        maintainer="Test <test@example.org>",
        relations={
            Relation.DEPENDS: [
                Dependency("glibc", ">=", "2.31"),
                Dependency("bash", alternatives=(Dependency("dash"),)),
            ],
            Relation.PROVIDES: [Dependency("greeter")],
        },
        scripts=Scriptlets(post_install="echo installed\n"),
        files=files,
        payload_root=root,
    )
