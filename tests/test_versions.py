"""Pre- and post-release markers keep their order on every target."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from transpose import convert
from transpose.model import Dependency, Format, Package, Relation
from transpose.versions import retarget, translate

APK_FIXTURE = Path(__file__).parent / "fixtures" / "apk" / "hello-fixture-2.10_rc1-r3.apk"

CASES = [
    # (version, source, target, expected)
    ("2.10_rc1", Format.APK, Format.DEB, "2.10~rc1"),
    ("2.10_rc1", Format.APK, Format.RPM, "2.10~rc1"),
    ("2.10_rc1", Format.APK, Format.ARCH, "2.10rc1"),
    ("2.10_p1", Format.APK, Format.DEB, "2.10+p1"),
    ("2.10_p1", Format.APK, Format.RPM, "2.10+p1"),
    ("1.0^20230101git", Format.RPM, Format.DEB, "1.0+20230101git"),
    ("1.0^20230101git", Format.RPM, Format.APK, "1.0_git20230101"),
    ("1.0^20230101git", Format.RPM, Format.ARCH, "1.0+p20230101git"),
    ("1.0+20230101", Format.DEB, Format.RPM, "1.0+p20230101"),
    ("1.0~20230101", Format.DEB, Format.ARCH, "1.0pre20230101"),
    ("1.0~rc2", Format.DEB, Format.APK, "1.0_rc2"),
    ("1.2+dfsg", Format.DEB, Format.APK, "1.2_p"),
    ("1.0rc1", Format.ARCH, Format.DEB, "1.0~rc1"),
    ("v1.2", Format.DEB, Format.APK, "1.2"),
    ("1.2.3", Format.DEB, Format.RPM, "1.2.3"),
    ("2.10_rc1", Format.APK, Format.APK, "2.10_rc1"),
    ("2.10_rc1", Format.APK, Format.TARBALL, "2.10_rc1"),
]


@pytest.mark.parametrize(("version", "source", "target", "want"), CASES)
def test_translate(version: str, source: Format, target: Format, want: str) -> None:
    assert translate(version, source, target) == want


def _dpkg_lt(a: str, b: str) -> bool:
    return subprocess.run(["dpkg", "--compare-versions", a, "lt", b], check=False).returncode == 0


def _vercmp(a: str, b: str) -> int:
    out = subprocess.run(["vercmp", a, b], capture_output=True, text=True, check=True).stdout
    return int(out)


# (source version, source format, the release it comes before, the one it comes after)
ORDER = [
    ("2.10_rc1", Format.APK, "2.10", "2.9"),
    ("2.10_p1", Format.APK, "2.10.1", "2.10"),
    ("1.0^20230101git", Format.RPM, "1.0.1", "1.0"),
    ("1.0~20230101", Format.DEB, "1.0", "0.9"),
]


@pytest.mark.skipif(shutil.which("dpkg") is None, reason="needs dpkg")
@pytest.mark.parametrize(("version", "source", "before", "after"), ORDER)
def test_order_under_dpkg(version: str, source: Format, before: str, after: str) -> None:
    v = translate(version, source, Format.DEB)
    assert _dpkg_lt(f"{v}-1", f"{before}-1") and _dpkg_lt(f"{after}-1", f"{v}-1")


@pytest.mark.skipif(shutil.which("vercmp") is None, reason="needs pacman's vercmp")
@pytest.mark.parametrize(("version", "source", "before", "after"), ORDER)
def test_order_under_vercmp(version: str, source: Format, before: str, after: str) -> None:
    v = translate(version, source, Format.ARCH)
    assert _vercmp(v, before) == -1 and _vercmp(v, after) == 1


@pytest.mark.parametrize(("version", "source", "before", "after"), ORDER)
def test_order_under_rpm(version: str, source: Format, before: str, after: str) -> None:
    rpm = pytest.importorskip("rpm")
    v = translate(version, source, Format.RPM)
    assert rpm.labelCompare(("0", v, "1"), ("0", before, "1")) == -1
    assert rpm.labelCompare(("0", v, "1"), ("0", after, "1")) == 1


def test_retarget_rewrites_relations_and_notes() -> None:
    pkg = Package(
        name="x",
        version="2.10_rc1",
        source_format=Format.APK,
        relations={
            Relation.DEPENDS: [
                Dependency("lib", ">=", "1.0_rc1-r2", (Dependency("other", ">=", "2.0_p3"),))
            ]
        },
    )
    retarget(pkg, Format.DEB)
    assert pkg.version == "2.10~rc1"
    dep = pkg.relations[Relation.DEPENDS][0]
    assert dep.version == "1.0~rc1-r2" and dep.alternatives[0].version == "2.0+p3"
    assert any("sorts the same way" in n for n in pkg.info)


@pytest.mark.parametrize(
    ("to", "name"),
    [
        ("debian:12", "hello-fixture_2.10~rc1-3_amd64.deb"),
        ("arch:rolling", "hello-fixture-2.10rc1-3-x86_64.pkg.tar.zst"),
    ],
)
def test_apk_fixture_pre_release_through_the_pipeline(to: str, name: str) -> None:
    with convert.prepare(APK_FIXTURE, to) as plan:
        assert plan.output_path(Path("/o")).name == name
