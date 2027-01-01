from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_deps_elfgen import EM_AARCH64, EM_S390, build_elf
from transpose import compat, distros
from transpose.compat import Report, Verdict
from transpose.deps import map_relations
from transpose.model import (
    Dependency,
    FileEntry,
    FileKind,
    Format,
    Package,
    Relation,
    Scriptlets,
)

GLIBC_238 = {"libc.so.6": ("GLIBC_2.2.5", "GLIBC_2.38")}


def _pkg(
    tmp_path: Path,
    files: dict[str, bytes],
    *,
    arch: str = "x86_64",
    fmt: Format = Format.RPM,
    deps: list[Dependency] | None = None,
    scripts: Scriptlets | None = None,
) -> Package:
    root = tmp_path / "root"
    entries: list[FileEntry] = []
    for path, data in files.items():
        p = root / path.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        entries.append(FileEntry(path, FileKind.FILE, 0o755, size=len(data)))
    return Package(
        name="app",
        version="1",
        arch=arch,
        files=entries,
        payload_root=root,
        source_format=fmt,
        relations={Relation.DEPENDS: deps or []},
        scripts=scripts or Scriptlets(),
    )


def _assess(pkg: Package, to: str) -> Report:
    target = distros.get(to)
    return compat.assess(pkg, target, map_relations(pkg, target))


def _titles(report: Report, verdict: Verdict) -> list[str]:
    return [f.title for f in report.findings if f.verdict is verdict]


def test_glibc_too_old_is_red(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path, {"/usr/bin/app": build_elf(verneed=GLIBC_238)})
    report = _assess(pkg, "ubuntu:20.04")
    assert report.verdict is Verdict.RED
    red = next(f for f in report.findings if f.verdict is Verdict.RED)
    assert red.title == "Needs glibc 2.38, Ubuntu 20.04 LTS has 2.31"
    assert red.detail == "/usr/bin/app" and red.fix


@pytest.mark.parametrize("to", ["fedora:43", "ubuntu:24.04", "arch:rolling"])
def test_glibc_new_enough_is_green(tmp_path: Path, to: str) -> None:
    pkg = _pkg(tmp_path, {"/usr/bin/app": build_elf(verneed=GLIBC_238)})
    report = _assess(pkg, to)
    assert any(t.startswith("Needs glibc 2.38") for t in _titles(report, Verdict.GREEN))
    assert Verdict.RED not in {f.verdict for f in report.findings}


def test_glibc_binary_on_musl_is_red_with_alternatives(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path, {"/usr/bin/app": build_elf(verneed=GLIBC_238)})
    report = _assess(pkg, "alpine:3.21")
    red = [f for f in report.findings if f.verdict is Verdict.RED]
    assert len(red) == 1 and "musl" in red[0].title
    assert "gcompat" in red[0].fix and "Flatpak" in red[0].fix and "distrobox" in red[0].fix


def test_musl_binary_on_glibc_is_red(tmp_path: Path) -> None:
    musl = build_elf(interp="/lib/ld-musl-x86_64.so.1", needed=("libc.musl-x86_64.so.1",))
    pkg = _pkg(tmp_path, {"/usr/bin/app": musl}, fmt=Format.APK)
    report = _assess(pkg, "debian:12")
    assert any("musl binaries" in t for t in _titles(report, Verdict.RED))


def test_arch_mismatch_is_red(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path, {"/usr/bin/app": build_elf(machine=EM_AARCH64)}, arch="x86_64")
    assert "Binaries are for aarch64, the package says x86_64" in _titles(
        _assess(pkg, "fedora:43"), Verdict.RED
    )
    noarch = _pkg(tmp_path / "n", {"/usr/bin/app": build_elf()}, arch="noarch")
    assert any("says noarch" in t for t in _titles(_assess(noarch, "fedora:43"), Verdict.RED))


def test_script_only_package_is_green(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path, {"/usr/bin/hello": b"#!/bin/sh\necho hi\n"}, arch="noarch")
    report = _assess(pkg, "alpine:3.21")
    assert report.verdict is Verdict.GREEN
    assert "No compiled code" in _titles(report, Verdict.GREEN)


def test_interpreter_dependency_missing_then_present(tmp_path: Path) -> None:
    files = {
        "/usr/bin/tool": b"#!/usr/bin/env python3.12\nprint(1)\n",
        "/usr/bin/p": b"#!/usr/bin/perl -w\n",
    }
    report = _assess(_pkg(tmp_path, files, arch="noarch"), "debian:12")
    yellow = _titles(report, Verdict.YELLOW)
    assert "Uses python3 but does not depend on it" in yellow
    assert "Uses perl but does not depend on it" in yellow
    ok = _pkg(
        tmp_path / "ok",
        files,
        arch="noarch",
        deps=[Dependency("/usr/bin/python3"), Dependency("perl-interpreter")],
    )
    yellow = _titles(_assess(ok, "debian:12"), Verdict.YELLOW)
    assert not any(t.startswith("Uses ") for t in yellow)

    # bash is Essential on Debian: present everywhere, no dependency needed.
    sh = _pkg(tmp_path / "sh", {"/usr/bin/b": b"#!/bin/bash\n"}, arch="noarch")
    assert not any(t.startswith("Uses ") for t in _titles(_assess(sh, "debian:12"), Verdict.YELLOW))
    assert "Uses bash but does not depend on it" in _titles(
        _assess(sh, "arch:rolling"), Verdict.YELLOW
    )


SCRIPT = """set -e
# rpm -q in a comment is fine
if [ -x /usr/bin/dpkg-query ]; then :; fi
rpm -q foo >/dev/null || true
systemctl --no-reload preset app.service
update-alternatives --install /usr/bin/x x /usr/bin/app 10
dnf makecache; rpm --import key
"""


def test_scriptlets_calling_source_tools_are_yellow_with_lines(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path, {}, arch="noarch", scripts=Scriptlets(post_install=SCRIPT))
    report = _assess(pkg, "debian:12")
    found = {f.title: f.detail for f in report.findings if f.verdict is Verdict.YELLOW}
    rpm = next(d for t, d in found.items() if t.startswith("post_install calls rpm,"))
    assert rpm == "post_install lines 4, 7"
    assert any(t.startswith("post_install calls dnf,") for t in found)
    assert any(t.startswith("post_install calls systemctl preset,") for t in found)
    # Debian's own tools are expected on a Debian target.
    assert not any("update-alternatives" in t or "dpkg" in t for t in found)
    on_fedora = _titles(_assess(pkg, "fedora:43"), Verdict.YELLOW)
    assert not any(t.startswith("post_install calls rpm,") for t in on_fedora)
    # update-alternatives ships with dpkg, openSUSE and Fedora's alternatives package.
    for native in ("fedora:43", "opensuse:tumbleweed"):
        assert not any(
            "update-alternatives" in t for t in _titles(_assess(pkg, native), Verdict.YELLOW)
        )
    assert any(
        "update-alternatives" in t for t in _titles(_assess(pkg, "arch:rolling"), Verdict.YELLOW)
    )


def test_clean_scriptlets_are_green(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path, {}, arch="noarch", scripts=Scriptlets(post_install="echo done\n"))
    report = _assess(pkg, "arch:rolling")
    assert "Maintainer scripts call no source-distro tools" in _titles(report, Verdict.GREEN)


def test_mapping_findings(tmp_path: Path) -> None:
    deps = [Dependency("somethingodd"), Dependency("rpmlib(PayloadIsXz)", "<=", "5.2-1")]
    report = _assess(
        _pkg(tmp_path, {"/usr/bin/app": build_elf(needed=("libnope.so.3",))}, deps=deps),
        "debian:12",
    )
    yellow = _titles(report, Verdict.YELLOW)
    assert "1 dependencies kept under their original names" in yellow
    assert "1 libraries the binaries need have no known target package" in yellow
    assert "Dependencies not needed on the target removed" in _titles(report, Verdict.GREEN)
    same = _pkg(tmp_path / "s", {}, arch="noarch", fmt=Format.DEB, deps=[Dependency("odd")])
    assert not _titles(_assess(same, "debian:12"), Verdict.YELLOW)


def test_unreadable_elf_is_reported(tmp_path: Path) -> None:
    broken = build_elf()[:40]  # ELF magic, header cut short
    report = _assess(_pkg(tmp_path, {"/usr/bin/app": broken}), "fedora:43")
    assert "Could not read a file of the payload" in _titles(report, Verdict.YELLOW)
    # Nothing was read, so nothing is known about compiled code.
    assert "No compiled code" not in _titles(report, Verdict.GREEN)


def test_firmware_and_object_files_are_not_judged_as_binaries(tmp_path: Path) -> None:
    files = {
        "/usr/lib/firmware/dsp.elf": build_elf(bits=32, little=False, machine=EM_S390),
        "/usr/lib/x/mod.o": build_elf(machine=EM_AARCH64, elf_type=1),  # ET_REL
    }
    report = _assess(_pkg(tmp_path, files, arch="noarch"), "debian:12")
    assert report.verdict is Verdict.YELLOW
    assert "Contains aarch64, s390 firmware or object files" in _titles(report, Verdict.YELLOW)
    assert "No compiled code" not in _titles(report, Verdict.GREEN)
    # An executable for the wrong CPU outside firmware dirs is still RED.
    exe = {"/usr/bin/app": build_elf(machine=EM_AARCH64, elf_type=2)}  # ET_EXEC
    assert "Binaries are for aarch64, the package says x86_64" in _titles(
        _assess(_pkg(tmp_path / "e", exe), "fedora:43"), Verdict.RED
    )


def test_negative_relations_left_out_are_yellow(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path, {}, arch="noarch")
    pkg.relations = {Relation.CONFLICTS: [Dependency("openssl-libs", ">=", "1:3.2")]}
    report = _assess(pkg, "debian:12")
    found = {f.title: f.detail for f in report.findings if f.verdict is Verdict.YELLOW}
    assert found["1 conflicts/breaks/replaces left out"] == "conflicts openssl-libs >= 1:3.2"
    assert not any("no equivalent" in t for t in found)


def test_verdict_is_the_worst_finding() -> None:
    r = Report(distros.get("fedora:43"))
    seen = [r.verdict]
    r.add(Verdict.YELLOW, "y")
    seen.append(r.verdict)
    r.add(Verdict.RED, "r")
    r.add(Verdict.GREEN, "g")
    seen.append(r.verdict)
    assert seen == [Verdict.GREEN, Verdict.YELLOW, Verdict.RED]


def test_rpm_system_user_is_one_yellow_finding(tmp_path: Path) -> None:
    # chrony-4.8-3.fc43: sysusers provides (base64 of the sysusers line) and requires
    blob = "dSBjaHJvbnkgLSAiY2hyb255IHN5c3RlbSB1c2VyIiAvdmFyL2xpYi9jaHJvbnkgLQAA"
    pkg = _pkg(
        tmp_path,
        {"/usr/lib/sysusers.d/chrony.conf": b'u chrony - "chrony system user" /var/lib/chrony\n'},
        deps=[Dependency("user(chrony)"), Dependency("group(chrony)")],
    )
    pkg.relations[Relation.PROVIDES] = [
        Dependency("user(chrony)", "=", blob),
        Dependency("group(chrony)", "=", blob),
    ]
    report = _assess(pkg, "debian:13")
    found = [f for f in report.findings if "system" in f.title and "chrony" in f.title]
    assert len(found) == 1
    assert found[0].verdict is Verdict.YELLOW
    assert found[0].title == "Needs system user chrony, group chrony; the target will not create it"
    assert "/usr/lib/sysusers.d/chrony.conf" in found[0].detail
    assert not any("chrony" in t for t in _titles(report, Verdict.GREEN))
    assert not any("no equivalent" in t for t in _titles(report, Verdict.YELLOW))
    assert Relation.PROVIDES not in pkg.relations
    assert not pkg.relations.get(Relation.DEPENDS)


def test_rpm_system_user_kept_for_rpm_targets(tmp_path: Path) -> None:
    pkg = _pkg(tmp_path, {"/usr/bin/x": b"#!/bin/sh\n"}, deps=[Dependency("user(chrony)")])
    report = _assess(pkg, "fedora:43")
    assert not any("system user" in f.title for f in report.findings)
    assert Dependency("user(chrony)") in pkg.relations[Relation.DEPENDS]
