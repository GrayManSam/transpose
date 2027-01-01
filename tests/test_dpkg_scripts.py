"""deb maintainer scripts under rpm, pacman and apk get dpkg's arguments.

The templates follow dh_make's preinst.ex/postinst.ex/prerm.ex/postrm.ex
layout: a ``case "$1"`` whose default arm exits 1. Each wrapped script is run
the way its package manager runs it, and must take the dpkg arm.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from transpose.formats import apk, arch, rpm
from transpose.formats.base import WriteOptions
from transpose.model import Format, Package, Scriptlets


def _dh_make(name: str, arms: str) -> str:
    return (
        "#!/bin/sh\nset -e\n"
        'case "$1" in\n'
        f'    {arms})\n        echo "{name} $*"\n    ;;\n'
        "    *)\n"
        f'        echo "{name} called with unknown argument \\`$1\'" >&2\n'
        "        exit 1\n    ;;\nesac\nexit 0\n"
    )


SCRIPTS = Scriptlets(
    pre_install=_dh_make("preinst", "install|upgrade"),
    post_install=_dh_make("postinst", "configure"),
    pre_remove=_dh_make("prerm", "remove|upgrade|deconfigure"),
    post_remove=_dh_make("postrm", "purge|remove|upgrade"),
)


def _pkg() -> Package:
    return Package(
        name="dhtest",
        version="1.0",
        scripts=Scriptlets(**{k: getattr(SCRIPTS, k) for k in SCRIPTS.present()}),
        source_format=Format.DEB,
    )


def _run(script: Path, *args: str) -> str:
    done = subprocess.run(
        ["sh", str(script), *args], capture_output=True, text=True, check=False, timeout=30
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def test_rpm_scriptlets_take_the_dpkg_arms(tmp_path: Path) -> None:
    spec = rpm._Spec()
    rpm._script_lines(_pkg(), WriteOptions(), spec, tmp_path)
    runs = {
        ("%pre", "1"): "preinst install",
        ("%pre", "2"): "preinst upgrade 0",
        ("%post", "1"): "postinst configure",
        ("%post", "2"): "postinst configure 0",
        ("%preun", "0"): "prerm remove",
        ("%postun", "0"): "postrm remove",
    }
    for (section, arg), want in runs.items():
        script = tmp_path / f"{section.lstrip('%')}.sh"
        script.write_text(spec.scripts[section])
        assert _run(script, arg) == want, (section, arg)
    # the old package's %preun/%postun on upgrade ($1 = 1) must not fail either
    for section in ("%preun", "%postun"):
        script = tmp_path / f"{section.lstrip('%')}.sh"
        _run(script, "1")
    assert not any("Review them" in n for n in spec.notes)


@pytest.mark.parametrize(
    ("hook", "args", "want"),
    [
        ("pre_install", ("1.0-1",), "preinst install"),
        ("pre_upgrade", ("1.1-1", "1.0-1"), "preinst upgrade 1.0-1"),
        ("post_install", ("1.0-1",), "postinst configure"),
        ("post_upgrade", ("1.1-1", "1.0-1"), "postinst configure 1.0-1"),
        ("pre_remove", ("1.0-1",), "prerm remove"),
        ("post_remove", ("1.0-1",), "postrm remove"),
    ],
)
def test_pacman_hooks_take_the_dpkg_arms(
    tmp_path: Path, hook: str, args: tuple[str, ...], want: str
) -> None:
    notes: list[str] = []
    install = tmp_path / ".INSTALL"
    install.write_text(arch.install_script(_pkg().scripts, Format.DEB, notes))
    # pacman sources .INSTALL in a shell and calls the hook function
    driver = tmp_path / "driver.sh"
    driver.write_text(f'. "{install}"\n{hook} "$@"\n')
    assert _run(driver, *args) == want


@pytest.mark.parametrize(
    ("member", "args", "want"),
    [
        (".pre-install", ("1.0-r1",), "preinst install"),
        (".pre-upgrade", ("1.1-r1", "1.0-r1"), "preinst upgrade 1.0-r1"),
        (".post-install", ("1.0-r1",), "postinst configure"),
        (".post-upgrade", ("1.1-r1", "1.0-r1"), "postinst configure 1.0-r1"),
        (".pre-deinstall", ("1.0-r1",), "prerm remove"),
        (".post-deinstall", ("1.0-r1",), "postrm remove"),
    ],
)
def test_apk_scripts_take_the_dpkg_arms(
    tmp_path: Path, member: str, args: tuple[str, ...], want: str
) -> None:
    scripts = apk._control_scripts(_pkg(), WriteOptions(), [])
    script = tmp_path / member
    script.write_text(scripts[member])
    assert _run(script, *args) == want
