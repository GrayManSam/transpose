from __future__ import annotations

from pathlib import Path

from transpose import aihelp, distros
from transpose.compat import Report, Verdict
from transpose.model import Package


def _red_report() -> Report:
    r = Report(distros.get("alpine:3.21"))
    r.add(
        Verdict.RED,
        "Built for glibc, target uses musl",
        "/usr/bin/hello needs GLIBC_2.34",
        "Use gcompat or rebuild",
    )
    r.add(Verdict.YELLOW, "Package has maintainer scripts", "post_install")
    return r


def test_needs_help_only_when_red() -> None:
    assert aihelp.needs_help(_red_report())
    assert not aihelp.needs_help(Report(distros.get("ubuntu:24.04")))
    assert not aihelp.needs_help(None)


def test_prompt_contains_everything(sample_package: Package, tmp_path: Path) -> None:
    text = aihelp.fix_prompt(sample_package, _red_report(), Path("hello-1.2.3-1.x86_64.rpm"))
    for needle in (
        "hello 1.2.3-1",
        "Alpine 3.21",
        "musl",
        "Built for glibc, target uses musl",
        "GLIBC_2.34",
        "Use gcompat or rebuild",
        "maintainer scripts",
        "native apk package",
    ):
        assert needle in text


def test_write_fix_prompt(sample_package: Package, tmp_path: Path) -> None:
    path = aihelp.write_fix_prompt(sample_package, _red_report(), tmp_path)
    assert path.name == "hello-1.2.3.fix-for-alpine-3.21.md"
    assert path.read_text().startswith("# Make hello")
    assert 'claude "$(cat ' in aihelp.how_to_use(path)
