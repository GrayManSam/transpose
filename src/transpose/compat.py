"""Will the converted package actually run on the target? An honest report.

Repackaging changes the wrapper, not the machine code inside. A binary built
against glibc 2.39 will not start on glibc 2.31; a glibc binary will not start
on musl (Alpine). This module turns evidence into a traffic-light verdict the
wizard shows before anything is written.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field

from .deps import MappingResult
from .distros import Distro
from .model import Package


class Verdict(enum.StrEnum):
    GREEN = "green"  # expected to install and run
    YELLOW = "yellow"  # installs; some things need a human look
    RED = "red"  # will not run as-is; says why and what to do instead


@dataclass(slots=True)
class Finding:
    verdict: Verdict
    title: str
    detail: str = ""
    fix: str = ""


@dataclass(slots=True)
class Report:
    target: Distro
    findings: list[Finding] = field(default_factory=list)

    @property
    def verdict(self) -> Verdict:
        levels = [f.verdict for f in self.findings]
        if Verdict.RED in levels:
            return Verdict.RED
        if Verdict.YELLOW in levels:
            return Verdict.YELLOW
        return Verdict.GREEN

    def add(self, verdict: Verdict, title: str, detail: str = "", fix: str = "") -> None:
        self.findings.append(Finding(verdict, title, detail, fix))


def assess(pkg: Package, target: Distro, mapping: list[MappingResult]) -> Report:
    """Baseline checks; the deps/ELF unit extends this with glibc/musl/soname checks."""
    report = Report(target)
    unmapped = [m for m in mapping if m.how == "unmapped"]
    if unmapped:
        names = ", ".join(sorted({m.source.name for m in unmapped})[:12])
        report.add(
            Verdict.YELLOW,
            f"{len(unmapped)} dependencies kept under their original names",
            names,
            "Check these names exist on the target, or use --drop-deps / --map NAME=NEW.",
        )
    scripts = pkg.scripts.present()
    if scripts:
        report.add(
            Verdict.YELLOW,
            "Package has maintainer scripts",
            ", ".join(scripts),
            "Review them: they may call tools of the source distro (dnf, apt, systemctl presets).",
        )
    for note in pkg.notes:
        report.add(Verdict.YELLOW, note)
    return report
