"""Dependency translation between distro families.

Contract (owned by the deps work unit):
  map_relations(pkg, target) rewrites pkg.relations in place for ``target``
  and returns a list of MappingResult rows (one per input dependency), so the
  wizard can show what changed and what could not be mapped.
Sources, in order: the shipped tables in deps/data/*.json (curated, with a
source note per entry), then ELF soname evidence from deps.elf, then the
host's package database when the host *is* the target family (optional).
Unmappable dependencies are kept as-is and reported, never silently dropped.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..distros import Distro
from ..model import Dependency, Package, Relation


@dataclass(frozen=True, slots=True)
class MappingResult:
    relation: Relation
    source: Dependency
    target: Dependency | None  # None = dropped on purpose (e.g. rpmlib(...) feature deps)
    how: str  # "table" | "soname" | "identity" | "dropped" | "unmapped"
    note: str = ""


def map_relations(pkg: Package, target: Distro) -> list[MappingResult]:
    """Placeholder identity mapping until the deps unit lands."""
    rows: list[MappingResult] = []
    for rel, deps in pkg.relations.items():
        for dep in deps:
            rows.append(MappingResult(rel, dep, dep, "unmapped", "no mapping table yet"))
    return rows
