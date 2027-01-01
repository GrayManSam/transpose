"""Dependency translation between distro families.

Contract (owned by the deps work unit):
  map_relations(pkg, target, overrides=None) rewrites pkg.relations in place
  for ``target`` and returns MappingResult rows: one per input dependency,
  plus one per shared library the payload's ELF files need that no declared
  dependency covers, so the wizard can show what changed and what could not
  be mapped.

Order, per dependency: user overrides (--map / --drop-dep); format-internal
dependencies dropped (rpmlib(...), config(...), dpkg machinery) and file
dependencies such as /bin/sh mapped to the target's package for that command;
the shipped tables (deps/data/*.json, each sourced); then identity (kept under
its own name and reported). After that, soname evidence from the payload's
ELF files adds dependencies nobody declared. Nothing is dropped silently:
every dropped or uncarried dependency has a row saying why.

Version constraints are carried only when the mapped package is the same
upstream project (same soname, not a compat reimplementation); across formats
only lower bounds are carried, reduced to the upstream version.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from ..distros import Distro
from ..model import Dependency, FileKind, Format, Package, Relation, TransposeError
from ..safety import staged_path
from .elf import ElfError, ElfInfo, is_elf, read_elf
from .tables import name_index, tables

BIN_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
MAX_ELF_FILES = 20_000

_RPM_SONAME = re.compile(r"^([^\s()]+\.so(?:\.[^\s()]+)?)\(([^()]*)\)(?:\(64bit\))?$")
_ARCH_SONAME_VERSION = re.compile(r"^(\d[\w.]*)-(?:32|64)$")
_PLAIN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")
_OVERRIDE = re.compile(r"^\s*([^\s<>=]+)\s*(?:(<=|>=|=|<|>)\s*(\S+))?\s*$")
_UPSTREAM = re.compile(r"^\d+(?:\.\d+)*")


@dataclass(frozen=True, slots=True)
class MappingResult:
    relation: Relation
    source: Dependency
    target: Dependency | None  # None = not carried into the output (see how / note)
    # "user"     --map / --drop-dep said so
    # "dropped"  format-internal, removed on purpose
    # "table"    mapped through the shipped tables
    # "soname"   added: the payload needs this library and nothing declared it
    # "identity" kept under its own name (same family, or not in the tables)
    # "unmapped" the tables know it but the target packages no provider, or a
    #            format-specific name with no equivalent; kept where still valid
    # "missing"  the payload needs a library no target package is known to provide
    how: str
    note: str = ""


@dataclass(frozen=True, slots=True)
class Overrides:
    """User corrections from the command line, applied before any table."""

    rename: Mapping[str, Dependency] = field(default_factory=dict)
    drop: frozenset[str] = frozenset()

    @classmethod
    def parse(cls, maps: Iterable[str] = (), drops: Iterable[str] = ()) -> Overrides:
        """``--map OLD=NEW`` (NEW may carry a constraint: ``foo>=1.2``) and ``--drop-dep``."""
        rename: dict[str, Dependency] = {}
        for item in maps:
            old, sep, new = item.partition("=")
            m = _OVERRIDE.match(new)
            if not sep or not old.strip() or m is None:
                raise TransposeError(f"--map wants OLD=NEW (e.g. libfoo1=foo-libs), got {item!r}")
            rename[old.strip()] = Dependency(m[1], m[2] or "", m[3] or "")
        return cls(rename, frozenset(d.strip() for d in drops if d.strip()))


@dataclass(frozen=True, slots=True)
class ElfFile:
    path: str  # install path, e.g. /usr/bin/foo
    info: ElfInfo


def scan_payload(pkg: Package) -> tuple[list[ElfFile], list[str]]:
    """ELF files in the staged payload, and the problems met reading them.

    Only regular files of the manifest are looked at; symlinks are never
    followed and nothing is executed.
    """
    found: list[ElfFile] = []
    problems: list[str] = []
    if pkg.payload_root is None:
        return found, problems
    for entry in pkg.files:
        if entry.kind is not FileKind.FILE:
            continue
        try:
            path = staged_path(pkg.payload_root, entry.path)
        except TransposeError as e:
            problems.append(str(e))
            continue
        if not is_elf(path):
            continue
        if len(found) >= MAX_ELF_FILES:
            problems.append(f"more than {MAX_ELF_FILES} ELF files; the rest were not read")
            break
        try:
            found.append(ElfFile(entry.path, read_elf(path)))
        except ElfError as e:
            problems.append(f"{entry.path}: {e}")
    return found, problems


def table_key(dep: Dependency) -> str:
    """The table key a dependency names directly (soname or ``cmd:NAME``), else ""."""
    name = dep.name
    m = _RPM_SONAME.match(name)
    if m:
        return m[1]  # rpm: libz.so.1()(64bit), libc.so.6(GLIBC_2.34)(64bit)
    if name.startswith("so:"):
        return name[3:]  # apk
    if name.startswith("cmd:"):
        return name  # apk
    if name.endswith(".so") and dep.op == "=":
        v = _ARCH_SONAME_VERSION.match(dep.version)
        if v:
            return f"{name}.{v[1]}"  # arch: libz.so=1-64
    if name.startswith("/") and posixpath.dirname(name) in BIN_DIRS:
        return f"cmd:{posixpath.basename(name)}"  # file dependency: /bin/sh
    return ""


def upstream_version(version: str) -> str:
    """``1:2.9.14+dfsg-1.3`` -> ``2.9.14``: epoch, packaging suffixes and revision removed."""
    head, sep, rest = version.partition(":")
    if sep and head.isdigit():
        version = rest
    m = _UPSTREAM.match(version)
    return m[0] if m else ""


class _Mapper:
    def __init__(self, pkg: Package, target: Distro, overrides: Overrides) -> None:
        self.t = tables()
        self.target = target
        self.source = pkg.source_format
        self.same_format = pkg.source_format is target.format
        self.leaving = pkg.source_format is not None and not self.same_format
        self.overrides = overrides
        # A tarball (or unknown source) has no naming of its own: search every column.
        plain = pkg.source_format in (None, Format.TARBALL)
        self.index = name_index(None if plain else pkg.source_format)

    def carry(self, dep: Dependency, name: str, same_project: bool) -> tuple[Dependency, str]:
        if not dep.op:
            return Dependency(name), ""
        if not same_project or name in self.t.other_upstream:
            return Dependency(name), f"{dep.op} {dep.version} not carried: other project"
        if self.same_format:
            return Dependency(name, dep.op, dep.version), ""
        up = upstream_version(dep.version)
        if dep.op not in (">=", ">") or not up:
            return Dependency(name), f"{dep.op} {dep.version} not carried across formats"
        return Dependency(name, dep.op, up), ""

    def from_rows(self, keys: list[str]) -> tuple[str, bool, list[str]]:
        """The target name most rows agree on; soname rows outrank command rows.

        Returns (name or "", same upstream project, other names the rows gave).
        """
        for commands in (False, True):
            votes: Counter[str] = Counter()
            for key in keys:
                row = self.t.row(key) if key.startswith("cmd:") is commands else None
                cands = self.t.candidates(row, self.target) if row else []
                if cands:
                    votes[cands[0]] += 1
            if votes:
                ranked = sorted(votes, key=lambda n: (-votes[n], n))
                return ranked[0], not commands, ranked[1:]
        return "", False, []

    def one(self, rel: Relation, dep: Dependency) -> tuple[Dependency | None, str, str]:
        """Map one dependency (its alternatives are handled by :meth:`group`)."""
        name = dep.name
        if name in self.overrides.drop:
            return None, "user", "--drop-dep"
        if name in self.overrides.rename:
            return self.overrides.rename[name], "user", "--map"
        if name.startswith(self.t.drop_prefixes):
            return None, "dropped", "rpm-internal dependency"
        machinery = (
            self.t.drop_when_leaving.get(self.source.value, frozenset()) if self.source else ()
        )
        if self.leaving and self.source is not None and name in machinery:
            return None, "dropped", f"part of {self.source.value} itself"
        key = table_key(dep)
        if key and key != name and name.endswith(".so"):
            dep = Dependency(name)  # arch's "libz.so=1-64" encodes the soname, not a bound
        if rel is Relation.PROVIDES:
            if self.leaving and (key or not _PLAIN_NAME.match(name)):
                return None, "dropped", "automatic provide of the source format"
            return dep, "identity", ""
        keys = [key] if key else list(self.index.get(name, ()))
        if keys:
            target_name, same_project, others = self.from_rows(keys)
            if target_name:
                mapped, note = self.carry(dep, target_name, same_project)
                if others:
                    note = "; ".join(filter(None, [note, f"rows also name {', '.join(others)}"]))
                return mapped, "table", note
            missing = f"{self.target.label} packages no provider of {', '.join(keys[:4])}"
            if key and self.leaving:
                return None, "unmapped", missing  # rpm/apk soname syntax is invalid elsewhere
            return dep, "unmapped", missing
        if self.same_format:
            return dep, "identity", ""
        if not _PLAIN_NAME.match(name):
            return None, "unmapped", "format-specific name with no equivalent on the target"
        mapped, note = self.carry(dep, name, same_project=True)
        return mapped, "identity", note or "not in the tables; kept under its own name"

    def group(self, rel: Relation, dep: Dependency) -> MappingResult:
        """Map a dependency together with its OR alternatives."""
        choices = [Dependency(dep.name, dep.op, dep.version), *dep.alternatives]
        results = [self.one(rel, d) for d in choices]
        kept: list[Dependency] = []
        for target, _how, _note in results:
            if target is not None and all(k.name != target.name for k in kept):
                kept.append(target)
        if not kept:
            return MappingResult(rel, dep, None, results[0][1], results[0][2])
        _target, how, note = next(r for r in results if r[0] is not None)
        first = kept[0]
        combined = Dependency(first.name, first.op, first.version, tuple(kept[1:]))
        return MappingResult(rel, dep, combined, how, note)


def _evidence(
    pkg: Package, target: Distro, covered: set[str], handled: set[str]
) -> list[MappingResult]:
    """Rows for libraries the payload needs that no declared dependency covers."""
    t = tables()
    elves, _problems = scan_payload(pkg)  # compat.assess reports the problems
    provided = {e.info.soname for e in elves if e.info.soname}
    provided |= {posixpath.basename(f.path) for f in pkg.files}
    needers: dict[str, list[str]] = {}
    for e in elves:
        for so in e.info.needed:
            if so not in provided and so not in handled:
                needers.setdefault(so, []).append(e.path)
    rows: list[MappingResult] = []
    for so in sorted(needers):
        paths = needers[so]
        who = f"needed by {paths[0]}" + (f" and {len(paths) - 1} more" if len(paths) > 1 else "")
        row = t.sonames.get(so)
        cands = t.candidates(row, target) if row else []
        src = Dependency(so)
        if not cands:
            why = "not in the tables" if row is None else f"{target.label} packages no provider"
            rows.append(MappingResult(Relation.DEPENDS, src, None, "missing", f"{who}; {why}"))
        elif cands[0] not in covered:
            covered.add(cands[0])
            rows.append(MappingResult(Relation.DEPENDS, src, Dependency(cands[0]), "soname", who))
    return rows


def map_relations(
    pkg: Package, target: Distro, overrides: Overrides | None = None
) -> list[MappingResult]:
    mapper = _Mapper(pkg, target, overrides or Overrides())
    rows: list[MappingResult] = []
    handled: set[str] = set()
    for rel, deps in pkg.relations.items():
        for dep in deps:
            rows.append(mapper.group(rel, dep))
            handled.update(k for d in (dep, *dep.alternatives) if (k := table_key(d)))
    covered = {
        n
        for r in rows
        if r.target is not None and r.relation is Relation.DEPENDS
        for n in (r.target.name, *(a.name for a in r.target.alternatives))
    }
    rows += _evidence(pkg, target, covered, handled)
    new: dict[Relation, list[Dependency]] = {}
    for r in rows:
        if r.target is None:
            continue
        bucket = new.setdefault(r.relation, [])
        if all(d.name != r.target.name for d in bucket):
            bucket.append(r.target)
    pkg.relations = new
    return rows
