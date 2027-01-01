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
only lower bounds are carried, reduced to the upstream version. Conflicts,
Breaks and Replaces are never widened: across formats only upper bounds carry
(reduced to the upstream version, a narrower range); a bound that cannot carry
drops the relation with a row saying so, because an unconditional Conflicts or
Obsoletes would forbid or remove packages the source never meant. An
unversioned dependency on a package every target system has (Debian's
Essential set, e.g. the /bin/sh provider) is dropped.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from ..distros import Distro, canonical_arch
from ..model import Dependency, FileKind, Format, Package, Relation, TransposeError
from ..safety import staged_path
from .elf import ET_DYN, ElfError, ElfInfo, device_dir, is_elf, read_elf
from .tables import name_index, tables

BIN_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
MAX_ELF_FILES = 20_000
_MAX_LINK_HOPS = 40  # the kernel's own symlink limit (path_resolution(7))

_RPM_SONAME = re.compile(r"^([^\s()]+\.so(?:\.[^\s()]+)?)\(([^()]*)\)(?:\(64bit\))?$")
_ARCH_SONAME_VERSION = re.compile(r"^(\d[\w.]*)-(?:32|64)$")
_PLAIN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")
_OVERRIDE = re.compile(r"^\s*([^\s<>=]+)\s*(?:(<=|>=|=|<|>)\s*(\S+))?\s*$")
_UPSTREAM = re.compile(r"^\d+(?:\.\d+)*")
# rpm's sysusers dependency generator names system accounts user(NAME) and
# group(NAME) (rpm fileattrs/sysusers.attr); only rpm resolves them.
SYSUSER = re.compile(r"^(user|group)\(([^()\s]+)\)$")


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
    # "sysuser"  an rpm user(NAME)/group(NAME): the account the package expects,
    #            which no other package manager creates from a dependency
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

    @property
    def runs(self) -> bool:
        """Host code: an executable or shared object, not an object file or device firmware."""
        return self.info.loadable and not device_dir(self.path)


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


# Relations that forbid or take over versions of another package. Widening one
# (dropping a bound) would forbid or remove packages the source never meant.
NEGATIVE = frozenset({Relation.CONFLICTS, Relation.BREAKS, Relation.REPLACES})

Mapped = tuple[list[Dependency], str, str]  # (targets, how, note); [] = not carried


def upper_bound(version: str) -> str:
    """The upstream part of ``version`` if ``< it`` never matches more than ``< version``.

    Cutting the epoch and revision gives a smaller version, so ``< up`` is narrower,
    except when the cut-off part sorts before the end (``~rc1``): then "".
    """
    head, sep, rest = version.partition(":")
    if sep and head.isdigit():
        version = rest
    up = upstream_version(version)
    return "" if version[len(up) :].startswith("~") else up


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

    def carry(
        self, rel: Relation, dep: Dependency, name: str, same_project: bool
    ) -> tuple[Dependency | None, str]:
        """``dep``'s constraint moved onto ``name``, or None when the relation must go."""
        if not dep.op:
            return Dependency(name), ""
        bound = f"{dep.op} {dep.version}"
        # Either side a compat reimplementation: its version numbers are its own.
        other = not same_project or bool({name, dep.name} & self.t.other_upstream)
        if rel in NEGATIVE:
            left_out = "; left out rather than made unconditional"
            if other:
                return None, f"{rel.value} {bound}: {name} is another project" + left_out
            if self.same_format:
                return Dependency(name, dep.op, dep.version), ""
            up = upper_bound(dep.version) if dep.op in ("<", "<=") else ""
            if not up:
                return None, f"{rel.value} {bound} cannot be carried across formats" + left_out
            return Dependency(name, dep.op, up), ""
        if other:
            return Dependency(name), f"{bound} not carried: other project"
        if self.same_format:
            return Dependency(name, dep.op, dep.version), ""
        up = upstream_version(dep.version)
        if dep.op not in (">=", ">") or not up:
            return Dependency(name), f"{bound} not carried across formats"
        return Dependency(name, dep.op, up), ""

    def from_rows(self, name: str, keys: list[str]) -> tuple[list[str], bool, list[str]]:
        """The target names with the most rows behind them; soname rows outrank command rows.

        Returns (names, same upstream project, other names the rows gave). Soname
        rows that tie all count: Debian's libssl3t64 ships libssl.so.3 and
        libcrypto.so.3, which Alpine splits into libssl3 and libcrypto3. Command
        rows give one name (a command has one provider), the source's own name
        when it is among the best, and only then the same project.
        """
        for commands in (False, True):
            votes: Counter[str] = Counter()
            for key in keys:
                row = self.t.row(key) if key.startswith("cmd:") is commands else None
                cands = self.t.candidates(row, self.target) if row else []
                if cands:
                    votes[cands[0]] += 1
            if not votes:
                continue
            top = max(votes.values())
            best = sorted(n for n in votes if votes[n] == top)
            if commands:
                best = [name] if name in best else best[:1]
            others = sorted((n for n in votes if n not in best), key=lambda n: (-votes[n], n))
            return best, not commands or best == [name], others
        return [], False, []

    def carried(self, rel: Relation, dep: Dependency, names: list[str], same: bool) -> Mapped:
        out: list[Dependency] = []
        notes: list[str] = []
        for name in names:
            mapped, note = self.carry(rel, dep, name, same)
            if mapped is not None:
                out.append(mapped)
            if note and note not in notes:
                notes.append(note)
        return out, "table" if out else "unmapped", "; ".join(notes)

    def one(self, rel: Relation, dep: Dependency) -> Mapped:
        """Map one dependency (its alternatives are handled by :meth:`group`)."""
        name = dep.name
        if name in self.overrides.drop:
            return [], "user", "--drop-dep"
        if name in self.overrides.rename:
            return [self.overrides.rename[name]], "user", "--map"
        if name.startswith(self.t.drop_prefixes):
            return [], "dropped", "rpm-internal dependency"
        if self.target.format is not Format.RPM and (m := SYSUSER.match(name)):
            return [], "sysuser", f"system {m[1]} {m[2]}"
        machinery = (
            self.t.drop_when_leaving.get(self.source.value, frozenset()) if self.source else ()
        )
        if self.leaving and self.source is not None and name in machinery:
            return [], "dropped", f"part of {self.source.value} itself"
        key = table_key(dep)
        if key and key != name and name.endswith(".so"):
            dep = Dependency(name)  # arch's "libz.so=1-64" encodes the soname, not a bound
        if rel is Relation.PROVIDES:
            if self.leaving and (key or not _PLAIN_NAME.match(name)):
                return [], "dropped", "automatic provide of the source format"
            return [dep], "identity", ""
        keys = [key] if key else list(self.index.get(name, ()))
        if keys:
            names, same_project, others = self.from_rows(name, keys)
            if names:
                targets, how, note = self.carried(rel, dep, names, same_project)
                if others:
                    note = "; ".join(filter(None, [note, f"rows also name {', '.join(others)}"]))
                return targets, how, note
            missing = f"{self.target.label} packages no provider of {', '.join(keys[:4])}"
            if key and self.leaving:
                return [], "unmapped", missing  # rpm/apk soname syntax is invalid elsewhere
            return [dep], "unmapped", missing
        if self.same_format:
            return [dep], "identity", ""
        if not _PLAIN_NAME.match(name):
            return [], "unmapped", "format-specific name with no equivalent on the target"
        mapped, note = self.carry(rel, dep, name, same_project=True)
        if mapped is None:
            return [], "unmapped", note
        return [mapped], "identity", note or "not in the tables; kept under its own name"

    def essential(self, rel: Relation, dep: Dependency) -> bool:
        """An unversioned dependency on a package every target system has (Debian's Essential)."""
        return (
            self.leaving
            and rel is Relation.DEPENDS
            and not dep.op
            and self.t.is_essential(dep.name, self.target)
        )

    def group(self, rel: Relation, dep: Dependency) -> list[MappingResult]:
        """Map a dependency together with its OR alternatives: one row per target package."""
        choices = [Dependency(dep.name, dep.op, dep.version), *dep.alternatives]
        results = [self.one(rel, d) for d in choices]
        essential = f"Essential on {self.target.label}: every system has it"
        if len(results) == 1:
            targets, how, note = results[0]
            if not targets:
                return [MappingResult(rel, dep, None, how, note)]
            return [
                MappingResult(rel, dep, None, "dropped", essential)
                if self.essential(rel, t)
                else MappingResult(rel, dep, t, how, note)
                for t in targets
            ]
        # An OR group holds one package per choice; a choice that maps to several
        # packages keeps its first (the note names the others).
        kept: list[Dependency] = []
        for targets, _how, _note in results:
            if targets and all(k.name != targets[0].name for k in kept):
                kept.append(targets[0])
        if not kept:
            return [MappingResult(rel, dep, None, results[0][1], results[0][2])]
        if any(self.essential(rel, k) for k in kept):
            return [MappingResult(rel, dep, None, "dropped", essential)]
        _targets, how, note = next(r for r in results if r[0])
        first = kept[0]
        combined = Dependency(first.name, first.op, first.version, tuple(kept[1:]))
        return [MappingResult(rel, dep, combined, how, note)]


def _bundled_libraries(pkg: Package, elves: list[ElfFile]) -> set[str]:
    """Library names the package itself satisfies: the soname of each shared
    object it ships for the host CPU, its file name, and the names of in-package
    symlinks and hard links that lead to it. Other files (a doc called libz.so.1)
    provide nothing."""
    libs = {e.path for e in elves if e.info.elf_type == ET_DYN}
    provided = {e.info.soname for e in elves if e.info.elf_type == ET_DYN and e.info.soname}
    links = {f.path: f for f in pkg.files if f.kind in (FileKind.SYMLINK, FileKind.HARDLINK)}
    for path in [*libs, *links]:
        target, hops = path, 0
        while target in links and hops < _MAX_LINK_HOPS:
            f = links[target]
            base = posixpath.dirname(target) if f.kind is FileKind.SYMLINK else "/"
            target = posixpath.normpath(posixpath.join(base, f.link_target))
            hops += 1
        if target in libs:
            provided.add(posixpath.basename(path))
    return provided


def _evidence(
    pkg: Package, target: Distro, covered: set[str], handled: set[str]
) -> list[MappingResult]:
    """Rows for libraries the payload needs that no declared dependency covers.

    Only code the host CPU runs counts: executables and shared objects for the
    package's architecture, outside firmware directories.
    """
    t = tables()
    arch = canonical_arch(pkg.arch)
    elves = [e for e in scan_payload(pkg)[0] if e.runs and (not arch or e.info.arch == arch)]
    provided = _bundled_libraries(pkg, elves)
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
    # Libraries a declared dependency (or the user's --map/--drop-dep) already
    # speaks for. Only Depends count: a Suggests or a Conflicts on a library
    # does not make it available.
    handled: set[str] = set(mapper.overrides.drop) | set(mapper.overrides.rename)
    for rel, deps in pkg.relations.items():
        for dep in deps:
            rows += mapper.group(rel, dep)
            if rel is Relation.DEPENDS:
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
        if r.target not in bucket:  # only exact duplicates; every bound is kept
            bucket.append(r.target)
    pkg.relations = {rel: _drop_covered(deps) for rel, deps in new.items()}
    return rows


def _drop_covered(deps: list[Dependency]) -> list[Dependency]:
    """Drop what another entry already says: a bare ``name`` next to a bound
    ``name op version``, and an OR group one of whose choices is required alone
    (``bash | dash`` next to ``bash``)."""
    single = {d for d in deps if not d.alternatives}
    bounded = {d.name for d in single if d.op}

    def covered(d: Dependency) -> bool:
        if not d.alternatives:
            return not d.op and d.name in bounded
        first = Dependency(d.name, d.op, d.version)
        return any(c in single for c in (first, *d.alternatives))

    return [d for d in deps if not covered(d)]
