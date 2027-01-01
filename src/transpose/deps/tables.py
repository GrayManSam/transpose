"""The shipped dependency tables (deps/data/*.json) and lookups over them.

``sonames.json`` rows map a soname (``libz.so.1``) or a command (``cmd:sh``)
to package names per family, with per-release overrides; ``rules.json`` holds
the hand-curated rules, including command rows that replace a generated
column (the file owner is not always the package to depend on; the owner
stays listed after it, so it is still recognised as a source name). Both files
name their sources.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache

from .. import datafile
from ..distros import Distro, all_distros
from ..model import Format

Row = dict[str, list[str]]  # column ("debian", "debian:13", ...) -> candidates, first preferred


@dataclass(frozen=True, slots=True)
class Tables:
    sonames: dict[str, Row]
    commands: dict[str, Row]
    aliases: dict[str, str]
    drop_prefixes: tuple[str, ...]
    drop_when_leaving: dict[str, frozenset[str]]  # source format -> names
    other_upstream: frozenset[str]
    essential: dict[str, frozenset[str]]  # mapping family -> packages every system has

    def row(self, key: str) -> Row | None:
        return self.commands.get(key) if key.startswith("cmd:") else self.sonames.get(key)

    def candidates(self, row: Row, target: Distro) -> list[str]:
        """Packages providing ``row`` on ``target``; [] when the release packages none."""
        key = self.aliases.get(target.key, target.key)
        if key in row:
            return row[key]
        return row.get(target.mapping, [])

    def is_essential(self, name: str, target: Distro) -> bool:
        """``name`` is on every ``target`` system, so an unversioned dependency on it is noise."""
        return name in self.essential.get(target.mapping, frozenset())


def _rows(value: object, where: str) -> dict[str, Row]:
    """key -> {column -> [candidates]} (documentation keys skipped)."""
    return {
        key: datafile.list_map(row, f"{where}.{key}")
        for key, row in datafile.public(datafile.obj(value, where)).items()
    }


def _override(commands: dict[str, Row], overrides: dict[str, Row]) -> dict[str, Row]:
    """Replace whole family columns: the family key and every release key of that family."""
    family_of = {d.key: d.mapping for d in all_distros()}
    out = dict(commands)
    for key, columns in overrides.items():
        row = dict(out.get(key, {}))
        for family, names in columns.items():
            row = {c: v for c, v in row.items() if family_of.get(c, c) != family}
            row[family] = names
        out[key] = row
    return out


@cache
def tables() -> Tables:
    data = datafile.load("transpose.deps", "data/sonames.json")
    rules = datafile.load("transpose.deps", "data/rules.json")
    r = "rules.json"

    def sets(key: str) -> dict[str, frozenset[str]]:
        return {k: frozenset(v) for k, v in datafile.list_map(rules.get(key), key).items()}

    return Tables(
        sonames=_rows(data.get("sonames"), "sonames.json sonames"),
        commands=_override(
            _rows(data.get("commands"), "sonames.json commands"),
            _rows(rules.get("command_overrides"), "rules.json command_overrides"),
        ),
        aliases=datafile.text_map(rules.get("aliases"), "rules.json aliases"),
        drop_prefixes=tuple(datafile.names(rules, "drop_prefixes", r)),
        drop_when_leaving=sets("drop_when_leaving"),
        other_upstream=frozenset(datafile.names(rules, "other_upstream", r)),
        essential=sets("essential"),
    )


@cache
def _column_formats() -> dict[str, Format]:
    out: dict[str, Format] = {}
    for d in all_distros():
        out[d.key] = d.format
        out[d.mapping] = d.format
    return out


@cache
def name_index(source: Format | None) -> dict[str, tuple[str, ...]]:
    """Package name -> row keys naming it, over the columns of ``source``'s format.

    ``None`` (format unknown, e.g. a tarball) searches every column.
    """
    fmt_of = _column_formats()
    index: dict[str, list[str]] = {}
    t = tables()
    for key, row in [*t.sonames.items(), *t.commands.items()]:
        for column, names in row.items():
            if source is not None and fmt_of.get(column) is not source:
                continue
            for name in names:
                keys = index.setdefault(name, [])
                if key not in keys:
                    keys.append(key)
    return {k: tuple(v) for k, v in index.items()}
