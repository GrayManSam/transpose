"""The shipped dependency tables (deps/data/*.json) and lookups over them.

``sonames.json`` rows map a soname (``libz.so.1``) or a command (``cmd:sh``)
to package names per family, with per-release overrides; ``rules.json`` holds
the hand-curated rules, including command rows that replace a generated
column (the file owner is not always the package to depend on; the owner
stays listed after it, so it is still recognised as a source name). Both files
name their sources.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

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


def _load(name: str) -> dict[str, Any]:
    text = resources.files("transpose.deps").joinpath(f"data/{name}").read_text("utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def _public(section: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in section.items() if not k.startswith("_")}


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
    data, rules = _load("sonames.json"), _load("rules.json")
    return Tables(
        sonames=data["sonames"],
        commands=_override(data["commands"], _public(rules["command_overrides"])),
        aliases=_public(rules["aliases"]),
        drop_prefixes=tuple(rules["drop_prefixes"]["names"]),
        drop_when_leaving={k: frozenset(v) for k, v in _public(rules["drop_when_leaving"]).items()},
        other_upstream=frozenset(rules["other_upstream"]["names"]),
        essential={k: frozenset(v) for k, v in _public(rules["essential"]).items()},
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
