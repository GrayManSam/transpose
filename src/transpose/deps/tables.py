"""The shipped dependency tables (deps/data/*.json) and lookups over them.

``sonames.json`` rows map a soname (``libz.so.1``) or a command (``cmd:sh``)
to package names per family, with per-release overrides; ``rules.json`` holds
the hand-curated rules. Both files name their sources.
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

    def row(self, key: str) -> Row | None:
        return self.commands.get(key) if key.startswith("cmd:") else self.sonames.get(key)

    def candidates(self, row: Row, target: Distro) -> list[str]:
        """Packages providing ``row`` on ``target``; [] when the release packages none."""
        key = self.aliases.get(target.key, target.key)
        if key in row:
            return row[key]
        return row.get(target.mapping, [])


def _load(name: str) -> dict[str, Any]:
    text = resources.files("transpose.deps").joinpath(f"data/{name}").read_text("utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def _public(section: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in section.items() if not k.startswith("_")}


@cache
def tables() -> Tables:
    data, rules = _load("sonames.json"), _load("rules.json")
    return Tables(
        sonames=data["sonames"],
        commands=data["commands"],
        aliases=_public(rules["aliases"]),
        drop_prefixes=tuple(rules["drop_prefixes"]["names"]),
        drop_when_leaving={k: frozenset(v) for k, v in _public(rules["drop_when_leaving"]).items()},
        other_upstream=frozenset(rules["other_upstream"]["names"]),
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
