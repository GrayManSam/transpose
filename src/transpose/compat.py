"""Will the converted package actually run on the target? An honest report.

Repackaging changes the wrapper, not the machine code inside. A binary built
against glibc 2.39 will not start on glibc 2.31; a glibc binary will not start
on musl (Alpine). This module turns evidence into a traffic-light verdict the
wizard shows before anything is written. Evidence comes from the payload's ELF
files (deps.scan_payload), the dependency mapping and the maintainer scripts;
the words it looks for live in deps/data/compat.json.
"""

from __future__ import annotations

import enum
import posixpath
import re
from dataclasses import dataclass, field
from functools import cache

from . import datafile
from .deps import NEGATIVE, SYSUSER, ElfFile, MappingResult, scan_payload
from .deps.elf import version_key
from .deps.tables import tables
from .distros import Distro, canonical_arch
from .formats._tar import open_staged
from .model import FileKind, Package, Relation, TransposeError

_SHEBANG_MAX = 256
_LIST_MAX = 12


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


@dataclass(frozen=True, slots=True)
class _Tool:
    name: str
    pattern: str
    native: tuple[str, ...]  # mapping families where a scriptlet call is expected


@dataclass(frozen=True, slots=True)
class _CompatData:
    """deps/data/compat.json, shape-checked once."""

    tools: tuple[_Tool, ...]
    interpreters: frozenset[str]
    musl_alternatives: str
    glibc_too_old: str
    sysusers_fix: str
    sysusers_dirs: tuple[str, ...]


@cache
def _data() -> _CompatData:
    where = "deps/data/compat.json"
    raw = datafile.load("transpose.deps", "data/compat.json")
    tools_raw = datafile.field(raw, "tools", where)
    if not isinstance(tools_raw, list):
        raise TransposeError(f"data file: {where} tools must be a list")
    tools = []
    for i, item in enumerate(tools_raw):
        t = datafile.obj(item, f"{where} tools[{i}]")
        tools.append(
            _Tool(
                datafile.text(datafile.field(t, "name", where), f"tools[{i}].name"),
                datafile.text(datafile.field(t, "pattern", where), f"tools[{i}].pattern"),
                tuple(datafile.texts(datafile.field(t, "native", where), f"tools[{i}].native")),
            )
        )
    dirs = datafile.obj(datafile.field(raw, "sysusers_dirs", where), "sysusers_dirs")
    return _CompatData(
        tools=tuple(tools),
        interpreters=frozenset(datafile.names(raw, "interpreters", where)),
        musl_alternatives=datafile.text(raw.get("musl_alternatives"), "musl_alternatives"),
        glibc_too_old=datafile.text(raw.get("glibc_too_old"), "glibc_too_old"),
        sysusers_fix=datafile.text(raw.get("sysusers_fix"), "sysusers_fix"),
        sysusers_dirs=tuple(datafile.texts(datafile.field(dirs, "paths", where), "paths")),
    )


@cache
def _tool_patterns() -> list[tuple[str, re.Pattern[str], tuple[str, ...]]]:
    # A tool counts only as a command word: not part of a path, option or longer name.
    return [
        (t.name, re.compile(rf"(?<![\w./-]){t.pattern}(?![\w./-])"), t.native)
        for t in _data().tools
    ]


def _short(names: list[str]) -> str:
    more = f" and {len(names) - _LIST_MAX} more" if len(names) > _LIST_MAX else ""
    return ", ".join(names[:_LIST_MAX]) + more


def assess(pkg: Package, target: Distro, mapping: list[MappingResult]) -> Report:
    report = Report(target)
    elves, problems = scan_payload(pkg)
    for problem in problems:
        report.add(Verdict.YELLOW, "Could not read a file of the payload", problem)
    _check_arch(report, pkg, elves, problems)
    _check_libc(report, target, [e for e in elves if e.runs])
    _check_mapping(report, mapping, foreign=pkg.source_format is not target.format)
    _check_sysusers(report, pkg, mapping)
    _check_interpreters(report, pkg, target)
    _check_scripts(report, pkg, target)
    for note in pkg.notes:
        report.add(Verdict.YELLOW, note)
    for fact in pkg.info:
        report.add(Verdict.GREEN, fact)
    return report


def _check_arch(report: Report, pkg: Package, elves: list[ElfFile], problems: list[str]) -> None:
    arch = canonical_arch(pkg.arch)
    if not elves:
        if not problems:  # unread files may well be binaries
            report.add(
                Verdict.GREEN,
                "No compiled code",
                "Script-only or data package: it does not depend on the C library or the CPU.",
            )
        return

    def foreign(runs: bool) -> tuple[list[str], str]:
        odd = [e for e in elves if e.runs is runs and e.info.arch != arch]
        machines = sorted({e.info.arch or f"unknown machine {e.info.machine}" for e in odd})
        return sorted({e.path for e in odd}), ", ".join(machines)

    wrong, found = foreign(True)
    if wrong:
        if arch == "noarch":
            title = f"Package says noarch but contains {found} binaries"
        else:
            title = f"Binaries are for {found}, the package says {arch}"
        report.add(Verdict.RED, title, _short(wrong), "Use a build for the right architecture.")
    # Firmware and object files are not run by this CPU: a foreign one needs a look, no more.
    other, found = foreign(False)
    if other:
        report.add(
            Verdict.YELLOW,
            f"Contains {found} firmware or object files",
            _short(other),
            "The CPU does not run these; check they are meant for a device or another system.",
        )


def _check_libc(report: Report, target: Distro, elves: list[ElfFile]) -> None:
    glibc_bins = [e for e in elves if e.info.libc == "glibc"]
    musl_bins = [e for e in elves if e.info.libc == "musl"]
    if target.libc == "musl" and glibc_bins:
        report.add(
            Verdict.RED,
            f"glibc binaries will not run on {target.label}",
            _short([e.path for e in glibc_bins]),
            _data().musl_alternatives,
        )
    if target.libc == "glibc" and musl_bins:
        report.add(
            Verdict.RED,
            f"musl binaries will not run on {target.label} as packaged",
            _short([e.path for e in musl_bins]),
            "They need the musl loader (/lib/ld-musl-*.so.1); use a glibc build of the software.",
        )
    if target.libc != "glibc":
        return
    needs = [e for e in glibc_bins if e.info.glibc]
    if not needs:
        return
    top = max((e.info.glibc for e in needs), key=version_key)
    if target.glibc is None:
        report.add(
            Verdict.GREEN, f"Needs glibc {top}; {target.label} is rolling with a current glibc"
        )
        return
    have = version_key(target.glibc)
    if version_key(top) > have:
        too_new = [e.path for e in needs if version_key(e.info.glibc) > have]
        report.add(
            Verdict.RED,
            f"Needs glibc {top}, {target.label} has {target.glibc}",
            _short(too_new),
            _data().glibc_too_old,
        )
    else:
        report.add(Verdict.GREEN, f"Needs glibc {top}; {target.label} has {target.glibc}")


def _check_mapping(report: Report, mapping: list[MappingResult], *, foreign: bool) -> None:
    def names(how: str) -> list[str]:
        return sorted(
            {str(m.source) for m in mapping if m.how == how and m.relation not in NEGATIVE}
        )

    if left_out := sorted(
        {
            f"{m.relation.value} {m.source}"
            for m in mapping
            if m.relation in NEGATIVE and m.target is None and m.how == "unmapped"
        }
    ):
        report.add(
            Verdict.YELLOW,
            f"{len(left_out)} conflicts/breaks/replaces left out",
            _short(left_out),
            "Their version bounds cannot be expressed on the target; an unconditional one would"
            " forbid or remove packages it should not. Check by hand if they matter.",
        )

    # Within one format an unknown name is normal; across formats it needs a look.
    if foreign and (kept := names("identity")):
        report.add(
            Verdict.YELLOW,
            f"{len(kept)} dependencies kept under their original names",
            _short(kept),
            "Check these names exist on the target, or use --map OLD=NEW / --drop-dep NAME.",
        )
    if unmapped := names("unmapped"):
        report.add(
            Verdict.YELLOW,
            f"{len(unmapped)} dependencies have no equivalent on the target",
            _short(unmapped),
            "Install the library another way, or use --map OLD=NEW / --drop-dep NAME.",
        )
    if missing := names("missing"):
        report.add(
            Verdict.YELLOW,
            f"{len(missing)} libraries the binaries need have no known target package",
            _short(missing),
            "Check they are bundled or installable on the target before relying on the package.",
        )
    if dropped := names("dropped"):
        report.add(Verdict.GREEN, "Dependencies not needed on the target removed", _short(dropped))
    if added := names("soname"):
        report.add(Verdict.GREEN, "Dependencies added from the binaries' needs", _short(added))


def _check_sysusers(report: Report, pkg: Package, mapping: list[MappingResult]) -> None:
    """rpm creates system accounts from user(NAME)/group(NAME); the target will not."""
    accounts: dict[str, None] = {}
    for m in mapping:
        if m.how == "sysuser" and (hit := SYSUSER.match(m.source.name)):
            accounts.setdefault(f"{hit[1]} {hit[2]}", None)
    if not accounts:
        return
    shipped = [f.path for f in pkg.files if f.path.startswith(_data().sysusers_dirs)]
    where = f"Defined in {_short(shipped)}." if shipped else "No sysusers.d file is shipped."
    report.add(
        Verdict.YELLOW,
        f"Needs system {_short(list(accounts))}; the target will not create it",
        where,
        _data().sysusers_fix,
    )


def _interpreter(line: str) -> str:
    """``#!/usr/bin/env python3`` -> ``python3``; ``#!/usr/bin/perl -w`` -> ``perl``."""
    words = line.removeprefix("#!").split()
    if not words:
        return ""
    prog = posixpath.basename(words[0])
    if prog == "env":
        rest = [w for w in words[1:] if not w.startswith("-")]
        prog = rest[0] if rest else ""
    return re.sub(r"^(python3|perl)[\d.]*$", r"\1", prog)


def _interpreters(pkg: Package) -> dict[str, list[str]]:
    """Interpreter -> payload files (and maintainer scripts) that need it."""
    wanted = _data().interpreters
    out: dict[str, list[str]] = {}
    if pkg.payload_root is not None:
        for entry in pkg.files:
            if entry.kind is not FileKind.FILE or not entry.mode & 0o111:
                continue
            try:
                with open_staged(pkg.payload_root, entry.path) as f:
                    head = f.read(_SHEBANG_MAX)
            except (OSError, TransposeError):
                continue
            if head.startswith(b"#!"):
                line = head.split(b"\n", 1)[0].decode("utf-8", "replace")
                if (prog := _interpreter(line)) in wanted:
                    out.setdefault(prog, []).append(entry.path)
    if pkg.scripts.present():
        prog = _interpreter(pkg.scripts.interpreter)
        if prog in wanted:
            out.setdefault(prog, []).append("maintainer scripts")
    return out


def _check_interpreters(report: Report, pkg: Package, target: Distro) -> None:
    t = tables()
    declared = {
        n
        for d in pkg.relations.get(Relation.DEPENDS, [])
        for n in (d.name, *(a.name for a in d.alternatives))
    }
    for prog, users in sorted(_interpreters(pkg).items()):
        row = t.commands.get(f"cmd:{prog}")
        cands = t.candidates(row, target) if row else []
        want = cands[0] if cands else prog
        if declared & {*cands, prog} or t.is_essential(want, target):
            continue
        report.add(
            Verdict.YELLOW,
            f"Uses {prog} but does not depend on it",
            _short(users),
            f"Install {want} on the target, or add the dependency with --map.",
        )


def _check_scripts(report: Report, pkg: Package, target: Distro) -> None:
    scripts = pkg.scripts.present()
    if not scripts:
        return
    flagged = False
    for name, text in scripts.items():
        hits: dict[str, list[int]] = {}
        for lineno, line in enumerate(text.splitlines(), 1):
            code = re.sub(r"(^|\s)#.*", "", line)  # drop shell comments
            for tool, pattern, native in _tool_patterns():
                if target.mapping not in native and pattern.search(code):
                    hits.setdefault(tool, []).append(lineno)
        for tool, lines in hits.items():
            flagged = True
            report.add(
                Verdict.YELLOW,
                f"{name} calls {tool}, which is not how {target.label} does it",
                f"{name} line{'s' if len(lines) > 1 else ''} {', '.join(map(str, lines))}",
                "Review the script, or convert with --no-scripts and do those steps by hand.",
            )
    if not flagged:
        report.add(
            Verdict.GREEN, "Maintainer scripts call no source-distro tools", ", ".join(scripts)
        )
