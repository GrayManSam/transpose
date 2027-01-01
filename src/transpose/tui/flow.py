"""The wizard's thin adapter over the shared pipeline.

Everything the screens show is computed here from ``transpose.convert``,
``transpose.distros``, ``transpose.formats`` and ``transpose.compat``; nothing
here reads, maps, assesses or writes a package by itself. No Textual import,
so the wizard's decisions can be tested without a terminal.
"""

from __future__ import annotations

import os
import re
import shlex
import tarfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlparse

from .. import convert, distros
from ..compat import Verdict
from ..distros import Distro
from ..formats import WriteOptions, readable, writable, writer_for
from ..model import (
    FileKind,
    Format,
    MissingToolError,
    Package,
    Relation,
    TransposeError,
    UnsafePackageError,
)

# File names the directory browser shows by default (press `a` to show every
# file). Only a display filter: the pipeline still identifies a package by its
# content (formats.detect), never by its name. Source: the format table in
# docs/SPEC.md section 4 and the tarball writer's output name.
PACKAGE_SUFFIXES = (
    ".deb",
    ".rpm",
    ".apk",
    ".pkg.tar.zst",
    ".pkg.tar.xz",
    ".tar.gz",
    ".tar.zst",
    ".tgz",
)

STEPS = ("File", "Package", "Target", "Report", "Done")

# What each verdict means, in the words the report screen uses.
VERDICT_MEANING = {
    Verdict.GREEN: "expected to install and run",
    Verdict.YELLOW: "installs; some things need a human look",
    Verdict.RED: "will not run as-is; read why below before writing",
}

# How to install an unsigned local package file on each family.
# Source: docs/SPEC.md section 6, U5 acceptance 6.
_INSTALL = {
    "debian": "sudo apt install {path}",
    "fedora": "sudo dnf install {path}",
    "rhel": "sudo dnf install {path}",
    "suse": "sudo zypper install {path}",
    "arch": "sudo pacman -U {path}",
    "alpine": "sudo apk add --allow-untrusted {path}",
}


# ── File step ────────────────────────────────────────────────────────────────


def looks_like_package(path: Path) -> bool:
    return path.name.lower().endswith(PACKAGE_SUFFIXES)


def normalize_path_text(text: str) -> str:
    """Turn what a terminal pastes on drag-and-drop into a plain path.

    Terminals paste a dropped file as ``'/a b/x.deb'``, ``/a\\ b/x.deb`` or
    ``file:///a%20b/x.deb``, often with a trailing space. Only the first line
    is used when several files were dropped.
    """
    lines = text.strip().splitlines()
    t = lines[0].strip() if lines else ""
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"":
        t = t[1:-1]
    elif "\\" in t:
        t = re.sub(r"\\(.)", r"\1", t)
    if t.startswith("file://"):
        t = unquote(urlparse(t).path)
    return t


def resolve_input(text: str, cwd: Path) -> Path:
    """The path the File input means, relative to the browser's folder."""
    raw = os.path.expanduser(normalize_path_text(text))
    p = Path(raw)
    return p if p.is_absolute() else cwd / p


def _common_prefix(names: list[str]) -> str:
    first, last = min(names), max(names)
    n = 0
    while n < len(first) and n < len(last) and first[n] == last[n]:
        n += 1
    return first[:n]


@dataclass(frozen=True, slots=True)
class Completion:
    text: str  # the input's new value
    matches: tuple[str, ...]  # names that matched, for a hint when ambiguous


def complete_path(text: str, cwd: Path) -> Completion:
    """Shell-style Tab completion: extend to the longest common prefix."""
    typed = normalize_path_text(text)
    expanded = os.path.expanduser(typed)
    base = Path(expanded) if os.path.isabs(expanded) else cwd / expanded
    if typed == "" or typed.endswith("/"):
        parent, stem = base, ""
    else:
        parent, stem = base.parent, base.name
    try:
        names = sorted(
            p.name
            for p in parent.iterdir()
            if p.name.startswith(stem) and (stem.startswith(".") or not p.name.startswith("."))
        )
    except OSError:
        return Completion(typed, ())
    if not names:
        return Completion(typed, ())
    common = _common_prefix(names)
    head = typed[: len(typed) - len(stem)]
    new = head + common
    if len(names) == 1 and (parent / names[0]).is_dir():
        new += "/"
    return Completion(new, tuple(names))


# ── Package step ─────────────────────────────────────────────────────────────


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{n} bytes" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} bytes"


def _count(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def package_rows(pkg: Package, path: Path) -> list[tuple[str, str]]:
    """The Package card: one (label, value) row per fact."""
    fmt = pkg.source_format.value if pkg.source_format else "unknown"
    rels = {r: len(ds) for r, ds in pkg.relations.items() if ds}
    needed = rels.get(Relation.DEPENDS, 0)
    others = ", ".join(f"{n} {r.value}" for r, n in rels.items() if r is not Relation.DEPENDS)
    deps = f"{needed} required" + (f" ({others})" if others else "")
    scripts = ", ".join(pkg.scripts.present()) or "none"
    kinds = {k: sum(1 for f in pkg.files if f.kind is k) for k in FileKind}
    links = kinds[FileKind.SYMLINK] + kinds[FileKind.HARDLINK]
    files = f"{_count(kinds[FileKind.FILE], 'file')}, {_count(kinds[FileKind.DIR], 'folder')}"
    if links:
        files += f", {_count(links, 'link')}"
    configs = len(pkg.config_files())
    if configs:
        files += f"; {configs} marked as config"
    try:
        on_disk = human_size(path.stat().st_size)
    except OSError:
        on_disk = "unknown"
    return [
        ("Format", fmt),
        ("Name", pkg.name),
        ("Version", pkg.full_version),
        ("Arch", pkg.arch),
        ("Summary", pkg.summary or "(none given)"),
        ("Dependencies", deps),
        ("Scripts", scripts),
        ("Files", files),
        ("Size", f"{human_size(pkg.installed_size())} installed, {on_disk} file"),
    ]


def unmapped_rows(pkg: Package) -> list[tuple[str, str, str, str, str]]:
    """Dependencies of a package converted without a target distro (tarball)."""
    needs = (Relation.DEPENDS, Relation.RECOMMENDS, Relation.SUGGESTS)
    return [
        (r.value, str(d), "(not mapped)", "tarball", "provide it yourself" if r in needs else "")
        for r, ds in pkg.relations.items()
        for d in ds
    ]


# ── Target step ──────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class TargetChoice:
    key: str  # what convert.prepare's ``to`` receives
    label: str
    format: Format
    distro: Distro | None  # None = plain tarball: no compatibility check
    is_host: bool
    can_write: bool

    @property
    def flags(self) -> str:
        parts = (["this machine"] if self.is_host else []) + (
            [] if self.can_write else ["no writer"]
        )
        return ", ".join(parts)

    def describe(self) -> str:
        """One sentence: what choosing this target will do."""
        if self.distro is None:
            what = f"Writes a portable {self.format.value} with install.sh; no compatibility check."
        else:
            what = (
                f"Writes the package as {self.format.value}; checks it against {self.distro.label}."
            )
        if not self.can_write:
            what += (
                f" This build of transpose cannot write {self.format.value} yet:"
                " you will see the report, but nothing can be written."
            )
        return what


def target_choices(host: Distro | None) -> list[TargetChoice]:
    """Every distro profile, then the plain formats (format -> its default distro)."""
    can = set(writable())
    rows = [
        TargetChoice(
            d.key, d.label, d.format, d, host is not None and d.key == host.key, d.format in can
        )
        for d in distros.all_distros()
    ]
    for fmt in Format:
        fmt_, distro = convert.resolve_target(fmt.value)
        label = (
            f"{fmt.value} (checked against {distro.label})"
            if distro
            else f"{fmt.value} (portable, any distro)"
        )
        rows.append(TargetChoice(fmt.value, label, fmt_, distro, False, fmt_ in can))
    return rows


def default_index(choices: list[TargetChoice]) -> int:
    for i, c in enumerate(choices):
        if c.is_host:
            return i
    return 0


# ── Report step ──────────────────────────────────────────────────────────────


def planned_output(plan: convert.Plan, out_dir: Path) -> Path:
    """Where Plan.write will put the file. Raises TransposeError if no writer."""
    writer = writer_for(plan.target_format)
    return out_dir / writer.file_name(
        plan.package, WriteOptions(target=plan.target, out_dir=out_dir)
    )


def writable_hint() -> str:
    return f"Go back (esc) and pick a target this build can write: {_names(writable())}."


def same_file(a: Path, b: Path) -> bool:
    try:
        return a.samefile(b)
    except OSError:
        return False


@dataclass(frozen=True, slots=True)
class FileMark:
    """What was at an output path before a write: (inode, size, mtime) or None."""

    path: Path
    before: tuple[int, int, int] | None


def _stamp(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.lstat()
    except OSError:
        return None
    return (st.st_ino, st.st_size, st.st_mtime_ns)


def mark_output(path: Path) -> FileMark:
    return FileMark(path, _stamp(path))


def remove_partial(mark: FileMark) -> bool:
    """After a failed write, delete what it left behind; True if something was removed.

    A file that was already there and that the failed write never touched stays.
    """
    now = _stamp(mark.path)
    if now is None or now == mark.before or mark.path.is_dir():
        return False
    try:
        mark.path.unlink()
    except OSError:
        return False
    return True


def mapping_rows(plan: convert.Plan) -> list[tuple[str, str, str, str, str]]:
    return [
        (
            m.relation.value,
            str(m.source),
            str(m.target) if m.target else "(dropped)",
            m.how,
            m.note,
        )
        for m in plan.mapping
    ]


# ── Done step ────────────────────────────────────────────────────────────────


def _tarball_top(out: Path) -> str | None:
    try:
        with tarfile.open(out) as tar:
            for m in tar:
                if m.name.endswith("/install.sh"):
                    return m.name.removesuffix("/install.sh")
    except (tarfile.TarError, OSError):
        return None
    return None


def install_command(out: Path, target: Distro | None, fmt: Format) -> str:
    """The exact command a person runs to install ``out``. The wizard never runs it."""
    if fmt is Format.TARBALL:
        top = _tarball_top(out)
        if top is None:
            return ""
        return (
            f"cd {shlex.quote(str(out.parent))} && tar xf {shlex.quote(out.name)}"
            f" && sudo ./{shlex.quote(top)}/install.sh"
        )
    if target is None:
        return ""
    template = _INSTALL.get(target.family)
    return template.format(path=shlex.quote(str(out))) if template else ""


# ── Errors ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Problem:
    what: str
    why: str
    next: str


def _names(fmts: Iterable[Format]) -> str:
    return ", ".join(f.value for f in fmts) or "none"


def explain(exc: BaseException, stage: str) -> Problem:
    """What happened, why, and the next thing to try, for one pipeline stage."""
    what = str(exc) or type(exc).__name__
    if isinstance(exc, UnsafePackageError):
        return Problem(
            what,
            "The package tried something transpose refuses, such as a path outside its"
            " own tree or a device node.",
            "Do not install it. Ask whoever published it for a clean build.",
        )
    if isinstance(exc, MissingToolError):
        return Problem(what, f"Writing this format needs {exc.tool}.", exc.hint)
    if isinstance(exc, OSError):
        return Problem(
            what,
            "The system refused the file operation.",
            "Check the path exists and you may read it (or write to the output folder).",
        )
    if not isinstance(exc, TransposeError):
        return Problem(
            f"{type(exc).__name__}: {what}",
            "This looks like a bug in transpose, not a problem with your file.",
            "Please report it at https://github.com/GrayManSam/transpose/issues.",
        )
    if stage == "read":
        return Problem(
            what,
            f"This build of transpose can read: {_names(readable())}.",
            "Pick another file, or check it is a complete download.",
        )
    if stage == "prepare":
        return Problem(
            what, "The check against the target could not finish.", "Pick another target."
        )
    if stage == "write":
        return Problem(
            what,
            f"This build of transpose can write: {_names(writable())}.",
            "Go back (esc) and pick another target, or another output folder.",
        )
    return Problem(what, "transpose stopped unexpectedly.", "Go back (esc) and try again.")
