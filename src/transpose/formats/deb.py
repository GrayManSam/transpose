"""Debian binary packages (``.deb``): pure-Python reader and writer.

Format rules used here, and where they are written down:

- deb(5) (dpkg 1.23): an ``ar`` archive (common format, member names of at
  most 15 characters plus an optional trailing slash) holding, in this exact
  order, ``debian-binary`` (``2.0``), ``control.tar`` (none/gz/xz/zst) and
  ``data.tar`` (none/gz/xz/zst/bz2/lzma). Members whose names start with ``_``
  may sit between them and are ignored; members after ``data.tar`` are ignored.
  Tar members may be v7, ustar or the GNU subset; pax headers are not listed.
- deb-control(5) and deb822(5): the ``control`` file, field names are
  case-insensitive, continuation lines start with a space, blank lines of a
  long Description are written `` .``.
- deb-version(7): ``[epoch:]upstream-version[-debian-revision]`` and the
  characters each part may contain.
- Debian Policy 5.6.1: package names are ``[a-z0-9][a-z0-9+.-]+`` (lower case,
  at least two characters, starting alphanumeric).
- deb-control(5) / Debian Policy 7.1: relation fields; ``|`` alternatives
  only in Depends, Pre-Depends, Recommends and Suggests (Breaks, Conflicts,
  Replaces and Provides are plain lists); the operators are ``<< <= = >= >>``;
  the obsolete ``<`` and ``>`` mean ``<=`` and ``>=`` (Policy 7.1).
- deb-control(5): Provides may carry only an exact ``=`` version.
- deb-conffiles(5): one absolute path per line, optional leading flag
  (``remove-on-upgrade``); conffiles must be plain files in the package.
- deb-md5sums(5): ``<md5>  <path without leading slash>``.
- deb-substvars(5) / dpkg-gencontrol: Installed-Size in KiB, each file and
  symlink rounded up to whole KiB, one KiB per directory.
- Debian Policy 6.5: maintainer script arguments (``install``/``upgrade`` for
  preinst, ``configure <old-version>`` for postinst, ``remove``/``upgrade``
  for prerm and postrm).

Nothing from the package is executed. Every tar member is staged through
``formats/_tar.stage_members`` and therefore through :mod:`transpose.safety`.
"""

from __future__ import annotations

import dataclasses
import functools
import gzip
import hashlib
import io
import json
import lzma
import math
import os
import posixpath
import re
import shlex
import tarfile
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import IO, BinaryIO

from .. import safety
from ..distros import arch_for, canonical_arch
from ..model import (
    Dependency,
    FileEntry,
    FileKind,
    Format,
    Package,
    Relation,
    Scriptlets,
    TransposeError,
    UnsafePackageError,
)
from ._tar import (
    CORRUPT,
    TAR_STREAM_MAX,
    FileSlice,
    add_payload,
    bytes_member,
    open_tar_limited,
    stage_members,
)
from .base import WriteOptions

AR_MAGIC = b"!<arch>\n"
_AR_HEADER = 60
_AR_MAX_MEMBERS = 64  # a real .deb has three; anything near this is hostile
# control.tar holds small text files; this cap stops a control-member bomb
# before it is read into memory.
CONTROL_MAX_BYTES = 64 * 1024**2

# deb(5): allowed member suffixes.
_CONTROL_SUFFIXES = ("", ".gz", ".xz", ".zst")
_DATA_SUFFIXES = ("", ".gz", ".xz", ".zst", ".bz2", ".lzma")

# Writer compression choice -> member suffix. "auto" is xz: dpkg has read xz
# members since 1.15.6 (data) / 1.17.6 (control), every supported target;
# zstd needs dpkg >= 1.21.18 upstream (deb(5)).
_COMPRESSIONS = {"gzip": ".gz", "xz": ".xz", "zstd": ".zst", "none": ""}
_AUTO_COMPRESSION = "xz"

# Control fields -> neutral relations. Pre-Depends folds into depends (first).
_RELATION_FIELDS: dict[str, Relation] = {
    "pre-depends": Relation.DEPENDS,
    "depends": Relation.DEPENDS,
    "recommends": Relation.RECOMMENDS,
    "suggests": Relation.SUGGESTS,
    "provides": Relation.PROVIDES,
    "conflicts": Relation.CONFLICTS,
    "replaces": Relation.REPLACES,
    "breaks": Relation.BREAKS,
}
# Control field order on write.
_WRITE_RELATIONS: tuple[tuple[str, Relation], ...] = (
    ("Depends", Relation.DEPENDS),
    ("Recommends", Relation.RECOMMENDS),
    ("Suggests", Relation.SUGGESTS),
    ("Breaks", Relation.BREAKS),
    ("Conflicts", Relation.CONFLICTS),
    ("Provides", Relation.PROVIDES),
    ("Replaces", Relation.REPLACES),
)
_ALTERNATIVES_ALLOWED = {Relation.DEPENDS, Relation.RECOMMENDS, Relation.SUGGESTS}

# deb operator -> neutral operator. "<" and ">" are the obsolete spellings of
# "<=" and ">=" (Debian Policy 7.1).
_READ_OPS = {"<<": "<", "<=": "<=", "=": "=", ">=": ">=", ">>": ">", "<": "<=", ">": ">="}
_WRITE_OPS = {"<": "<<", "<=": "<=", "=": "=", ">=": ">=", ">": ">>"}

# Debian script name -> Scriptlets attribute (verbatim mode).
_SCRIPTS = {
    "preinst": "pre_install",
    "postinst": "post_install",
    "prerm": "pre_remove",
    "postrm": "post_remove",
}

# Control members with no neutral equivalent: dropped, and the user is told why.
_DROPPED_CONTROL = {
    "triggers": "dpkg triggers have no equivalent in other formats",
    "shlibs": "shlibs is build-time metadata for dpkg-shlibdeps",
    "symbols": "symbols is build-time metadata for dpkg-shlibdeps",
    "config": "debconf config script is not carried (needs debconf)",
    "templates": "debconf templates are not carried (needs debconf)",
}
_DROPPED_FIELDS = {
    "enhances": "Enhances has no equivalent relation",
    "essential": "Essential has no equivalent",
    "protected": "Protected has no equivalent",
}

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
_LOOSE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")
_UPSTREAM_BAD = re.compile(r"[^A-Za-z0-9.+~:-]")
_REVISION_BAD = re.compile(r"[^A-Za-z0-9.+~]")
_ARCH_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_REL_RE = re.compile(
    r"""^(?P<name>[^\s:(\[<]+)
        (?::(?P<archq>[A-Za-z0-9-]+))?
        \s*(?:\(\s*(?P<op><<|<=|>=|>>|=|<|>)\s*(?P<ver>[^\s)]+)\s*\))?
        \s*(?P<archs>\[[^\]]*\])?
        \s*(?P<profiles>(?:<[^>]*>\s*)*)$""",
    re.VERBOSE,
)
_SHELLS = {"sh", "bash", "dash"}

_WriteStream = IO[bytes] | io.BufferedIOBase


# ── ar container ─────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class _ArMember:
    name: str
    offset: int
    size: int


def _ar_members(fh: BinaryIO, total: int) -> list[_ArMember]:
    """Member table of an ar archive, validating every header against the file."""
    if fh.read(len(AR_MAGIC)) != AR_MAGIC:
        raise TransposeError("not an ar archive (bad magic)")
    members: list[_ArMember] = []
    pos = len(AR_MAGIC)
    while pos < total:
        fh.seek(pos)
        hdr = fh.read(_AR_HEADER)
        if len(hdr) == 1 and hdr == b"\n":  # trailing pad byte
            break
        if len(hdr) < _AR_HEADER or hdr[58:60] != b"`\n":
            raise TransposeError(f"corrupt ar member header at byte {pos}")
        try:
            name = hdr[0:16].decode("ascii").rstrip(" ").removesuffix("/")
        except UnicodeDecodeError as e:
            raise UnsafePackageError(f"non-ASCII ar member name at byte {pos}") from e
        size_field = hdr[48:58].strip()
        if not size_field.isdigit():
            raise TransposeError(f"corrupt ar member size for {name!r}")
        size = int(size_field)
        start = pos + _AR_HEADER
        if start + size > total:
            raise TransposeError(f"ar member {name!r} runs past the end of the file")
        members.append(_ArMember(name, start, size))
        if len(members) > _AR_MAX_MEMBERS:
            raise UnsafePackageError(f"more than {_AR_MAX_MEMBERS} ar members; refusing")
        pos = start + size + (size & 1)
    return members


_TAR_ERRORS: tuple[type[BaseException], ...] = (*CORRUPT, OSError)


@contextmanager
def _member_tar(
    fh: BinaryIO, member: _ArMember, max_bytes: int = TAR_STREAM_MAX
) -> Iterator[tarfile.TarFile]:
    stream: IO[bytes] = io.BufferedReader(FileSlice(fh, member.offset, member.size))
    if member.name.endswith(".lzma"):  # legacy lzma-alone: no magic for the sniffer to see
        stream = lzma.LZMAFile(stream, format=lzma.FORMAT_ALONE)  # noqa: SIM115 (closed below)
    try:
        with open_tar_limited(stream, max_bytes) as tar:
            yield tar
    except _TAR_ERRORS as e:
        raise TransposeError(f"{member.name}: not a readable tar archive ({e})") from e
    finally:
        stream.close()  # the slice only; the package file stays open for the caller


@dataclass(frozen=True, slots=True)
class _Layout:
    control: _ArMember
    data: _ArMember


def _layout(fh: BinaryIO, members: list[_ArMember], pkg_notes: list[str]) -> _Layout:
    """Check the member order deb(5) prescribes and return the two tars."""
    if not members or members[0].name != "debian-binary":
        raise TransposeError("not a .deb: first ar member is not debian-binary")
    first = members[0]
    fh.seek(first.offset)
    head = fh.read(min(first.size, 64)).decode("ascii", "replace").splitlines()
    fmt_version = head[0].strip() if head else ""
    if fmt_version.split(".")[0] != "2":
        raise TransposeError(f"unsupported .deb format version {fmt_version!r} (need 2.x)")
    control: _ArMember | None = None
    data: _ArMember | None = None
    for m in members[1:]:
        if data is not None:
            pkg_notes.append(f"ignored ar member {m.name!r} after data.tar (deb(5))")
            continue
        if m.name.startswith("_"):
            continue
        if control is None:
            control = _expect(m, "control.tar", _CONTROL_SUFFIXES)
        else:
            data = _expect(m, "data.tar", _DATA_SUFFIXES)
    if control is None or data is None:
        raise TransposeError("not a .deb: control.tar or data.tar member is missing")
    return _Layout(control, data)


def _expect(m: _ArMember, stem: str, suffixes: tuple[str, ...]) -> _ArMember:
    if not m.name.startswith(stem) or m.name[len(stem) :] not in suffixes:
        raise TransposeError(f"unexpected ar member {m.name!r} where {stem} belongs (deb(5))")
    return m


# ── reading ──────────────────────────────────────────────────────────────────


def parse_control(text: str) -> dict[str, str]:
    """First deb822 paragraph as ``{lower-case field: value}``.

    Continuation lines are kept with a newline and their leading space, so
    multi-line fields (Description) can be decoded by the caller.
    """
    fields: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines():
        if not line.strip():
            if fields:
                break
            continue
        if line[0] in " \t":
            if current is None:
                raise TransposeError(f"control: continuation line before any field: {line!r}")
            fields[current] += "\n" + line
            continue
        name, sep, value = line.partition(":")
        if not sep or not name.strip():
            raise TransposeError(f"control: malformed line {line!r}")
        current = name.strip().lower()
        fields[current] = value.strip()
    return fields


def _description(value: str) -> tuple[str, str]:
    lines = value.split("\n")
    summary = lines[0].strip()
    body: list[str] = []
    for line in lines[1:]:
        text = line[1:] if line[:1] in (" ", "\t") else line
        body.append("" if text.strip() == "." else text)
    return summary, "\n".join(body).strip("\n")


def parse_relations(value: str, field: str, notes: list[str]) -> list[Dependency]:
    """Parse a relation field (Debian Policy 7.1) into dependencies.

    Architecture qualifiers, architecture restrictions and build profiles
    are dropped with a note; an entry that does not parse is dropped with a note.
    """
    deps: list[Dependency] = []
    flat = " ".join(value.split())
    for group in flat.split(","):
        group = group.strip()
        if not group:
            continue
        choices: list[Dependency] = []
        for alt in group.split("|"):
            dep = _parse_one(alt.strip(), field, notes)
            if dep is not None:
                choices.append(dep)
        if choices:
            deps.append(dataclasses.replace(choices[0], alternatives=tuple(choices[1:])))
    return deps


def _parse_one(text: str, field: str, notes: list[str]) -> Dependency | None:
    m = _REL_RE.match(text)
    if m is None:
        notes.append(f"{field}: could not parse {text!r}; dropped")
        return None
    name = m["name"]
    if m["archq"]:
        notes.append(f"{field}: architecture qualifier dropped from {name}:{m['archq']}")
    if m["archs"] or m["profiles"].strip():
        notes.append(f"{field}: architecture/profile restriction dropped from {text!r}")
    if m["op"] is None:
        return Dependency(name)
    if m["op"] in ("<", ">"):
        notes.append(f"{field}: obsolete operator {m['op']!r} read as {_READ_OPS[m['op']]!r}")
    return Dependency(name, _READ_OPS[m["op"]], m["ver"])


def split_version(full: str) -> tuple[int, str, str]:
    """``[epoch:]upstream[-revision]`` -> (epoch, upstream, revision) (deb-version(7))."""
    epoch = 0
    rest = full.strip()
    head, sep, tail = rest.partition(":")
    if sep:
        if not head.isdigit():
            raise TransposeError(f"bad epoch in version {full!r}")
        epoch, rest = int(head), tail
    upstream, sep, revision = rest.rpartition("-")
    if not sep:
        upstream, revision = rest, ""
    if not upstream:
        raise TransposeError(f"bad version {full!r}")
    return epoch, upstream, revision


@dataclass(frozen=True, slots=True)
class _Shebang:
    """A parsed ``#!`` line. ``prog`` is an absolute path, or a bare name that
    ``env`` looked up in PATH (``via_env``); ``args`` are the words after it."""

    prog: str
    args: tuple[str, ...]
    via_env: str = ""


# env(1) options that take a separate argument.
_ENV_OPTS_WITH_ARG = {"-u", "--unset", "-C", "--chdir"}


def _shebang(line: str) -> _Shebang | None:
    """Parse a ``#!`` line, or an interpreter string such as ``/usr/bin/env bash``.

    ``#!/usr/bin/env [options] [NAME=VALUE...] prog args`` runs ``prog`` found
    in PATH (env(1)); ``-S`` only splits the rest, which ``split()`` already did.
    """
    words = line.removeprefix("#!").split()
    if not words:
        return None
    if posixpath.basename(words[0]) != "env":
        return _Shebang(words[0], tuple(words[1:]))
    rest = words[1:]
    while rest and (rest[0].startswith("-") or "=" in rest[0]):
        rest = rest[2:] if rest[0] in _ENV_OPTS_WITH_ARG else rest[1:]
    if not rest:
        return None
    return _Shebang(rest[0], tuple(rest[1:]), via_env=words[0])


def _interpreter(body: str) -> str:
    """The interpreter a script names: its program, ``/usr/bin/env prog`` for env."""
    first = body.split("\n", 1)[0]
    if not first.startswith("#!"):
        return ""
    sb = _shebang(first)
    if sb is None:
        return ""
    return f"{sb.via_env} {sb.prog}" if sb.via_env else sb.prog


class DebReader:
    format = Format.DEB

    def sniff(self, path: Path, head: bytes) -> bool:
        if not head.startswith(AR_MAGIC) or len(head) < len(AR_MAGIC) + 16:
            return False
        name = head[8:24].decode("ascii", "replace").rstrip(" ").removesuffix("/")
        return name == "debian-binary"

    def read(self, path: Path, staging: Path) -> Package:
        staging.mkdir(parents=True, exist_ok=True)
        notes: list[str] = []
        with path.open("rb") as fh:
            layout = _layout(fh, _ar_members(fh, path.stat().st_size), notes)
            control = _read_control_members(fh, layout.control, staging, notes)
            with _member_tar(fh, layout.data) as tar:
                files = stage_members(tar, staging, budget=safety.ExtractBudget())
        pkg = _package_from(control, files, staging, notes)
        for n in notes:
            pkg.note(n)
        return pkg


def _read_control_members(
    fh: BinaryIO, member: _ArMember, staging: Path, notes: list[str]
) -> dict[str, bytes]:
    """Top-level regular files of control.tar, by name. Nothing is written to disk."""
    found: dict[str, bytes] = {}

    def grab(ipath: str, m: tarfile.TarInfo, data: bytes | None) -> None:
        name = ipath.lstrip("/")
        if data is None:
            if not m.isdir():
                notes.append(f"control member {name!r} is not a regular file; ignored")
            return
        if "/" in name:
            notes.append(f"control member {name!r} is nested; ignored")
            return
        found[name] = data

    budget = safety.ExtractBudget(max_total=CONTROL_MAX_BYTES, max_entries=1000)
    # the stream cap: the members' budget plus room for tar headers and padding
    with _member_tar(fh, member, CONTROL_MAX_BYTES + 1024**2) as tar:
        stage_members(tar, staging, skip=lambda _p: True, budget=budget, on_skipped=grab)
    if "control" not in found:
        raise TransposeError("control.tar has no control file")
    return found


def _text(data: bytes, what: str, notes: list[str]) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        notes.append(f"{what} is not valid UTF-8; undecodable bytes replaced")
        return data.decode("utf-8", "replace")


def _package_from(
    control: dict[str, bytes], files: list[FileEntry], staging: Path, notes: list[str]
) -> Package:
    fields = parse_control(_text(control["control"], "control", notes))
    for required in ("package", "version"):
        if not fields.get(required):
            raise TransposeError(f"control: missing {required.capitalize()} field")
    epoch, version, release = split_version(fields["version"])
    summary, description = _description(fields.get("description", ""))
    relations: dict[Relation, list[Dependency]] = {}
    for field, rel in _RELATION_FIELDS.items():
        if field in fields:
            parsed = parse_relations(fields[field], field.title(), notes)
            relations.setdefault(rel, []).extend(parsed)
            if field == "pre-depends" and parsed:
                notes.append("Pre-Depends merged into depends (pre-unpack ordering is lost)")
    for field, reason in _DROPPED_FIELDS.items():
        if field in fields:
            notes.append(f"{field.title()}: {fields[field]!r} dropped: {reason}")
    multi_arch = fields.get("multi-arch", "no")
    if multi_arch != "no":
        notes.append(f"Multi-Arch: {multi_arch} dropped: no equivalent outside dpkg")

    scripts = Scriptlets()
    interpreter = ""
    for name, attr in _SCRIPTS.items():
        if name in control:
            body = _text(control[name], name, notes)
            setattr(scripts, attr, body)
            interpreter = interpreter or _interpreter(body)
    scripts.interpreter = interpreter or "/bin/sh"

    files = _mark_conffiles(files, control, notes)
    if "md5sums" in control:
        _verify_md5sums(_text(control["md5sums"], "md5sums", notes), staging, notes)
    known = {"control", "md5sums", "conffiles", *_SCRIPTS}
    for name in sorted(control):
        if name in known:
            continue
        reason = _DROPPED_CONTROL.get(name, "unknown control member")
        notes.append(f"control member {name!r} dropped: {reason}")

    return Package(
        name=fields["package"],
        version=version,
        release=release,
        epoch=epoch,
        arch=canonical_arch(fields.get("architecture", "all")),
        summary=summary,
        description=description,
        url=fields.get("homepage", ""),
        maintainer=fields.get("maintainer", ""),
        vendor=fields.get("origin", ""),
        group=fields.get("section", ""),
        relations=relations,
        scripts=scripts,
        files=files,
        payload_root=staging,
        source_format=Format.DEB,
    )


def _mark_conffiles(
    files: list[FileEntry], control: dict[str, bytes], notes: list[str]
) -> list[FileEntry]:
    if "conffiles" not in control:
        return files
    wanted: set[str] = set()
    for line in _text(control["conffiles"], "conffiles", notes).splitlines():
        tokens = line.split()
        if not tokens:
            continue
        path, flags = tokens[-1], tokens[:-1]
        if "remove-on-upgrade" in flags:
            notes.append(f"conffile {path} marked remove-on-upgrade: no equivalent; dropped")
            continue
        if flags:
            notes.append(f"conffile {path}: unknown flags {' '.join(flags)!r} ignored")
        wanted.add(safety.normalize_member(path))
    present = {f.path for f in files if f.kind in (FileKind.FILE, FileKind.HARDLINK)}
    for missing in sorted(wanted - present):
        notes.append(f"conffile {missing} is not a file in the package; ignored")
    return [dataclasses.replace(f, is_config=True) if f.path in wanted else f for f in files]


def _verify_md5sums(text: str, staging: Path, notes: list[str]) -> None:
    for line in text.splitlines():
        digest, _, rel = line.strip().partition(" ")
        rel = rel.strip()
        if not digest or not rel:
            continue
        ipath = safety.normalize_member(rel)
        target = safety.staged_path(staging, ipath)
        if not target.is_file() or target.is_symlink():
            continue
        if _md5(target) != digest.lower():
            notes.append(f"md5sums mismatch for {ipath}: the package may be corrupt")


def _md5(path: Path) -> str:
    h = hashlib.md5(usedforsecurity=False)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


# ── writing: names, versions, relations ──────────────────────────────────────


def debian_name(name: str) -> str:
    """A Debian Policy 5.6.1 valid package name (lower case, ``[a-z0-9+.-]``)."""
    cleaned = re.sub(r"[^a-z0-9+.-]+", "-", name.strip().lower())
    cleaned = re.sub(r"^[^a-z0-9]+", "", cleaned)
    if len(cleaned) < 2:
        raise TransposeError(f"cannot make a valid Debian package name from {name!r}")
    return cleaned


def _clean_part(value: str, bad: re.Pattern[str], what: str, notes: list[str]) -> str:
    cleaned = bad.sub(".", value)
    if cleaned != value:
        notes.append(f"{what} {value!r} written as {cleaned!r} (deb-version(7) characters)")
    return cleaned


@functools.cache
def _section_table() -> tuple[frozenset[str], frozenset[str]]:
    """(sections, areas) from ``data/deb_sections.json``."""
    text = resources.files("transpose").joinpath("data/deb_sections.json").read_text("utf-8")
    data = json.loads(text)
    return frozenset(data["sections"]), frozenset(data["areas"])


def debian_section(group: str) -> str:
    """``group`` as a Debian Section (Debian Policy 2.4), or "" when it is not one.

    Only archive sections are kept, optionally after an area (``contrib/net``);
    an RPM Group such as ``Applications/System`` is not a section.
    """
    sections, areas = _section_table()
    value = group.strip().lower()
    area, _, name = value.rpartition("/")
    if area == "main":
        area = ""
    if name in sections and (not area or area in areas):
        return f"{area}/{name}" if area else name
    return ""


def _digit_first(upstream: str, what: str, notes: list[str]) -> str:
    """deb-version(7): upstream-version should start with a digit, and dpkg's
    control parser (dpkg-deb --build, dpkg -i) rejects one that does not.
    Prefix ``0~``, the Debian convention for snapshots: it sorts below any
    release, since ``~`` sorts before everything, even the end of a part."""
    if not upstream or upstream[0].isdigit():
        return upstream
    fixed = f"0~{upstream}"
    notes.append(f"{what} {upstream!r} does not start with a digit: written as {fixed!r}")
    return fixed


def debian_version(pkg: Package, notes: list[str]) -> tuple[str, str]:
    """(control Version, file-name version) for ``pkg`` (deb-version(7))."""
    upstream = _clean_part(pkg.version, _UPSTREAM_BAD, "version", notes)
    revision = _clean_part(pkg.release, _REVISION_BAD, "release", notes)
    if not upstream:
        raise TransposeError("package has no version")
    upstream = _digit_first(upstream, "version", notes)
    if "-" in upstream and not revision:
        notes.append(f"version {upstream!r} contains '-': added Debian revision 0")
        revision = "0"
    tail = f"{upstream}-{revision}" if revision else upstream
    epoch = pkg.epoch
    # deb-version(7): a colon in upstream-version needs an explicit epoch.
    head = f"{epoch}:" if epoch or ":" in upstream else ""
    return head + tail, tail


def _dep_name(name: str, field: str, notes: list[str]) -> str | None:
    if _NAME_RE.match(name):
        return name
    if _LOOSE_NAME_RE.match(name):
        fixed = debian_name(name) if len(name) >= 2 else ""
        if fixed:
            notes.append(f"{field}: {name!r} written as {fixed!r} (Debian Policy 5.6.1)")
            return fixed
    notes.append(f"{field}: {name!r} is not a Debian package name; dropped (map it first)")
    return None


def _dep_text(d: Dependency, rel: Relation, field: str, notes: list[str]) -> str | None:
    name = _dep_name(d.name, field, notes)
    if name is None:
        return None
    if not d.op:
        return name
    op = _WRITE_OPS[d.op]
    if rel is Relation.PROVIDES and op != "=":
        notes.append(f"Provides: {d} written without version (only '=' allowed, deb-control(5))")
        return name
    try:
        epoch, upstream, revision = split_version(d.version)
    except TransposeError:
        notes.append(f"{field}: version {d.version!r} of {d.name} is not a Debian version; dropped")
        return name
    what = f"{field} {d.name} version"
    up = _digit_first(_clean_part(upstream, _UPSTREAM_BAD, what, notes), what, notes)
    rv = _clean_part(revision, _REVISION_BAD, f"{field} {d.name} release", notes)
    version = (f"{epoch}:" if epoch else "") + (f"{up}-{rv}" if rv else up)
    return f"{name} ({op} {version})"


def format_relations(deps: list[Dependency], rel: Relation, field: str, notes: list[str]) -> str:
    groups: list[str] = []
    for d in deps:
        choices = [dataclasses.replace(d, alternatives=()), *d.alternatives]
        if rel not in _ALTERNATIVES_ALLOWED and len(choices) > 1:
            notes.append(
                f"{field}: alternatives in {d} written as separate entries (deb-control(5))"
            )
            groups.extend(t for c in choices if (t := _dep_text(c, rel, field, notes)))
            continue
        texts = [t for c in choices if (t := _dep_text(c, rel, field, notes))]
        if texts:
            groups.append(" | ".join(texts))
    unique = list(dict.fromkeys(groups))
    return ", ".join(unique)


def _one_line(value: str) -> str:
    return " ".join(value.split())


def _description_field(pkg: Package, name: str) -> str:
    lines = [ln for ln in pkg.summary.splitlines() if ln.strip()]
    long_lines = pkg.description.splitlines()
    summary = _one_line(lines[0]) if lines else ""
    if not summary:
        first = next((ln for ln in long_lines if ln.strip()), "")
        summary = _one_line(first) or name
    body = [f" {ln.rstrip()}" if ln.strip() else " ." for ln in long_lines]
    while body and body[-1] == " .":
        body.pop()
    while body and body[0] == " .":
        body.pop(0)
    return "\n".join([summary, *body])


# ── writing: maintainer scripts ──────────────────────────────────────────────


def _with_shebang(body: str, interpreter: str) -> str:
    text = body if body.endswith("\n") else body + "\n"
    return text if text.startswith("#!") else f"#!{interpreter}\n{text}"


# `set` options a shebang may carry that are safe to apply inside a subshell.
_SET_FLAGS_RE = re.compile(r"^[-+][A-Za-z]+$")
_ALL_ARGS = '"$@"'


def _embed(body: str, interpreter: str, argv: str = _ALL_ARGS) -> tuple[str, str] | None:
    """(shell snippet running ``body`` with arguments ``argv``, program it needs).

    ``argv`` is shell text (``"$@"``, or a count for RPM bodies). Shell bodies
    run in a subshell, so they keep the dispatcher's stdin; shebang flags such
    as ``-e`` are applied there with ``set``. Other programs read the body from
    a here-document (``prog args - argv``). None when no program can be told.
    """
    first = body.split("\n", 1)[0]
    sb = _shebang(first) if first.startswith("#!") else _shebang(interpreter)
    if sb is None:
        return None
    text = body if body.endswith("\n") else body + "\n"
    is_shell = posixpath.basename(sb.prog) in _SHELLS
    if is_shell and all(_SET_FLAGS_RE.match(a) for a in sb.args):
        set_line = ""
        if sb.args or argv != _ALL_ARGS:
            set_line = f"set {' '.join([*sb.args, '--', argv])}\n"
        return f"(\n{set_line}{text})", sb.prog
    delim = "TRANSPOSE_SCRIPT_EOF"
    while delim in body:
        delim += "_"
    cmd = " ".join(shlex.quote(w) for w in (sb.prog, *sb.args))
    stdin_arg = "-s --" if is_shell else "-"
    return f"{cmd} {stdin_arg} {argv} <<'{delim}'\n{text}{delim}", "/bin/sh"


class _Snippets:
    """Builds body snippets for one maintainer script and remembers the
    programs they need, to choose the dispatcher's own shell."""

    def __init__(self, interpreter: str, notes: list[str]) -> None:
        self.interpreter = interpreter
        self.notes = notes
        self.progs: set[str] = set()

    def __call__(self, body: str, argv: str = _ALL_ARGS) -> str | None:
        made = _embed(body, self.interpreter, argv)
        if made is None:
            first = body.split("\n", 1)[0]
            self.notes.append(f"maintainer script with unusable interpreter {first!r}; dropped")
            return None
        self.progs.add(made[1])
        return made[0]

    def script(self, name: str, how: str, body: str) -> str:
        bash = any(posixpath.basename(p) == "bash" for p in self.progs)
        return (
            f"#!{'/bin/bash' if bash else '/bin/sh'}\n# {name} written by transpose: {how}\n{body}"
        )


# Sources whose scripts each run in one phase only (Arch .INSTALL functions,
# Alpine .pre-install etc.), so under dpkg they need a phase guard.
_PHASE_SOURCES = {Format.ARCH, Format.APK}

# dpkg action (Debian Policy 6.5) -> the $1 an RPM scriptlet sees: the number
# of instances left installed when it finishes (Fedora Packaging Guidelines,
# Scriptlets: %pre/%post 1 on install, 2 on upgrade; %preun/%postun 0 on
# erase, 1 on upgrade). postinst is handled apart (install vs upgrade by $2).
# postrm maps only "remove": dpkg calls "purge" after it, which would run the
# %postun body a second time.
_RPM_ARGS: dict[str, tuple[tuple[str, str], ...]] = {
    "preinst": (("install", "1"), ("upgrade", "2")),
    "prerm": (("remove", "0"), ("upgrade", "1")),
    "postrm": (("remove", "0"), ("upgrade", "1")),
}
_RPM_ATTRS = {"preinst": "pre_install", "prerm": "pre_remove", "postrm": "post_remove"}


def maintainer_scripts(
    s: Scriptlets, notes: list[str], source: Format | None = None
) -> dict[str, str]:
    """Debian maintainer scripts for ``s``, written for dpkg's calls (Debian Policy 6.5).

    - deb (or unknown) source without upgrade scripts: each body verbatim.
    - rpm source: each body runs with RPM's ``$1`` (instance count) mapped
      from dpkg's arguments, and only for the actions RPM has.
    - Arch or Alpine source, or any source with pre_upgrade/post_upgrade:
      each body runs only in its own phase. postinst tells install from
      upgrade by ``$2``, which dpkg also sets when a removed but not purged
      package is installed again.
    """
    interp = s.interpreter or "/bin/sh"
    if not s.present():
        return {}
    if not interp.startswith("/"):
        notes.append(f"maintainer scripts need interpreter {interp!r}; dropped")
        return {}
    upgrades = bool(s.pre_upgrade.strip() or s.post_upgrade.strip())
    if source is Format.RPM and not upgrades:
        notes.append(
            "maintainer scripts from rpm: dpkg's arguments (Debian Policy 6.5) are "
            "mapped to RPM's $1 instance count (1 install, 2 upgrade, 0 erase); "
            "other dpkg actions skip them"
        )
        return _rpm_scripts(s, interp, notes)
    if source is not None and source is not Format.DEB:
        notes.append(
            f"maintainer scripts from {source.value} now run under dpkg, which passes "
            "its own arguments (Debian Policy 6.5); review any use of $1/$2"
        )
    if upgrades or source in _PHASE_SOURCES:
        return _phase_scripts(s, interp, notes)
    out = {}
    for name, attr in _SCRIPTS.items():
        body: str = getattr(s, attr)
        if body.strip():
            out[name] = _with_shebang(body, interp)
    return out


def _rpm_scripts(s: Scriptlets, interp: str, notes: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    var = '"$transpose_rpm_arg"'
    for name in ("preinst", "postinst", "prerm", "postrm"):
        body: str = getattr(s, _SCRIPTS[name])
        if not body.strip():
            continue
        snippets = _Snippets(interp, notes)
        text = snippets(body, var)
        if text is None:
            continue
        if name == "postinst":
            arms = (
                'configure)\nif [ -z "${2:-}" ]; then transpose_rpm_arg=1; '
                "else transpose_rpm_arg=2; fi\n;;\n"
            )
        else:
            arms = "".join(f"{act}) transpose_rpm_arg={n} ;;\n" for act, n in _RPM_ARGS[name])
        dispatch = f'case "${{1:-}}" in\n{arms}*) exit 0 ;;\nesac\n{text}\n'
        out[name] = snippets.script(name, "the rpm scriptlet runs with RPM's $1.", dispatch)
    return out


def _phase_scripts(s: Scriptlets, interp: str, notes: list[str]) -> dict[str, str]:
    phases: dict[str, list[tuple[str, str]]] = {
        "preinst": [("install", s.pre_install), ("upgrade", s.pre_upgrade)],
        "prerm": [("remove", s.pre_remove)],
        "postrm": [("remove", s.post_remove)],
    }
    out: dict[str, str] = {}
    for name in ("preinst", "postinst", "prerm", "postrm"):
        snippet = _Snippets(interp, notes)
        arms: list[str] = []
        if name == "postinst":
            fresh = snippet(s.post_install) if s.post_install.strip() else None
            again = snippet(s.post_upgrade) if s.post_upgrade.strip() else None
            # One if/else, so the exit status is the status of the body that ran.
            inner = ""
            if fresh and again:
                inner = f'if [ -z "${{2:-}}" ]; then\n{fresh}\nelse\n{again}\nfi'
            elif fresh:
                inner = f'if [ -z "${{2:-}}" ]; then\n{fresh}\nfi'
            elif again:
                inner = f'if [ -n "${{2:-}}" ]; then\n{again}\nfi'
            if inner:
                arms.append(f"configure)\n{inner}\n;;\n")
        else:
            for pattern, body in phases[name]:
                if body.strip() and (text := snippet(body)) is not None:
                    arms.append(f"{pattern})\n{text}\n;;\n")
        if not arms:
            continue
        dispatch = f'case "${{1:-}}" in\n{"".join(arms)}esac\n'
        out[name] = snippet.script(
            name, "each original script runs only in its own phase.", dispatch
        )
    return out


# The dpkg call (Debian Policy 6.5) each phase of a foreign package manager
# stands for: (slot written, deb script it runs, dpkg arguments). pacman and
# apk pass the old version as $2 on upgrade (PKGBUILD(5), apk-tools); rpm
# passes none, so "0", older than any version, stands in for it.
_DPKG_CALLS = (
    ("pre_install", "pre_install", "install"),
    ("pre_upgrade", "pre_install", 'upgrade "${2:-0}"'),
    ("post_install", "post_install", "configure"),
    ("post_upgrade", "post_install", 'configure "${2:-0}"'),
    ("pre_remove", "pre_remove", "remove"),
    ("post_remove", "post_remove", "remove"),
)


def dpkg_phases(s: Scriptlets, notes: list[str]) -> Scriptlets:
    """deb maintainer scripts as six phase bodies for rpm, pacman or apk.

    Each body runs the original script with the arguments dpkg would pass
    (``install``, ``upgrade OLD``, ``configure [OLD]``, ``remove``), so a
    debhelper ``case "$1" in configure) ... *) exit 1`` takes the right arm
    instead of failing on the target's own ``$1``.
    """
    interp = s.interpreter or "/bin/sh"
    out = Scriptlets(interpreter="/bin/sh")
    snippets = _Snippets(interp, notes)
    for slot, source, argv in _DPKG_CALLS:
        body: str = getattr(s, source)
        if body.strip() and (text := snippets(body, argv)) is not None:
            setattr(out, slot, text + "\n")
    if not out.present():
        return out
    if any(posixpath.basename(p) == "bash" for p in snippets.progs):
        out.interpreter = "/bin/bash"
    notes.append(
        "deb maintainer scripts run with dpkg's arguments (install, upgrade, configure, "
        "remove); dpkg's purge and the old version's upgrade calls to prerm/postrm have no "
        "equivalent on this target"
    )
    return out


# ── writing: archive ─────────────────────────────────────────────────────────


def _zstd_writer(raw: BinaryIO, level: int) -> IO[bytes]:
    try:
        from compression import zstd  # type: ignore[import-not-found,unused-ignore]

        stream: IO[bytes] = zstd.ZstdFile(raw, mode="wb", level=level)
        return stream
    except ImportError:
        pass
    try:
        import zstandard  # type: ignore[import-not-found,unused-ignore]
    except ImportError as e:
        raise TransposeError(
            "zstd support needs Python 3.14+ or: pip install 'transpose-pkg[zstd]'"
        ) from e
    writer: IO[bytes] = zstandard.ZstdCompressor(level=level).stream_writer(raw, closefd=False)
    return writer


def _compressed(raw: BinaryIO, compression: str) -> _WriteStream:
    """A write stream compressing into ``raw``; closing it leaves ``raw`` open."""
    if compression == "gzip":
        return gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=9, mtime=0)
    if compression == "xz":
        return lzma.LZMAFile(raw, "wb", format=lzma.FORMAT_XZ, preset=6)
    if compression == "zstd":
        return _zstd_writer(raw, 19)
    raise TransposeError(f"deb: unknown compression {compression!r}")


def _build_tar(out: BinaryIO, compression: str, fill: Callable[[tarfile.TarFile], None]) -> None:
    stream = None if compression == "none" else _compressed(out, compression)
    try:
        target: _WriteStream = out if stream is None else stream
        with tarfile.open(fileobj=target, mode="w|", format=tarfile.GNU_FORMAT) as tar:
            fill(tar)
    finally:
        if stream is not None:
            stream.close()


def _dir_member(tar: tarfile.TarFile, name: str, mtime: int) -> None:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE
    ti.mode = 0o755
    ti.uname = ti.gname = "root"
    ti.mtime = mtime
    tar.addfile(ti)


def _ar_header(name: str, size: int, mtime: int) -> bytes:
    hdr = f"{name:<16}{mtime:<12}{0:<6}{0:<6}{'100644':<8}{size:<10}`\n".encode("ascii")
    if len(hdr) != _AR_HEADER:
        raise TransposeError(f"ar member {name!r} does not fit an ar header")
    return hdr


# rpm Obsoletes and pacman replaces remove the old package; dpkg does that only
# when Replaces comes with Breaks or Conflicts (Debian Policy 7.6.2).
OBSOLETING = (Format.RPM, Format.ARCH)


def _obsoletes_break(pkg: Package, notes: list[str]) -> dict[Relation, list[Dependency]]:
    rels = dict(pkg.relations)
    if pkg.source_format not in OBSOLETING:
        return rels
    have = {d.name for r in (Relation.BREAKS, Relation.CONFLICTS) for d in rels.get(r, [])}
    extra = [d for d in rels.get(Relation.REPLACES, []) if d.name not in have]
    if extra:
        rels[Relation.BREAKS] = [*rels.get(Relation.BREAKS, []), *extra]
        notes.append(
            "Replaces " + ", ".join(str(d) for d in extra) + " also written as Breaks, so dpkg "
            "removes the replaced package as the source package manager would"
        )
    return rels


def _root_owned(pkg: Package, notes: list[str]) -> Package:
    others = sorted(f.path for f in pkg.files if (f.owner, f.group) != ("root", "root"))
    if others:
        shown = ", ".join(others[:5]) + (" ..." if len(others) > 5 else "")
        notes.append(
            f"{len(others)} path(s) owned by non-root users written as root:root "
            f"(recreate ownership in postinst if needed): {shown}"
        )
    files = [dataclasses.replace(f, owner="root", group="root") for f in pkg.files]
    return dataclasses.replace(pkg, files=files)


def _installed_size_kib(pkg: Package, root: Path) -> int:
    """deb-substvars(5) Installed-Size: ceil(size/1024) per file or symlink,
    one per directory (explicit or implied parent), plus the root directory."""
    dirs = {"/"}
    total = 0
    for f in pkg.files:
        parts = f.path.strip("/").split("/")[:-1]
        dirs.update("/" + "/".join(parts[:i]) for i in range(1, len(parts) + 1))
        if f.kind is FileKind.DIR:
            dirs.add(f.path)
        elif f.kind is FileKind.SYMLINK:
            total += math.ceil(len(f.link_target.encode()) / 1024)
        else:
            total += math.ceil(safety.staged_path(root, f.path).stat().st_size / 1024)
    return total + len(dirs)


def _md5sums(pkg: Package, root: Path) -> str:
    lines = []
    for f in sorted(pkg.files, key=lambda e: e.path):
        if f.kind in (FileKind.FILE, FileKind.HARDLINK):
            lines.append(f"{_md5(safety.staged_path(root, f.path))}  {f.path.lstrip('/')}\n")
    return "".join(lines)


def _conffiles(pkg: Package, notes: list[str]) -> str:
    lines = []
    for f in sorted(pkg.config_files(), key=lambda e: e.path):
        if f.kind in (FileKind.FILE, FileKind.HARDLINK):
            lines.append(f.path + "\n")
        else:
            notes.append(f"config entry {f.path} is a {f.kind.value}, not a file: not a conffile")
    return "".join(lines)


def _mtime() -> int:
    env = os.environ.get("SOURCE_DATE_EPOCH", "")
    return int(env) if env.isdigit() else int(time.time())


class DebWriter:
    format = Format.DEB

    def file_name(self, pkg: Package, opts: WriteOptions) -> str:
        _, file_version = debian_version(pkg, [])
        return f"{debian_name(pkg.name)}_{file_version}_{self._arch(pkg)}.deb"

    def preview(self, pkg: Package, opts: WriteOptions) -> list[str]:
        notes: list[str] = []
        _root_owned(pkg, notes)
        self.control_text(pkg, 0, notes)
        _conffiles(pkg, notes)
        if opts.keep_scripts:
            maintainer_scripts(pkg.scripts, notes, pkg.source_format)
        elif pkg.scripts.present():
            notes.append("maintainer scripts left out (keep_scripts is off)")
        return notes

    @staticmethod
    def _arch(pkg: Package) -> str:
        arch = arch_for(canonical_arch(pkg.arch), Format.DEB)
        if not _ARCH_RE.match(arch):
            raise TransposeError(f"architecture {pkg.arch!r} has no Debian name")
        return arch

    def control_text(self, pkg: Package, installed_kib: int, notes: list[str]) -> str:
        name = debian_name(pkg.name)
        if name != pkg.name:
            notes.append(f"package name {pkg.name!r} written as {name!r} (Debian Policy 5.6.1)")
        version, _ = debian_version(pkg, notes)
        fields: list[tuple[str, str]] = [
            ("Package", name),
            ("Version", version),
            ("Architecture", self._arch(pkg)),
        ]
        if pkg.maintainer.strip():
            fields.append(("Maintainer", _one_line(pkg.maintainer)))
        else:
            notes.append("no maintainer known: Maintainer field left out")
        fields.append(("Installed-Size", str(installed_kib)))
        relations = _obsoletes_break(pkg, notes)
        for field, rel in _WRITE_RELATIONS:
            text = format_relations(relations.get(rel, []), rel, field, notes)
            if text:
                fields.append((field, text))
        section = debian_section(pkg.group)
        if section:
            fields.append(("Section", section))
        elif pkg.group.strip():
            notes.append(f"group {pkg.group!r} is not a Debian section name; Section left out")
        fields.append(("Priority", "optional"))
        if pkg.url.strip():
            fields.append(("Homepage", _one_line(pkg.url)))
        if pkg.vendor.strip():
            fields.append(("Origin", _one_line(pkg.vendor)))
        if pkg.license.strip():
            notes.append(
                f"license {pkg.license!r} has no control field; Debian records it in "
                f"/usr/share/doc/{name}/copyright, which this package does not add"
            )
        fields.append(("Description", _description_field(pkg, name)))
        return "".join(f"{k}: {v}\n" for k, v in fields)

    def write(self, pkg: Package, opts: WriteOptions) -> Path:
        if pkg.payload_root is None:
            raise TransposeError("package has no staged payload")
        root = pkg.payload_root
        compression = _AUTO_COMPRESSION if opts.compression == "auto" else opts.compression
        if compression not in _COMPRESSIONS:
            known = ", ".join(["auto", *_COMPRESSIONS])
            raise TransposeError(f"deb: unknown compression {opts.compression!r} (use {known})")
        suffix = _COMPRESSIONS[compression]
        notes: list[str] = []
        mtime = _mtime()
        payload = _root_owned(pkg, notes)
        control = self.control_text(pkg, _installed_size_kib(pkg, root), notes)
        members: list[tuple[str, bytes, int]] = [
            ("control", control.encode("utf-8"), 0o644),
            ("md5sums", _md5sums(pkg, root).encode("utf-8"), 0o644),
        ]
        conffiles = _conffiles(pkg, notes)
        if conffiles:
            members.append(("conffiles", conffiles.encode("utf-8"), 0o644))
        if opts.keep_scripts:
            scripts = maintainer_scripts(pkg.scripts, notes, pkg.source_format)
            for name, body in scripts.items():
                members.append((name, body.encode("utf-8"), 0o755))
        elif pkg.scripts.present():
            notes.append("maintainer scripts left out (keep_scripts is off)")

        def fill_control(tar: tarfile.TarFile) -> None:
            _dir_member(tar, "./", mtime)
            for name, data, mode in members:
                bytes_member(tar, f"./{name}", data, mode, mtime)

        def fill_data(tar: tarfile.TarFile) -> None:
            _dir_member(tar, "./", mtime)
            add_payload(tar, payload, prefix="./", mtime=mtime)

        opts.out_dir.mkdir(parents=True, exist_ok=True)
        out = opts.out_dir / self.file_name(pkg, opts)
        with tempfile.TemporaryDirectory(dir=opts.out_dir, prefix=".transpose-deb-") as tmp:
            control_tar = Path(tmp) / "control.tar"
            data_tar = Path(tmp) / "data.tar"
            with control_tar.open("wb") as fh:
                _build_tar(fh, compression, fill_control)
            with data_tar.open("wb") as fh:
                _build_tar(fh, compression, fill_data)
            partial = Path(tmp) / out.name
            with partial.open("wb") as fh:
                fh.write(AR_MAGIC)
                for name, src in (
                    ("debian-binary", None),
                    ("control.tar" + suffix, control_tar),
                    ("data.tar" + suffix, data_tar),
                ):
                    size = 4 if src is None else src.stat().st_size
                    fh.write(_ar_header(name, size, mtime))
                    if src is None:
                        fh.write(b"2.0\n")
                    else:
                        with src.open("rb") as part:
                            while chunk := part.read(1 << 20):
                                fh.write(chunk)
                    if size & 1:
                        fh.write(b"\n")
            os.replace(partial, out)
        for n in notes:
            pkg.note(n)
        return out


READER = DebReader()
WRITER = DebWriter()
