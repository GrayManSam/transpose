"""Arch Linux packages: ``.pkg.tar.zst`` (read and write) and ``.pkg.tar.xz`` / ``.gz`` (read).

An Arch package is one compressed tar. Database files come first and start
with a dot: ``.PKGINFO`` (``key = value`` metadata), ``.MTREE`` (gzip'd mtree
of every entry with type, mode, uid/gid, size and sha256), ``.INSTALL`` (a
bash file defining ``pre_install``/``post_install``/``pre_upgrade``/
``post_upgrade``/``pre_remove``/``post_remove``) and optionally ``.BUILDINFO``
and ``.CHANGELOG``. The payload follows with names relative to ``/``.

Sources, checked against the pacman 7.0.0 / makepkg 7.0.0 installed here:
``write_pkginfo`` and ``create_package`` in ``/usr/bin/makepkg`` (field order,
``pkgver = [epoch:]pkgver-pkgrel``, mtree keywords ``type,uid,gid,mode,time,
size,sha256,link``), ``/usr/share/makepkg/lint_pkgbuild/{pkgname,pkgver,
pkgrel}.sh`` (name and version rules), PKGBUILD(5) (``backup`` paths have no
leading slash; install script function names and arguments) and libarchive's
mtree writer as shown by ``bsdtar --format=mtree`` (``\\ooo`` escapes).

Nothing from a package is executed: ``.INSTALL`` is parsed as text only.
"""

from __future__ import annotations

import dataclasses
import errno
import gzip
import hashlib
import io
import lzma
import os
import posixpath
import re
import stat
import tarfile
import tempfile
import time
import zlib
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO, cast

from .. import __version__, safety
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
    ZSTD_MAGIC,
    MemberFilter,
    add_payload,
    bytes_member,
    open_tar_limited,
    stage_members,
)
from .base import WriteOptions
from .deb import dpkg_phases

# ── .PKGINFO / dependency strings (shared with apk, which uses the same syntax) ──


def parse_pkginfo(text: str) -> list[tuple[str, str]]:
    """``key = value`` lines in file order; comments and blank lines skipped."""
    out: list[tuple[str, str]] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition(" = ")
        if not sep:
            continue
        out.append((key.strip(), value.strip()))
    return out


# pacman's alpm_dep_from_string tries ">=", "<=", "=", "<", ">" in that order.
_DEP_RE = re.compile(r"^(?P<name>[^<>=]+?)(?P<op>>=|<=|=|<|>)(?P<ver>[^<>=]+)$")


def parse_dep(text: str) -> Dependency:
    """``name``, ``name>=1.2`` ... (pacman syntax, no spaces)."""
    m = _DEP_RE.match(text)
    if m is None:
        return Dependency(text)
    return Dependency(m["name"], m["op"], m["ver"])


def format_dep(dep: Dependency) -> str:
    return f"{dep.name}{dep.op}{dep.version}" if dep.op else dep.name


def first_choice(deps: list[Dependency], what: str, notes: list[str]) -> list[Dependency]:
    """Neither pacman nor apk has OR groups: keep the first choice, say so."""
    out: list[Dependency] = []
    for d in deps:
        if d.alternatives:
            notes.append(
                f"{what} {d} is an OR group; {what} has no alternatives, kept {d.name} only"
            )
            d = Dependency(d.name, d.op, d.version)
        out.append(d)
    return out


def build_date() -> int:
    env = os.environ.get("SOURCE_DATE_EPOCH", "")
    return int(env) if env.isdigit() else int(time.time())


def one_line(text: str) -> str:
    return " ".join(text.split())


# ── names and versions (makepkg lint_pkgbuild) ──────────────────────────────

_NAME_BAD = re.compile(r"[^A-Za-z0-9+_.@-]")
_PKGREL_RE = re.compile(r"^[0-9]+(\.[0-9]+)?$")


def arch_name(name: str, notes: list[str]) -> str:
    """pkgname: ASCII alnum and ``+_.@-``, not starting with ``-`` or ``.``."""
    clean = _NAME_BAD.sub("-", name).lstrip("-.") or "unnamed"
    if clean != name:
        notes.append(f"package name {name!r} is not a valid Arch pkgname; using {clean!r}")
    return clean


def arch_pkgver(version: str, notes: list[str]) -> str:
    """pkgver may not contain ``: / -`` or whitespace and must be ASCII.

    ``~`` before letters (deb/rpm pre-release) is dropped: pacman's vercmp
    orders ``1.0rc1`` before ``1.0`` but ``1.0~rc1`` *after* it
    (``vercmp 1.0~rc1 1.0`` prints 1, ``vercmp 1.0rc1 1.0`` prints -1).
    """
    out = re.sub(r"~(?=[A-Za-z])", "", version)
    out = re.sub(r"[\s/:\-]", "_", out)
    out = out.encode("ascii", "replace").decode("ascii").replace("?", "_")
    if "~" in out:
        notes.append(f"version {version!r}: pacman does not sort '~' as a pre-release marker")
    if out != version:
        notes.append(f"version {version!r} written as Arch pkgver {out!r}")
    return out or "0"


def arch_pkgrel(release: str, notes: list[str]) -> str:
    """pkgrel must be ``integer[.integer]`` (lint_pkgbuild/pkgrel.sh)."""
    if _PKGREL_RE.match(release):
        return release
    m = re.match(r"[0-9]+", release)
    rel = m.group(0) if m else "1"
    notes.append(
        f"release {release!r} is not an Arch pkgrel (integer[.integer]); using {rel!r}, "
        "so upgrades between rebuilds of the same version may not order correctly"
    )
    return rel


def split_full_version(full: str) -> tuple[int, str, str]:
    """``[epoch:]version[-release]`` -> (epoch, version, release)."""
    epoch = 0
    head, sep, rest = full.partition(":")
    if sep and head.isdigit():
        epoch, full = int(head), rest
    version, dash, release = full.rpartition("-")
    if not dash:
        return epoch, full, ""
    return epoch, version, release


# ── mtree (libarchive's encoding) ───────────────────────────────────────────

_MTREE_SAFE = frozenset(range(0x21, 0x7F)) - {ord("#"), ord("="), ord("\\")}
_MTREE_ESC = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "s": 32, "t": 9, "v": 11, "\\": 92}


def mtree_quote(text: str) -> str:
    """Escape like libarchive: bytes outside ``!``..``~`` and ``# = \\`` as ``\\ooo``."""
    out = []
    for b in text.encode("utf-8", "surrogateescape"):
        out.append(chr(b) if b in _MTREE_SAFE else f"\\{b:03o}")
    return "".join(out)


def mtree_unquote(text: str) -> str:
    raw = bytearray()
    i = 0
    src = text.encode("utf-8", "surrogateescape")
    while i < len(src):
        c = src[i]
        if c == 0x5C and i + 1 < len(src):
            nxt = chr(src[i + 1])
            octal = src[i + 1 : i + 4]
            if len(octal) == 3 and all(0x30 <= o <= 0x37 for o in octal):
                raw.append(int(octal.decode(), 8) & 0xFF)
                i += 4
                continue
            if nxt in _MTREE_ESC:
                raw.append(_MTREE_ESC[nxt])
                i += 2
                continue
        raw.append(c)
        i += 1
    return raw.decode("utf-8", "surrogateescape")


def parse_mtree(text: str) -> dict[str, dict[str, str]]:
    """Install path -> keywords, with ``/set`` and ``/unset`` applied."""
    defaults: dict[str, str] = {}
    out: dict[str, dict[str, str]] = {}
    joined = text.replace("\\\n", " ")
    for line in joined.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        words = line.split()
        if words[0] == "/set":
            defaults.update(_mtree_kw(words[1:]))
            continue
        if words[0] == "/unset":
            for w in words[1:]:
                if w == "all":
                    defaults.clear()
                defaults.pop(w, None)
            continue
        path = safety.normalize_member(mtree_unquote(words[0]))
        out[path] = {**defaults, **_mtree_kw(words[1:])}
    return out


def _mtree_kw(words: list[str]) -> dict[str, str]:
    kw: dict[str, str] = {}
    for w in words:
        k, _, v = w.partition("=")
        kw[k] = v
    return kw


# ── .INSTALL ────────────────────────────────────────────────────────────────

HOOKS = ("pre_install", "post_install", "pre_upgrade", "post_upgrade", "pre_remove", "post_remove")
_MARK = "# Generated by transpose: each function runs the original script body verbatim."
_SHELLS = frozenset({"sh", "bash", "dash", "ash", "ksh", "mksh", "zsh", "busybox"})
_OURS = re.compile(
    r"^(?P<hook>\w+)\(\) \{\n  (?P<prog>.+?) (?:-s --|-) \"\$@\" <<'(?P<delim>\w+)'\n"
    r"(?P<body>.*?)^(?P=delim)\n\}$",
    re.M | re.S,
)
_FUNC = re.compile(r"^(?:function\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{\s*$")
_ANY_HOOK = re.compile(r"^\s*(?:function\s+)?(" + "|".join(HOOKS) + r")\s*\(\s*\)", re.M)
# pacman runs scriptlets with bash (SCRIPTLET_SHELL, default /bin/bash).
ARCH_SCRIPT_SHELL = "/bin/bash"


def shebang(body: str) -> str:
    first = body.split("\n", 1)[0]
    return first[2:].strip() if first.startswith("#!") else ""


def stdin_flags(prog: str) -> str:
    """How to make ``prog`` read its script from stdin and take "$@" as arguments."""
    words = prog.split()
    name = posixpath.basename(words[0]) if words else "sh"
    if name == "env" and len(words) > 1:
        name = posixpath.basename(words[1])
    return "-s --" if name in _SHELLS else "-"


def parse_install(text: str, notes: list[str]) -> Scriptlets:
    """Recover hook bodies from an ``.INSTALL`` file without running it."""
    found: dict[str, str] = {}
    interp = ARCH_SCRIPT_SHELL
    if text.startswith(_MARK):
        progs: list[str] = []
        for m in _OURS.finditer(text):
            if m["hook"] in HOOKS:
                found[m["hook"]] = m["body"]
                progs.append(m["prog"])
        return Scriptlets(**found, interpreter=progs[0] if progs else interp)
    simple = _simple_bodies(text)
    if simple is not None:
        return Scriptlets(**simple, interpreter=interp)
    full = text if text.endswith("\n") else text + "\n"
    hooks = [h for h in HOOKS if h in set(_ANY_HOOK.findall(text))]
    if hooks:
        notes.append(
            ".INSTALL has code outside its hook functions; each hook keeps the whole "
            "file and then calls the function, so helpers and globals still apply"
        )
    return Scriptlets(**{h: f'{full}{h} "$@"\n' for h in hooks}, interpreter=interp)


def _simple_bodies(text: str) -> dict[str, str] | None:
    """Bodies when the file is only hook functions (closing ``}`` at column 0),
    comments and blank lines; ``None`` for anything else."""
    bodies: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        if current is not None:
            if line.rstrip() == "}":
                current = None
            else:
                bodies[current].append(line)
            continue
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _FUNC.match(line)
        if m is None or m["name"] not in HOOKS or m["name"] in bodies:
            return None
        current = m["name"]
        bodies[current] = []
    if current is not None:
        return None
    return {h: "\n".join(lines) + "\n" for h, lines in bodies.items() if any(lines)}


def install_script(s: Scriptlets, source: Format | None, notes: list[str]) -> str:
    """An ``.INSTALL`` whose hooks feed each original body to its interpreter."""
    if source is Format.DEB and s.present():
        s, source = dpkg_phases(s, notes), None
    bodies = dict(s.present())
    if not bodies:
        return ""
    interp = s.interpreter or "/bin/sh"
    if not interp.startswith("/"):
        notes.append(f"install scripts need interpreter {interp!r}; dropped")
        return ""
    foreign = source is not None and source is not Format.ARCH
    if source in (Format.DEB, Format.RPM) and not (
        "pre_upgrade" in bodies or "post_upgrade" in bodies
    ):
        for inst, upg in (("pre_install", "pre_upgrade"), ("post_install", "post_upgrade")):
            if inst in bodies:
                bodies[upg] = bodies[inst]
                notes.append(
                    f"{source.value} runs its {inst} script on upgrades too; "
                    f"written as both {inst} and {upg}"
                )
        if "pre_remove" in bodies or "post_remove" in bodies:
            notes.append(
                "removal scripts run only on removal under pacman, not when an upgrade "
                f"replaces the old version as {source.value} does"
            )
    if foreign:
        notes.append(
            "install scripts now run under pacman, which passes the new version (and on "
            "upgrade the old one) as $1/$2 (PKGBUILD(5)); review any use of $1/$2"
        )
    lines = [_MARK, ""]
    for hook in HOOKS:
        body = bodies.get(hook)
        if body is None:
            continue
        prog = shebang(body) or interp
        body = body if body.endswith("\n") else body + "\n"
        delim = f"TRANSPOSE_{hook.upper()}"
        while re.search(rf"^{delim}$", body, re.M):
            delim += "_"
        lines += [
            f"{hook}() {{",
            f"  {prog} {stdin_flags(prog)} \"$@\" <<'{delim}'",
            body + delim,
            "}",
            "",
        ]
    return "\n".join(lines)


# ── staged payload (shared with apk) ─────────────────────────────────────────

_CHUNK = 1 << 20


def unique_paths(files: list[FileEntry]) -> list[FileEntry]:
    """Refuse a manifest that names a non-directory path twice.

    Core staging already lets the last tar member win and drops the stale
    entry; this is the writer's guard (and a reader backstop) against a
    manifest whose entry no longer matches what is on disk. A directory
    listed twice is harmless and kept once.
    """
    last: dict[str, FileEntry] = {}
    for f in files:
        prev = last.get(f.path)
        if prev is not None and not (prev.kind is FileKind.DIR and f.kind is FileKind.DIR):
            raise UnsafePackageError(f"{f.path}: path appears more than once in the payload")
        last[f.path] = f
    return list(last.values())


def open_regular(path: Path) -> IO[bytes]:
    """Open a staged file for reading without following a symlink at ``path``.

    Refuses anything but a regular file (symlink, FIFO, device), so a staged
    path can never be a door to a host file. ``O_NONBLOCK`` keeps a FIFO from
    blocking the open before the type check runs.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise UnsafePackageError(f"{path.name}: staged file is a symlink") from e
        raise TransposeError(f"cannot read staged file {path.name}: {e.strerror}") from e
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UnsafePackageError(f"{path.name}: staged file is not a regular file")
        os.set_blocking(fd, True)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def hash_file(path: Path, algo: str) -> str:
    """Hex digest of a staged regular file, read in chunks (never whole)."""
    h = hashlib.new(algo, usedforsecurity=algo != "sha1")
    with open_regular(path) as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def stage_payload(
    tar: tarfile.TarFile,
    staging: Path,
    *,
    skip: MemberFilter = lambda _p: False,
    on_skipped: Callable[[str, tarfile.TarInfo, bytes | None], None] | None = None,
) -> list[FileEntry]:
    """``stage_members`` plus the duplicate-path guard; OS errors while staging
    (a file where a directory was, and the reverse) become TransposeErrors."""
    try:
        files = stage_members(tar, staging, skip=skip, on_skipped=on_skipped)
    except OSError as e:
        raise TransposeError(f"cannot stage payload: {e}") from e
    return unique_paths(files)


# ── reader ───────────────────────────────────────────────────────────────────

_META_MAX = 16 * 1024**2
_KNOWN_META = {"/.PKGINFO", "/.INSTALL", "/.MTREE", "/.BUILDINFO", "/.CHANGELOG"}


def _is_apk_pkginfo(fields: list[tuple[str, str]]) -> bool:
    """apk's .PKGINFO uses the same syntax; its pkgver ends in ``-rN`` (abuild),
    which no valid Arch pkgrel (``integer[.integer]``) can."""
    ver = next((v for k, v in fields if k == "pkgver"), "")
    return bool(re.search(r"-r[0-9]+$", ver)) or any(k == "datahash" for k, _ in fields)


def _peek_pkginfo(path: Path) -> list[tuple[str, str]] | None:
    """The .PKGINFO of a tar whose leading members are dot-files, else None."""
    skipped = 0
    with path.open("rb") as fh, open_tar_limited(fh) as tar:
        for i, m in enumerate(tar):
            name = m.name.removeprefix("./")
            if name == ".PKGINFO" and m.isfile() and m.size <= _META_MAX:
                data = tar.extractfile(m)
                return parse_pkginfo(data.read().decode("utf-8", "replace")) if data else None
            skipped += m.size
            # a streamed tar decompresses a member to skip it: cap the bytes, not
            # only the member count, so sniffing never reads a whole payload
            if not name.startswith(".") or i > 8 or skipped > _META_MAX:
                return None
    return None


class ArchReader:
    format = Format.ARCH

    def sniff(self, path: Path, head: bytes) -> bool:
        compressed = (
            head.startswith(ZSTD_MAGIC)
            or head.startswith(b"\xfd7zXZ\x00")
            or head.startswith(b"\x1f\x8b")
            or head.startswith(b"BZh")
            or head[257:262] == b"ustar"
        )
        if not compressed:
            return False
        try:
            fields = _peek_pkginfo(path)
        except Exception:  # tar, gzip, xz and zstd each raise their own errors on junk
            return False
        return fields is not None and not _is_apk_pkginfo(fields)

    def read(self, path: Path, staging: Path) -> Package:
        meta: dict[str, bytes] = {}
        notes: list[str] = []

        def is_meta(ipath: str) -> bool:
            return ipath.startswith("/.")

        def grab(ipath: str, m: tarfile.TarInfo, data: bytes | None) -> None:
            if ipath in _KNOWN_META and data is not None:
                if len(data) > _META_MAX:
                    raise UnsafePackageError(f"{ipath} is larger than {_META_MAX} bytes")
                meta[ipath] = data
            elif ipath not in _KNOWN_META:
                notes.append(f"{ipath}: pacman does not install dot-files at the top; dropped")

        with path.open("rb") as fh, open_tar_limited(fh) as tar:
            files = stage_payload(tar, staging, skip=is_meta, on_skipped=grab)
        if "/.PKGINFO" not in meta:
            raise TransposeError(f"{path.name}: no .PKGINFO; not an Arch package")
        pkg = _from_pkginfo(parse_pkginfo(meta["/.PKGINFO"].decode("utf-8", "replace")), notes)
        pkg.files = files
        pkg.payload_root = staging
        pkg.source_format = Format.ARCH
        _apply_backup(pkg, meta["/.PKGINFO"].decode("utf-8", "replace"), notes)
        if "/.INSTALL" in meta:
            pkg.scripts = parse_install(meta["/.INSTALL"].decode("utf-8", "replace"), notes)
        if "/.MTREE" in meta:
            _verify_mtree(pkg, meta["/.MTREE"], notes)
        else:
            notes.append("package has no .MTREE; file contents not verified")
        if "/.BUILDINFO" in meta:
            notes.append(".BUILDINFO (build environment record) is not carried over")
        if "/.CHANGELOG" in meta:
            notes.append(".CHANGELOG is not carried over")
        for n in notes:
            pkg.note(n)
        return pkg


def _from_pkginfo(fields: list[tuple[str, str]], notes: list[str]) -> Package:
    single: dict[str, str] = {}
    multi: dict[str, list[str]] = {}
    for k, v in fields:
        multi.setdefault(k, []).append(v)
        single.setdefault(k, v)
    if "pkgname" not in single or "pkgver" not in single:
        raise TransposeError(".PKGINFO lacks pkgname or pkgver")
    epoch, version, release = split_full_version(single["pkgver"])
    relations: dict[Relation, list[Dependency]] = {}
    for key, rel in (
        ("depend", Relation.DEPENDS),
        ("provides", Relation.PROVIDES),
        ("conflict", Relation.CONFLICTS),
        ("replaces", Relation.REPLACES),
    ):
        if key in multi:
            relations[rel] = [parse_dep(v) for v in multi[key]]
    if "optdepend" in multi:
        # optdepends are never installed automatically: closest to Suggests.
        relations[Relation.SUGGESTS] = [
            parse_dep(v.split(": ", 1)[0].strip()) for v in multi["optdepend"]
        ]
        if any(": " in v for v in multi["optdepend"]):
            notes.append("optional dependency descriptions (after ': ') are not carried over")
    known = {
        "pkgname", "pkgbase", "pkgver", "pkgdesc", "url", "builddate", "packager", "size",
        "arch", "license", "group", "depend", "optdepend", "provides", "conflict", "replaces",
        "backup", "makedepend", "checkdepend", "xdata",
    }  # fmt: skip
    for k in sorted(set(multi) - known):
        notes.append(f".PKGINFO field {k!r} has no equivalent; dropped")
    licenses = multi.get("license", [])
    return Package(
        name=single["pkgname"],
        version=version,
        release=release,
        epoch=epoch,
        arch=canonical_arch(single.get("arch", "any")),
        summary=single.get("pkgdesc", ""),
        license=" AND ".join(_paren(x) for x in licenses)
        if len(licenses) > 1
        else "".join(licenses),
        url=single.get("url", ""),
        maintainer=single.get("packager", ""),
        group=" ".join(multi.get("group", [])),
        relations=relations,
    )


def _paren(expr: str) -> str:
    return f"({expr})" if " " in expr else expr


def _apply_backup(pkg: Package, pkginfo: str, notes: list[str]) -> None:
    backup = {safety.normalize_member(v) for k, v in parse_pkginfo(pkginfo) if k == "backup" and v}
    seen: set[str] = set()
    for i, f in enumerate(pkg.files):
        if f.path in backup and f.kind in (FileKind.FILE, FileKind.HARDLINK):
            pkg.files[i] = dataclasses.replace(f, is_config=True)
            seen.add(f.path)
    for missing in sorted(backup - seen):
        notes.append(f"backup entry {missing} is not a regular file in the package; ignored")


# An .MTREE lists one short line per file; 64 MiB is far above any real one
# and keeps a gzip bomb hidden in the (compressed, size-checked) member small.
_MTREE_MAX = 64 * 1024**2


def gunzip_capped(blob: bytes, limit: int, what: str) -> bytes:
    """Inflate one gzip member, refusing output beyond ``limit`` bytes.

    ``max_length`` bounds each step, so memory never exceeds ``limit`` plus one
    16 KiB step, whatever the compression ratio.
    """
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = bytearray()
    data = blob
    try:
        while not d.eof:
            piece = d.decompress(data, 16 * 1024)
            out += piece
            if len(out) > limit:
                raise UnsafePackageError(f"{what} inflates beyond {limit} bytes")
            data = d.unconsumed_tail
            if not piece and not data:
                raise UnsafePackageError(f"{what} is not valid gzip: truncated")
    except zlib.error as e:
        raise UnsafePackageError(f"{what} is not valid gzip: {e}") from e
    return bytes(out)


def _verify_mtree(pkg: Package, blob: bytes, notes: list[str]) -> None:
    """Check sizes and sha256 digests against .MTREE, like ``pacman -Qkk``."""
    text = gunzip_capped(blob, _MTREE_MAX, ".MTREE").decode("utf-8", "surrogateescape")
    tree = parse_mtree(text)
    assert pkg.payload_root is not None
    for f in pkg.files:
        kw = tree.get(f.path)
        if kw is None:
            notes.append(f"{f.path} is not listed in .MTREE")
            continue
        if f.kind is FileKind.FILE and "sha256digest" in kw:
            digest = hash_file(safety.staged_path(pkg.payload_root, f.path), "sha256")
            if digest != kw["sha256digest"]:
                raise UnsafePackageError(f"{f.path}: content does not match .MTREE sha256")


# ── writer ───────────────────────────────────────────────────────────────────


def _zstd_writer(raw: IO[bytes]) -> IO[bytes]:
    try:
        from compression import zstd  # type: ignore[import-not-found,unused-ignore]

        stream: IO[bytes] = zstd.ZstdFile(raw, mode="wb", level=19)
        return stream
    except ImportError:
        pass
    try:
        import zstandard  # type: ignore[import-not-found,unused-ignore]
    except ImportError as e:
        raise TransposeError(
            "zstd support needs Python 3.14+ or: pip install 'transpose-pkg[zstd]'"
        ) from e
    writer: IO[bytes] = zstandard.ZstdCompressor(level=19).stream_writer(raw, closefd=False)
    return writer


# compression option -> file suffix. "auto" is zstd: SPEC section 4 names
# .pkg.tar.zst, the format the Arch repositories ship; pacman also reads xz and gzip.
_COMPRESSIONS = {"zstd": ".zst", "xz": ".xz", "gzip": ".gz"}


def _compressor(comp: str, raw: IO[bytes]) -> IO[bytes]:
    """A write stream compressing into ``raw``; closing it leaves ``raw`` open."""
    if comp == "zstd":
        return _zstd_writer(raw)
    if comp == "xz":
        return lzma.LZMAFile(raw, "wb", format=lzma.FORMAT_XZ, preset=6)  # noqa: SIM115
    gz = gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=9, mtime=0)  # noqa: SIM115
    return cast(IO[bytes], gz)


def _compression(opts: WriteOptions) -> str:
    comp = "zstd" if opts.compression == "auto" else opts.compression
    if comp not in _COMPRESSIONS:
        known = ", ".join(["auto", *_COMPRESSIONS])
        raise TransposeError(f"arch: unknown compression {comp!r} (known: {known})")
    return comp


# Top-level names libalpm reads as package metadata, not as files to install
# (pacman lib/libalpm/add.c, be_package.c). A payload entry there, or a file
# under a directory of that name, would be taken for the real thing.
_RESERVED = frozenset((".PKGINFO", ".INSTALL", ".MTREE", ".BUILDINFO", ".CHANGELOG"))


def payload_members(pkg: Package, mtime: int) -> Iterator[tuple[tarfile.TarInfo, Path | None]]:
    """The payload as ``add_payload`` lays it out (parents first, names without
    ``./``), yielded as (member, staged file or None). Lets a writer add
    format-specific headers (apk checksums) or an index (.MTREE) that matches
    exactly what goes into the archive."""
    if pkg.payload_root is None:
        raise TransposeError("package has no staged payload")
    unique_paths(pkg.files)
    for f in pkg.files:
        # add_payload opens staged files by path; make sure none is a symlink or
        # special file planted under a FILE entry before it gets the chance.
        if f.kind in (FileKind.FILE, FileKind.HARDLINK):
            open_regular(safety.staged_path(pkg.payload_root, f.path)).close()
    with tempfile.TemporaryFile() as spool:
        with tarfile.open(fileobj=spool, mode="w", format=tarfile.PAX_FORMAT) as tar:
            add_payload(tar, pkg, prefix="", mtime=mtime)
        spool.seek(0)
        with tarfile.open(fileobj=spool, mode="r:") as tar:
            for m in tar.getmembers():
                src = safety.staged_path(pkg.payload_root, "/" + m.name) if m.isfile() else None
                yield m, src


class ArchWriter:
    format = Format.ARCH

    def _pkgver(self, pkg: Package, notes: list[str]) -> str:
        ver = arch_pkgver(pkg.version, notes)
        rel = arch_pkgrel(pkg.release or "1", notes)
        head = f"{pkg.epoch}:" if pkg.epoch else ""
        return f"{head}{ver}-{rel}"

    def file_name(self, pkg: Package, opts: WriteOptions) -> str:
        notes: list[str] = []
        suffix = _COMPRESSIONS[_compression(opts)]
        name = arch_name(pkg.name, notes)
        arch = arch_for(pkg.arch, Format.ARCH)
        return f"{name}-{self._pkgver(pkg, notes)}-{arch}.pkg.tar{suffix}"

    def preview(self, pkg: Package, opts: WriteOptions) -> list[str]:
        notes: list[str] = []
        if opts.keep_scripts:
            install_script(pkg.scripts, pkg.source_format, notes)
        elif pkg.scripts.present():
            notes.append("maintainer scripts were not carried over (keep_scripts is off)")
        _pkginfo(pkg, self._pkgver(pkg, notes), 0, 0, notes)
        _note_owners({f.owner for f in pkg.files}, notes)
        return notes

    def write(self, pkg: Package, opts: WriteOptions) -> Path:
        if pkg.payload_root is None:
            raise TransposeError("package has no staged payload")
        notes: list[str] = []
        comp = _compression(opts)
        when = build_date()
        opts.out_dir.mkdir(parents=True, exist_ok=True)
        out = opts.out_dir / self.file_name(pkg, opts)
        members = list(payload_members(pkg, when))
        for m, _ in members:
            if m.name.split("/", 1)[0] in _RESERVED:
                raise UnsafePackageError(
                    f"payload path /{m.name} is in pacman's metadata namespace; refusing"
                )
        install = install_script(pkg.scripts, pkg.source_format, notes) if opts.keep_scripts else ""
        if pkg.scripts.present() and not opts.keep_scripts:
            notes.append("maintainer scripts were not carried over (keep_scripts is off)")
        size = sum(m.size for m, _ in members if m.isfile())
        pkginfo = _pkginfo(pkg, self._pkgver(pkg, notes), size, when, notes).encode("utf-8")
        meta = {".PKGINFO": pkginfo}
        if install:
            meta[".INSTALL"] = install.encode("utf-8")
        mtree = _mtree(meta, members, when)
        _note_owners({m.uname for m, _ in members}, notes)
        tmp = out.with_name(out.name + ".part")
        with tmp.open("wb") as raw:
            stream = _compressor(comp, raw)
            try:
                with tarfile.open(fileobj=stream, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                    for name, data in sorted({**meta, ".MTREE": mtree}.items()):
                        bytes_member(tar, name, data, 0o644, when)
                    for m, src in members:
                        if src is None:
                            tar.addfile(m)
                        else:
                            with open_regular(src) as fh:
                                tar.addfile(m, fh)
            finally:
                stream.close()
        tmp.replace(out)
        for n in notes:
            pkg.note(n)
        return out


def _note_owners(owners: set[str], notes: list[str]) -> None:
    named = sorted(owners - {"", "root"})
    if named:
        notes.append(
            "files owned by " + ", ".join(named) + " keep the owner name; the user "
            "must exist on the target before installation (pacman resolves names)"
        )


def _pkginfo(pkg: Package, pkgver: str, size: int, when: int, notes: list[str]) -> str:
    name = arch_name(pkg.name, notes)
    rel = pkg.relations
    lines = [
        f"# Generated by transpose {__version__}",
        f"pkgname = {name}",
        f"pkgbase = {name}",
        "xdata = pkgtype=pkg",
        f"pkgver = {pkgver}",
        f"pkgdesc = {one_line(pkg.summary or pkg.description.split(chr(10), 1)[0])}",
        f"url = {pkg.url}",
        f"builddate = {when}",
        f"packager = {pkg.maintainer or 'Unknown Packager'}",
        f"size = {size}",
        f"arch = {arch_for(pkg.arch, Format.ARCH)}",
    ]
    lines += [f"license = {x}" for x in _licenses(pkg.license)]
    lines += [
        f"replaces = {format_dep(d)}"
        for d in first_choice(rel.get(Relation.REPLACES, []), "replaces", notes)
    ]
    if pkg.group and pkg.source_format is Format.ARCH:
        lines += [f"group = {g}" for g in pkg.group.split()]
    conflicts = first_choice(rel.get(Relation.CONFLICTS, []), "conflict", notes)
    breaks = first_choice(rel.get(Relation.BREAKS, []), "conflict", notes)
    if breaks:
        notes.append("Breaks has no pacman equivalent; written as conflict")
    lines += [f"conflict = {format_dep(d)}" for d in conflicts + breaks]
    for d in first_choice(rel.get(Relation.PROVIDES, []), "provides", notes):
        if d.op not in ("", "="):
            notes.append(f"provides {d} needs '=' or no version under pacman; version dropped")
            d = Dependency(d.name)
        lines.append(f"provides = {format_dep(d)}")
    for f in pkg.files:
        if f.is_config:
            if f.kind in (FileKind.FILE, FileKind.HARDLINK):
                lines.append(f"backup = {f.path.lstrip('/')}")
            else:
                notes.append(
                    f"config entry {f.path} is not a regular file; pacman cannot back it up"
                )
    lines += [
        f"depend = {format_dep(d)}"
        for d in first_choice(rel.get(Relation.DEPENDS, []), "depend", notes)
    ]
    recommends = first_choice(rel.get(Relation.RECOMMENDS, []), "optdepend", notes)
    if recommends:
        notes.append("Recommends written as optdepend; pacman never installs optdepends itself")
    suggests = first_choice(rel.get(Relation.SUGGESTS, []), "optdepend", notes)
    lines += [f"optdepend = {format_dep(d)}" for d in recommends + suggests]
    return "\n".join(lines) + "\n"


def _licenses(expr: str) -> list[str]:
    """Split a top-level ``A AND B`` into Arch's license array; keep anything else whole."""
    if not expr:
        return []
    parts = [p.strip() for p in expr.split(" AND ")]
    if len(parts) > 1 and all(p.count("(") == p.count(")") for p in parts):
        return [p[1:-1] if p.startswith("(") and p.endswith(")") else p for p in parts]
    return [expr]


def _mtree(
    meta: dict[str, bytes], members: list[tuple[tarfile.TarInfo, Path | None]], when: int
) -> bytes:
    """gzip'd mtree in makepkg's keyword set (type,uid,gid,mode,time,size,sha256,link)."""
    lines = ["#mtree", "/set type=file uid=0 gid=0 mode=644"]
    for name, data in sorted(meta.items()):
        digest = hashlib.sha256(data).hexdigest()
        lines.append(f"./{name} time={when}.0 size={len(data)} sha256digest={digest}")
    for m, src in members:
        path = "./" + mtree_quote(m.name.rstrip("/"))
        common = f"{path} time={int(m.mtime)}.0 mode={m.mode & 0o7777:o}"
        if m.uid or m.gid:
            common += f" uid={m.uid} gid={m.gid}"
        if m.isdir():
            lines.append(f"{common} type=dir")
        elif m.issym():
            lines.append(f"{common} type=link link={mtree_quote(m.linkname)}")
        elif src is not None:
            lines.append(f"{common} size={m.size} sha256digest={hash_file(src, 'sha256')}")
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9, mtime=0) as gz:
        gz.write(("\n".join(lines) + "\n").encode("utf-8", "surrogateescape"))
    return buf.getvalue()


READER = ArchReader()
WRITER = ArchWriter()

__all__ = [
    "READER",
    "WRITER",
    "arch_name",
    "arch_pkgrel",
    "arch_pkgver",
    "install_script",
    "mtree_quote",
    "mtree_unquote",
    "parse_dep",
    "parse_install",
    "parse_mtree",
    "parse_pkginfo",
]
