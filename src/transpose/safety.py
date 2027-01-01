"""Guards every reader uses before a byte of a package touches the disk.

Packages are untrusted input. A hostile archive can try to write outside the
staging directory (``../../etc/passwd``, absolute paths, symlink-then-write
tricks), create device nodes, or expand into a disk-filling bomb. Readers
route every entry through :func:`staged_path` and :class:`ExtractBudget`.
"""

from __future__ import annotations

import functools
import posixpath
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .model import FileKind, Package, UnsafePackageError

DEFAULT_MAX_TOTAL = 8 * 1024**3  # 8 GiB unpacked
DEFAULT_MAX_ENTRIES = 500_000


def normalize_member(name: str) -> str:
    """Turn an archive member name into a clean absolute install path.

    ``./usr/bin/x`` and ``usr/bin/x`` both become ``/usr/bin/x``. Raises
    :class:`UnsafePackageError` for anything that climbs out of the root.
    """
    if "\x00" in name:
        raise UnsafePackageError(f"member name contains NUL: {name!r}")
    cleaned = name.lstrip("/")
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    parts = [p for p in cleaned.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise UnsafePackageError(f"member escapes the package root: {name!r}")
    return "/" + "/".join(parts)


def staged_path(root: Path, install_path: str) -> Path:
    """Where ``install_path`` lives inside the staging ``root``.

    Resolves parents so a symlink planted earlier in the archive cannot
    redirect a later write outside ``root``.
    """
    clean = normalize_member(install_path)
    target = root / clean.lstrip("/")
    root_real = _resolved(root)
    try:
        parent_real = target.parent.resolve()
    except (RuntimeError, OSError) as e:  # symlink loop (RuntimeError before 3.13)
        raise UnsafePackageError(f"{install_path!r}: cannot resolve its folder ({e})") from e
    if parent_real != root_real and root_real not in parent_real.parents:
        raise UnsafePackageError(f"{install_path!r} resolves outside the staging area")
    return target


@functools.lru_cache(maxsize=64)
def _resolved(root: Path) -> Path:
    """The staging root never moves while it is being filled; resolve it once."""
    return root.resolve()


def check_symlink_target(install_path: str, link_target: str) -> None:
    """Symlinks may point anywhere on the *installed* system; that is normal
    (``/usr/lib/libfoo.so -> libfoo.so.1``). We only refuse empty or NUL
    targets here; :func:`staged_path` stops writes *through* them."""
    if not link_target or "\x00" in link_target:
        raise UnsafePackageError(f"bad symlink target for {install_path!r}")


def check_hardlink_target(link_target: str) -> str:
    """Hard links must stay inside the package; returns the clean path."""
    return normalize_member(link_target)


def refuse_special(install_path: str, mode: int) -> None:
    """Device nodes, FIFOs and sockets have no business in an app package."""
    if stat.S_ISCHR(mode) or stat.S_ISBLK(mode) or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
        raise UnsafePackageError(f"{install_path!r} is a device node, FIFO or socket")


def safe_mode(mode: int) -> int:
    """Permission bits to use on the staged copy: setuid/setgid/sticky stripped
    on disk and owner read+write forced, so a 0000 file (shadow-utils ships
    /etc/gshadow that way) can still be read by the writer and cleaned up.
    The manifest keeps the original mode; writers restore it."""
    return (stat.S_IMODE(mode) & 0o777) | 0o600


@dataclass(slots=True)
class ExtractBudget:
    """Stops decompression bombs: a cap on total bytes and entry count."""

    max_total: int = DEFAULT_MAX_TOTAL
    max_entries: int = DEFAULT_MAX_ENTRIES
    total: int = 0
    entries: int = 0

    def take(self, size: int) -> None:
        """Count one archive entry of ``size`` bytes."""
        self.entries += 1
        if self.entries > self.max_entries:
            raise UnsafePackageError(f"more than {self.max_entries} entries; refusing")
        self.charge(size)

    def charge(self, size: int) -> None:
        """Count bytes written to disk that no entry header declared (hard-link copies)."""
        self.total += max(size, 0)
        if self.total > self.max_total:
            raise UnsafePackageError(f"unpacks to more than {self.max_total} bytes; refusing")


def join_install(base: str, name: str) -> str:
    return normalize_member(posixpath.join(base, name))


# ── package identity ─────────────────────────────────────────────────────────
# Names, versions and arch end up in file names, tar paths and shell scripts,
# so a hostile package must not be able to put "/", "..", NUL, newlines or a
# leading "-" (option injection) in them. These patterns are the union of what
# Debian Policy, RPM, pacman and apk allow for real packages.

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._@-]{0,199}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9+.~^_-]{0,127}")  # ^ = RPM caret versions
_ARCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
_ACCOUNT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}")


def _check(kind: str, value: str, pattern: re.Pattern[str], *, empty_ok: bool = False) -> None:
    if empty_ok and value == "":
        return
    if not pattern.fullmatch(value) or value in (".", ".."):
        raise UnsafePackageError(f"refusing package {kind} {value!r}")


def check_identity(pkg: Package) -> None:
    """Refuse packages whose name, version, release or arch could steer paths."""
    _check("name", pkg.name, _NAME)
    _check("version", pkg.version, _VERSION)
    _check("release", pkg.release, _VERSION, empty_ok=True)
    _check("arch", pkg.arch, _ARCH)
    if not 0 <= pkg.epoch < 2**31:
        raise UnsafePackageError(f"refusing package epoch {pkg.epoch!r}")
    for field in ("summary", "license", "url", "maintainer", "vendor", "group"):
        if _CONTROL.search(getattr(pkg, field)):
            raise UnsafePackageError(f"package {field} contains a line break or control character")
    if _CONTROL_MULTI.search(pkg.description):
        raise UnsafePackageError("package description contains control characters")
    if not _INTERPRETER.fullmatch(pkg.scripts.interpreter):
        raise UnsafePackageError(f"refusing script interpreter {pkg.scripts.interpreter!r}")


# C0 and C1 controls, Unicode line/paragraph separators and bidi overrides
_UNSAFE = "\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069"
_CONTROL = re.compile(f"[\x00-\x1f{_UNSAFE}]")
_CONTROL_MULTI = re.compile(f"[\x00-\x08\x0b-\x1f{_UNSAFE}]")  # \t and \n allowed
_INTERPRETER = re.compile(r"/[A-Za-z0-9/._+-]{1,127}")


def privilege_notes(pkg: Package) -> list[str]:
    """Things an installer applies as root that deserve a human look."""
    suid = [f.path for f in pkg.files if f.kind is not FileKind.SYMLINK and f.mode & 0o6000]
    owners = sorted(
        {f"{f.owner}:{f.group}" for f in pkg.files if (f.owner, f.group) != ("root", "root")}
    )
    notes = []
    if suid:
        shown = ", ".join(suid[:8]) + (" ..." if len(suid) > 8 else "")
        notes.append(f"{len(suid)} setuid/setgid files: {shown}")
    if owners:
        notes.append(f"files owned by non-root users or groups: {', '.join(owners[:8])}")
    return notes


def check_account(kind: str, value: str) -> None:
    """Owner and group names go into install scripts; keep them plain."""
    _check(kind, value, _ACCOUNT)


def check_listable(path: str) -> None:
    """Paths written one per line (attrs.txt) must not contain line breaks."""
    if "\n" in path or "\r" in path:
        raise UnsafePackageError(f"path contains a line break: {path!r}")


def safe_component(value: str) -> str:
    """A string that is safe as one path component (used for output names)."""
    cleaned = re.sub(r"[^A-Za-z0-9+._@~-]", "_", value).lstrip(".-") or "_"
    return cleaned[:200]
