"""Portable tarball: the "works anywhere" fallback.

Write: ``name-version-release.arch.tar.gz`` with one top directory holding
``payload/`` (the files, root-relative), ``transpose.json`` (metadata and
manifest), ``attrs.txt`` (mode, owner, group and path of every entry, one per
line), ``install.sh`` / ``uninstall.sh`` and, when kept, ``scripts/`` with the
original maintainer scripts for the user to read (never run).

``install.sh`` installs into ``PREFIX`` (default ``/``) and applies the
owners and modes from ``attrs.txt``, so a tarball unpacked by a normal user
and installed with sudo does not leave user-owned files in /usr.

Read: the same layout back, so a tarball made by transpose can be turned into
any native package later. The staged tree decides what exists and what kind
it is; the manifest only adds ownership, modes and config flags, and must
agree with the tree.

This file is also the reference implementation for writing a format module.
"""

from __future__ import annotations

import json
import shutil
import stat
import tarfile
import tempfile
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .. import distros, safety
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
from ._tar import CORRUPT, ZSTD_MAGIC, add_payload, bytes_member, open_tar_limited, stage_members
from .base import WriteOptions

MANIFEST = "transpose.json"
PAYLOAD = "payload"
ATTRS = "attrs.txt"
MAX_MANIFEST_BYTES = 64 * 1024**2
SNIFF_BYTES = 64 * 1024**2
_SNIFF_ERRORS: tuple[type[BaseException], ...] = (*CORRUPT, OSError, UnsafePackageError)

INSTALL_SH = r"""#!/bin/sh
# Made by transpose. Copies payload/ into PREFIX (default: /) and applies the
# owners and modes listed in attrs.txt ("mode owner group flag path"; flag c =
# config file). The original package's maintainer scripts are NOT run; they
# are in scripts/ for you to read.
set -eu
umask 022
here=$(cd "$(dirname "$0")" && pwd)
prefix=${PREFIX:-/}
case "$prefix" in /*) ;; *) prefix="$(pwd)/$prefix" ;; esac   # before any cd
prefix=${prefix%/}
root=0
[ "$(id -u)" -eq 0 ] && root=1
if [ "$root" -eq 0 ] && [ -z "$prefix" ]; then
  echo "Run as root (sudo), or set PREFIX=\$HOME/.local for a user install." >&2
  exit 1
fi
list="$here/installed-files.txt"
if [ -f "$list" ]; then
  old=$(sed -n 's/^prefix //p' "$list" | head -n 1)
  if [ "$old" != "${prefix:-/}" ]; then
    echo "Already installed into $old; run uninstall.sh first." >&2
    exit 1
  fi
else
  printf 'prefix %s\n' "${prefix:-/}" > "$list"
fi
record() { grep -qxF -- "$1" "$list" || printf '%s\n' "$1" >> "$list"; }
cd "$here/payload"
while read -r mode owner group flag path; do
  src=".$path"
  dst="$prefix$path"
  if [ -d "$src" ] && [ ! -L "$src" ]; then
    [ -d "$dst" ] && continue          # never re-own or re-mode an existing directory
    if [ -e "$dst" ] || [ -L "$dst" ]; then
      echo "conflict: $dst exists and is not a directory; nothing more installed" >&2
      exit 1
    fi
    mkdir -p "$dst"
    record "d $path"
  else
    if [ -d "$dst" ] && [ ! -L "$dst" ]; then
      echo "conflict: $dst is a directory; nothing more installed" >&2
      exit 1
    fi
    exists=0
    { [ -e "$dst" ] || [ -L "$dst" ]; } && exists=1
    if [ "$flag" = c ] && [ "$exists" -eq 1 ] && ! grep -qxF -- "f $path" "$list"; then
      dst="$dst.transpose-new"
      echo "kept your $prefix$path; the package's version is $dst" >&2
    fi
    mkdir -p "$(dirname "$dst")"
    rm -f "$dst"
    cp -P "$src" "$dst"
    record "f ${dst#"$prefix"}"
  fi
  if [ "$root" -eq 1 ]; then
    if ! chown -h "$owner:$group" "$dst" 2>/dev/null; then
      # no such user/group here: use root, and strip setuid/setgid so an
      # unknown owner can never turn into a setuid-root program
      echo "warning: $owner:$group does not exist; $dst is root-owned without setuid/setgid" >&2
      chown -h 0:0 "$dst"
      mode="0${mode#?}"
    fi
  fi
  [ -L "$dst" ] || chmod "$mode" "$dst"   # after chown, which clears setuid
done < "$here/attrs.txt"
echo "Installed into ${prefix:-/}. Remove with: $here/uninstall.sh"
"""

UNINSTALL_SH = r"""#!/bin/sh
# Removes what install.sh recorded, from the prefix install.sh recorded:
# files first, then the directories it created, deepest first, if empty.
# Records that are not plain absolute paths are ignored.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
list="$here/installed-files.txt"
[ -f "$list" ] || { echo "nothing recorded in $list" >&2; exit 1; }
prefix=$(sed -n 's/^prefix //p' "$list" | head -n 1)
prefix=${prefix%/}
safe() {
  case "$1" in
    /*) ;;
    *) return 1 ;;
  esac
  case "$1/" in
    */../*|*/./*|*//*) return 1 ;;
  esac
  return 0
}
grep '^f ' "$list" | cut -c3- | while IFS= read -r p; do
  if safe "$p"; then rm -f -- "$prefix$p"; fi
done
grep '^d ' "$list" | cut -c3- | sort -r | while IFS= read -r p; do
  if safe "$p"; then rmdir -- "$prefix$p" 2>/dev/null || true; fi
done
echo "Removed the files listed in $list from ${prefix:-/}."
"""


class TarballReader:
    format = Format.TARBALL

    def sniff(self, path: Path, head: bytes) -> bool:
        if not head.startswith(ZSTD_MAGIC) and not _is_tar(path):
            return False
        try:
            with path.open("rb") as fh, open_tar_limited(fh, SNIFF_BYTES) as tar:
                for i, m in enumerate(tar):
                    if _manifest_top(safety.normalize_member(m.name)) is not None:
                        return True
                    if i > 64:  # the manifest is written first; do not scan huge tars
                        return False
        except _SNIFF_ERRORS:
            return False
        return False

    def read(self, path: Path, staging: Path) -> Package:
        found: list[tuple[str, bytes]] = []

        def is_manifest(ipath: str) -> bool:
            return _manifest_top(ipath) is not None

        def grab(ipath: str, _m: tarfile.TarInfo, data: bytes | None) -> None:
            if data is None:
                raise UnsafePackageError(f"{ipath} is not a regular file")
            found.append((ipath, data))

        staging.parent.mkdir(parents=True, exist_ok=True)
        raw = Path(tempfile.mkdtemp(prefix=".transpose-raw-", dir=staging.parent))
        try:
            return self._read(path, staging, raw, found, is_manifest, grab)
        finally:
            shutil.rmtree(raw, ignore_errors=True)

    def _read(
        self,
        path: Path,
        staging: Path,
        raw: Path,
        found: list[tuple[str, bytes]],
        is_manifest: Callable[[str], bool],
        grab: Callable[[str, tarfile.TarInfo, bytes | None], None],
    ) -> Package:
        budget = safety.ExtractBudget()
        try:
            with path.open("rb") as fh, open_tar_limited(fh) as tar:
                staged = stage_members(
                    tar,
                    raw,
                    skip=is_manifest,
                    on_skipped=grab,
                    budget=budget,
                    max_meta=MAX_MANIFEST_BYTES,
                )
        except CORRUPT as e:
            raise TransposeError(f"{path.name}: damaged or truncated archive ({e})") from e
        if len(found) != 1:
            raise UnsafePackageError(f"{path.name}: expected one {MANIFEST}, found {len(found)}")
        mpath, data = found[0]
        top = _manifest_top(mpath) or ""
        payload_prefix = f"{top}/{PAYLOAD}" if top else f"/{PAYLOAD}"
        on_disk = {
            e.path[len(payload_prefix) :]: e
            for e in staged
            if e.path.startswith(payload_prefix + "/")
        }
        src_payload = _real_dir_path(raw, payload_prefix)
        if src_payload is not None:
            src_payload.rename(staging)
        else:
            staging.mkdir()
        try:
            manifest = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as e:
            raise TransposeError(f"{MANIFEST} is not valid JSON: {e}") from e
        return _from_manifest(manifest, staging, on_disk)


class TarballWriter:
    format = Format.TARBALL

    def file_name(self, pkg: Package, opts: WriteOptions) -> str:
        """``name-[epoch_]version[-release].arch.tar.gz`` (epoch kept so two
        epochs of one version never collide)."""
        safety.check_identity(pkg)
        epoch = f"{pkg.epoch}_" if pkg.epoch else ""
        release = f"-{pkg.release}" if pkg.release else ""
        return f"{pkg.name}-{epoch}{pkg.version}{release}.{pkg.arch}.tar.gz"

    def write(self, pkg: Package, opts: WriteOptions) -> Path:
        opts.out_dir.mkdir(parents=True, exist_ok=True)
        out = opts.out_dir / self.file_name(pkg, opts)
        top = out.name.removesuffix(".tar.gz") + "/"
        attrs = _attrs(pkg)
        with tarfile.open(out, "w:gz", format=tarfile.PAX_FORMAT) as tar:
            manifest = _to_manifest(pkg, keep_scripts=opts.keep_scripts)
            bytes_member(tar, top + MANIFEST, json.dumps(manifest, indent=2).encode())
            bytes_member(tar, top + ATTRS, attrs.encode())
            bytes_member(tar, top + "install.sh", INSTALL_SH.encode(), 0o755)
            bytes_member(tar, top + "uninstall.sh", UNINSTALL_SH.encode(), 0o755)
            if opts.keep_scripts:
                for name, body in pkg.scripts.present().items():
                    bytes_member(tar, f"{top}scripts/{name}", body.encode(), 0o644)
            payload_dir = tarfile.TarInfo(top + PAYLOAD)
            payload_dir.type, payload_dir.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(payload_dir)  # present even for a package with no files
            add_payload(tar, pkg, prefix=top + PAYLOAD + "/")
        return out


# ── helpers ──────────────────────────────────────────────────────────────────


def _is_tar(path: Path) -> bool:
    try:
        return tarfile.is_tarfile(path)
    except OSError:
        return False


def _manifest_top(ipath: str) -> str | None:
    """'/top/transpose.json' -> '/top'; '/transpose.json' -> ''; else None."""
    parts = ipath.strip("/").split("/")
    if parts == [MANIFEST]:
        return ""
    if len(parts) == 2 and parts[1] == MANIFEST:
        return "/" + parts[0]
    return None


def _attrs(pkg: Package) -> str:
    """One line per path: ``mode owner group flag path``, sorted so parents come
    first. Parent folders the manifest does not list are added as 0755 root, the
    same way add_payload puts them in the tar, so install.sh creates and records
    them (and uninstall.sh can remove them)."""
    listed = {e.path for e in pkg.files}
    implied = {parent for e in pkg.files for parent in _parent_dirs(e.path) if parent not in listed}
    rows = list(pkg.files) + [FileEntry(p, FileKind.DIR, 0o755) for p in implied]
    lines = []
    for e in sorted(rows, key=lambda f: f.path):
        safety.check_listable(e.path)
        safety.check_account("owner", e.owner)
        safety.check_account("group", e.group)
        if e.path != e.path.strip():
            raise UnsafePackageError(f"path has leading or trailing spaces: {e.path!r}")
        flag = "c" if e.is_config else "-"
        lines.append(f"{stat.S_IMODE(e.mode):04o} {e.owner} {e.group} {flag} {e.path}")
    return "".join(line + "\n" for line in lines)


def _parent_dirs(path: str) -> list[str]:
    parts = path.strip("/").split("/")[:-1]
    return ["/" + "/".join(parts[: i + 1]) for i in range(len(parts))]


def _real_dir_path(base: Path, rel: str) -> Path | None:
    """``base/rel`` if every component below ``base`` is a real directory;
    None if it does not exist. A symlink anywhere on the way is refused, so
    a hostile archive cannot make us rename (and later delete) a host path."""
    cur = base
    for part in [p for p in rel.split("/") if p]:
        cur = cur / part
        if cur.is_symlink():
            raise UnsafePackageError(f"{rel} goes through a symlink in the archive")
        if not cur.exists():
            return None
        if not cur.is_dir():
            raise UnsafePackageError(f"{rel} is not a directory in the archive")
    return cur


def _to_manifest(pkg: Package, *, keep_scripts: bool = True) -> dict[str, Any]:
    return {
        "transpose_manifest": 1,
        "name": pkg.name,
        "version": pkg.version,
        "release": pkg.release,
        "epoch": pkg.epoch,
        "arch": pkg.arch,
        "summary": pkg.summary,
        "description": pkg.description,
        "license": pkg.license,
        "url": pkg.url,
        "maintainer": pkg.maintainer,
        "vendor": pkg.vendor,
        "group": pkg.group,
        "relations": {r.value: [_dep_json(d) for d in ds] for r, ds in pkg.relations.items()},
        "scripts": asdict(pkg.scripts) if keep_scripts else {},
        "files": [{**asdict(f), "kind": f.kind.value} for f in pkg.files],
        "source_format": pkg.source_format.value if pkg.source_format else None,
    }


def _dep_json(d: Dependency) -> dict[str, Any]:
    return {
        "name": d.name,
        "op": d.op,
        "version": d.version,
        "alternatives": [_dep_json(a) for a in d.alternatives],
    }


# ── validation of untrusted manifests ────────────────────────────────────────


class _Bad(TransposeError):
    pass


def _str(m: dict[str, Any], key: str, default: str = "") -> str:
    v = m.get(key, default)
    if v is None:
        return default
    if not isinstance(v, str):
        raise _Bad(f"{MANIFEST}: {key} must be a string")
    return v


def _int(m: dict[str, Any], key: str, default: int, lo: int, hi: int) -> int:
    v = m.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise _Bad(f"{MANIFEST}: {key} must be a whole number from {lo} to {hi}")
    return v


def _bool(m: dict[str, Any], key: str) -> bool:
    v = m.get(key, False)
    if not isinstance(v, bool):
        raise _Bad(f"{MANIFEST}: {key} must be true or false")
    return v


def _dep_from(j: Any, depth: int = 0) -> Dependency:
    if not isinstance(j, dict) or depth > 4:
        raise _Bad(f"{MANIFEST}: bad dependency entry")
    alts = j.get("alternatives") or []
    if not isinstance(alts, list):
        raise _Bad(f"{MANIFEST}: alternatives must be a list")
    try:
        return Dependency(
            _str(j, "name"),
            _str(j, "op"),
            _str(j, "version"),
            tuple(_dep_from(a, depth + 1) for a in alts),
        )
    except ValueError as e:
        raise _Bad(f"{MANIFEST}: {e}") from e


_FILE_KEYS = {f for f in FileEntry.__dataclass_fields__}


def _file_from(j: Any, on_disk: dict[str, FileEntry]) -> FileEntry:
    if not isinstance(j, dict) or not set(j) <= _FILE_KEYS:
        raise _Bad(f"{MANIFEST}: bad file entry {j!r:.80}")
    path = safety.normalize_member(_str(j, "path"))
    safety.check_listable(path)
    try:
        kind = FileKind(_str(j, "kind"))
    except ValueError as e:
        raise _Bad(f"{MANIFEST}: bad file kind for {path}") from e
    owner, group = _str(j, "owner", "root"), _str(j, "group", "root")
    safety.check_account("owner", owner)
    safety.check_account("group", group)
    staged = on_disk.get(path)
    if staged is None and kind is not FileKind.DIR:
        raise TransposeError(f"{MANIFEST} lists {path} but the payload does not contain it")
    if staged is not None:
        same = staged.kind is kind or {staged.kind, kind} <= {FileKind.FILE, FileKind.HARDLINK}
        if not same:
            raise UnsafePackageError(
                f"{MANIFEST} says {path} is a {kind.value}, the payload has a {staged.kind.value}"
            )
    return FileEntry(
        path=path,
        kind=kind,
        mode=_int(j, "mode", 0o644, 0, 0o7777),
        owner=owner,
        group=group,
        size=staged.size if staged else 0,
        link_target=staged.link_target if staged else "",
        is_config=_bool(j, "is_config"),
        mtime=_int(j, "mtime", 0, 0, 2**40),
    )


def _from_manifest(m: Any, staging: Path, on_disk: dict[str, FileEntry]) -> Package:
    if not isinstance(m, dict):
        raise _Bad(f"{MANIFEST} must be a JSON object")
    version = m.get("transpose_manifest")
    if type(version) is not int or version != 1:
        raise _Bad(f"{MANIFEST}: unknown manifest version {m.get('transpose_manifest')!r}")
    rels = m.get("relations") or {}
    files = m.get("files") or []
    scripts = m.get("scripts") or {}
    if not isinstance(rels, dict) or not isinstance(files, list) or not isinstance(scripts, dict):
        raise _Bad(f"{MANIFEST}: relations, files and scripts have the wrong types")
    try:
        relations = {Relation(k): [_dep_from(d) for d in v] for k, v in rels.items()}
    except (ValueError, TypeError) as e:
        raise _Bad(f"{MANIFEST}: bad relations ({e})") from e
    script_keys = set(Scriptlets.__dataclass_fields__)
    if not set(scripts) <= script_keys or not all(isinstance(v, str) for v in scripts.values()):
        raise _Bad(f"{MANIFEST}: bad scripts")
    entries = [_file_from(f, on_disk) for f in files]
    listed = {e.path for e in entries}
    extra = sorted(p for p in on_disk if p not in listed)
    pkg = Package(
        name=_str(m, "name"),
        version=_str(m, "version"),
        release=_str(m, "release", "1"),
        epoch=_int(m, "epoch", 0, 0, 2**31 - 1),
        arch=distros.canonical_arch(_str(m, "arch", "noarch")),
        summary=_str(m, "summary"),
        description=_str(m, "description"),
        license=_str(m, "license"),
        url=_str(m, "url"),
        maintainer=_str(m, "maintainer"),
        vendor=_str(m, "vendor"),
        group=_str(m, "group"),
        relations=relations,
        scripts=Scriptlets(**scripts),
        files=entries + [on_disk[p] for p in extra],
        payload_root=staging,
    )
    if extra:
        pkg.note(
            f"{len(extra)} payload files were not in the manifest; kept with their tar attributes"
        )
    safety.check_identity(pkg)
    return pkg


READER = TarballReader()
WRITER = TarballWriter()
