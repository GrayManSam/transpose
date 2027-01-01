"""Portable tarball: the "works anywhere" fallback.

Write: ``name-version-release.arch.tar.gz`` holding ``payload/`` (the files,
root-relative), ``transpose.json`` (metadata + manifest), and ``install.sh`` /
``uninstall.sh`` that copy into a prefix (default /usr/local; relocatable
only when the software allows it). Read: the same layout back, so a tarball
made by transpose can be turned into any native package later.

This file is also the reference implementation for writing a format module.
"""

from __future__ import annotations

import json
import tarfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .. import safety
from ..model import (
    Dependency,
    FileEntry,
    FileKind,
    Format,
    Package,
    Relation,
    Scriptlets,
    UnsafePackageError,
)
from ._tar import add_payload, bytes_member, open_tar_stream, stage_members
from .base import WriteOptions

MANIFEST = "transpose.json"
PAYLOAD = "payload"

INSTALL_SH = """#!/bin/sh
# Installed by transpose. Copies payload/ into PREFIX (default: /).
# Maintainer scripts from the original package are NOT run; see scripts/.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prefix=${PREFIX:-/}
if [ "$(id -u)" -ne 0 ] && [ "$prefix" = / ]; then
  echo "Run as root (sudo), or set PREFIX=\\$HOME/.local for a user install." >&2
  exit 1
fi
cd "$here/payload"
find . -type d -exec mkdir -p "$prefix/{}" \\;
find . ! -type d -exec cp -a {} "$prefix/{}" \\;
find . ! -type d | sed 's|^\\.||' > "$here/installed-files.txt"
echo "Installed into $prefix. Remove with: $here/uninstall.sh"
"""

UNINSTALL_SH = """#!/bin/sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prefix=${PREFIX:-/}
[ -f "$here/installed-files.txt" ] || { echo "nothing recorded" >&2; exit 1; }
while IFS= read -r f; do rm -f -- "$prefix$f"; done < "$here/installed-files.txt"
echo "Removed files listed in installed-files.txt (directories left in place)."
"""


class TarballReader:
    format = Format.TARBALL

    def sniff(self, path: Path, head: bytes) -> bool:
        if not tarfile.is_tarfile(path) and not head.startswith(b"\x28\xb5\x2f\xfd"):
            return False
        try:
            with path.open("rb") as fh, open_tar_stream(fh) as tar:
                for m in tar:
                    parts = m.name.lstrip("./").split("/")
                    if len(parts) >= 2 and parts[1] == MANIFEST:
                        return True
                    if parts[0] == MANIFEST:
                        return True
        except (tarfile.TarError, OSError):
            return False
        return False

    def read(self, path: Path, staging: Path) -> Package:
        meta: dict[str, Any] = {}

        def is_meta(ipath: str) -> bool:
            parts = ipath.strip("/").split("/")
            return PAYLOAD not in parts[:2]

        def grab(ipath: str, _m: tarfile.TarInfo, data: bytes | None) -> None:
            if ipath.endswith("/" + MANIFEST) and data is not None:
                meta.update(json.loads(data.decode("utf-8")))

        staging.mkdir(parents=True, exist_ok=True)
        raw = staging.parent / "raw"
        with path.open("rb") as fh, open_tar_stream(fh) as tar:
            stage_members(tar, raw, skip=is_meta, on_skipped=grab)
        if not meta:
            raise UnsafePackageError(f"{path.name}: no {MANIFEST}")
        top = next(p for p in raw.iterdir() if p.is_dir())
        staging.rmdir()
        if (top / PAYLOAD).exists():
            (top / PAYLOAD).rename(staging)
        else:
            staging.mkdir()
        return _from_manifest(meta, staging)


class TarballWriter:
    format = Format.TARBALL

    def file_name(self, pkg: Package, opts: WriteOptions) -> str:
        return f"{pkg.name}-{pkg.version}-{pkg.release}.{pkg.arch}.tar.gz"

    def write(self, pkg: Package, opts: WriteOptions) -> Path:
        out = opts.out_dir / self.file_name(pkg, opts)
        top = out.name.removesuffix(".tar.gz") + "/"
        with tarfile.open(out, "w:gz", format=tarfile.PAX_FORMAT) as tar:
            bytes_member(tar, top + MANIFEST, json.dumps(_to_manifest(pkg), indent=2).encode())
            bytes_member(tar, top + "install.sh", INSTALL_SH.encode(), 0o755)
            bytes_member(tar, top + "uninstall.sh", UNINSTALL_SH.encode(), 0o755)
            if opts.keep_scripts:
                for name, body in pkg.scripts.present().items():
                    bytes_member(tar, f"{top}scripts/{name}", body.encode(), 0o644)
            add_payload(tar, pkg, prefix=top + PAYLOAD + "/")
        return out


def _to_manifest(pkg: Package) -> dict[str, Any]:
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
        "scripts": asdict(pkg.scripts),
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


def _dep_from(j: dict[str, Any]) -> Dependency:
    alts = j.get("alternatives") or []
    return Dependency(
        str(j["name"]),
        str(j.get("op", "")),
        str(j.get("version", "")),
        tuple(_dep_from(a) for a in alts),
    )


def _from_manifest(m: dict[str, Any], staging: Path) -> Package:
    rels = m.get("relations") or {}
    files = []
    for f in m.get("files") or []:
        f = dict(f)
        f["kind"] = FileKind(f["kind"])
        safety.normalize_member(f["path"])
        files.append(FileEntry(**f))
    return Package(
        name=str(m["name"]),
        version=str(m["version"]),
        release=str(m.get("release", "1")),
        epoch=int(m.get("epoch", 0)),
        arch=str(m.get("arch", "noarch")),
        summary=str(m.get("summary", "")),
        description=str(m.get("description", "")),
        license=str(m.get("license", "")),
        url=str(m.get("url", "")),
        maintainer=str(m.get("maintainer", "")),
        vendor=str(m.get("vendor", "")),
        group=str(m.get("group", "")),
        relations={Relation(k): [_dep_from(d) for d in v] for k, v in rels.items()},
        scripts=Scriptlets(**(m.get("scripts") or {})),
        files=files,
        payload_root=staging,
    )


READER = TarballReader()
WRITER = TarballWriter()
