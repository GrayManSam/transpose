"""Shared tar plumbing: safe staging of tar members, and building tars from a
Package manifest. deb (data.tar), Arch, Alpine and the portable tarball all
use it, so path-safety lives in exactly one place."""

from __future__ import annotations

import io
import os
import shutil
import stat
import tarfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import IO

from .. import safety
from ..model import FileEntry, FileKind, Package, TransposeError, UnsafePackageError

# ── decompression ────────────────────────────────────────────────────────────


def zstd_open(fileobj: IO[bytes]) -> IO[bytes]:
    """A readable stream of zstd-decompressed bytes (stdlib on 3.14+)."""
    try:
        from compression import zstd  # type: ignore[import-not-found,unused-ignore]

        stream: IO[bytes] = zstd.ZstdFile(fileobj, mode="rb")
        return stream
    except ImportError:
        pass
    try:
        import zstandard  # type: ignore[import-not-found,unused-ignore]
    except ImportError as e:
        raise TransposeError(
            "zstd support needs Python 3.14+ or: pip install 'transpose-pkg[zstd]'"
        ) from e
    reader: IO[bytes] = zstandard.ZstdDecompressor().stream_reader(fileobj)
    return reader


def zstd_compress(data: bytes, level: int = 19) -> bytes:
    try:
        from compression import zstd  # type: ignore[import-not-found,unused-ignore]

        out: bytes = zstd.compress(data, level=level)
        return out
    except ImportError:
        pass
    try:
        import zstandard  # type: ignore[import-not-found,unused-ignore]
    except ImportError as e:
        raise TransposeError(
            "zstd support needs Python 3.14+ or: pip install 'transpose-pkg[zstd]'"
        ) from e
    packed: bytes = zstandard.ZstdCompressor(level=level).compress(data)
    return packed


ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


def open_tar_stream(fileobj: IO[bytes]) -> tarfile.TarFile:
    """Open a tar that may be plain, gzip, bzip2, xz or zstd compressed."""
    head = fileobj.read(4)
    fileobj.seek(0)
    if head == ZSTD_MAGIC:
        return tarfile.open(fileobj=zstd_open(fileobj), mode="r|")
    return tarfile.open(fileobj=fileobj, mode="r:*")


# ── staging ──────────────────────────────────────────────────────────────────

MemberFilter = Callable[[str], bool]


def stage_members(
    tar: tarfile.TarFile,
    root: Path,
    *,
    skip: MemberFilter = lambda _p: False,
    budget: safety.ExtractBudget | None = None,
    on_skipped: Callable[[str, tarfile.TarInfo, bytes | None], None] | None = None,
) -> list[FileEntry]:
    """Extract every member of ``tar`` under ``root`` safely; return the manifest.

    ``skip(install_path)`` lets a reader divert metadata members (``.PKGINFO``,
    ``.INSTALL``) to ``on_skipped`` instead of the payload. Works on streamed
    tars (``r|``) because members are read in order.
    """
    budget = budget or safety.ExtractBudget()
    root.mkdir(parents=True, exist_ok=True)
    entries: list[FileEntry] = []
    for m in tar:
        ipath = safety.normalize_member(m.name)
        if ipath == "/":
            continue
        budget.take(m.size)
        if skip(ipath):
            if on_skipped is not None:
                data = tar.extractfile(m).read() if m.isfile() else None  # type: ignore[union-attr]
                on_skipped(ipath, m, data)
            continue
        safety.refuse_special(ipath, _tar_mode(m))
        dest = safety.staged_path(root, ipath)

        def entry(kind: FileKind, *, link: str = "", size: int = 0) -> FileEntry:
            return _entry(m, ipath, kind, link=link, size=size)  # noqa: B023 - called immediately

        if m.isdir():
            dest.mkdir(parents=True, exist_ok=True)
            entries.append(entry(FileKind.DIR))
        elif m.issym():
            safety.check_symlink_target(ipath, m.linkname)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_symlink() or dest.exists():
                dest.unlink()
            os.symlink(m.linkname, dest)
            entries.append(entry(FileKind.SYMLINK, link=m.linkname))
        elif m.islnk():
            target = safety.check_hardlink_target(m.linkname)
            src = safety.staged_path(root, target)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not src.is_file() or src.is_symlink():
                raise UnsafePackageError(f"hard link {ipath!r} points at missing {target!r}")
            shutil.copyfile(src, dest)
            dest.chmod(safety.safe_mode(m.mode))
            entries.append(entry(FileKind.HARDLINK, link=target, size=src.stat().st_size))
        elif m.isfile():
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.is_symlink():
                dest.unlink()
            src_fh = tar.extractfile(m)
            if src_fh is None:
                raise TransposeError(f"cannot read {ipath!r}")
            with dest.open("wb") as out:
                shutil.copyfileobj(src_fh, out)
            dest.chmod(safety.safe_mode(m.mode))
            entries.append(entry(FileKind.FILE, size=m.size))
        else:
            raise UnsafePackageError(f"{ipath!r}: unsupported tar member type {m.type!r}")
    return entries


def _entry(m: tarfile.TarInfo, ipath: str, kind: FileKind, *, link: str, size: int) -> FileEntry:
    return FileEntry(
        path=ipath,
        kind=kind,
        mode=stat.S_IMODE(m.mode),
        owner=m.uname or ("root" if m.uid == 0 else str(m.uid)),
        group=m.gname or ("root" if m.gid == 0 else str(m.gid)),
        size=size,
        link_target=link,
        mtime=int(m.mtime),
    )


def _tar_mode(m: tarfile.TarInfo) -> int:
    kinds = {
        tarfile.CHRTYPE: stat.S_IFCHR,
        tarfile.BLKTYPE: stat.S_IFBLK,
        tarfile.FIFOTYPE: stat.S_IFIFO,
    }
    return kinds.get(m.type, 0) | stat.S_IMODE(m.mode)


# ── building ─────────────────────────────────────────────────────────────────


def _info(entry: FileEntry, arcname: str, mtime: int) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(arcname)
    ti.mode = entry.mode
    ti.uname, ti.gname = entry.owner, entry.group
    ti.uid = ti.gid = 0  # numeric ids are distro-specific; names are authoritative
    ti.mtime = entry.mtime or mtime
    return ti


def add_payload(
    tar: tarfile.TarFile,
    pkg: Package,
    *,
    prefix: str = "./",
    mtime: int = 0,
    parents: bool = True,
) -> None:
    """Write ``pkg.files`` (in manifest order, parents first) into ``tar``.

    Ownership comes from the manifest, never from the staged copy, so the
    result is root-owned even though staging ran unprivileged. ``mtime`` is
    used for entries with no recorded time, which keeps builds reproducible.
    """
    if pkg.payload_root is None:
        raise TransposeError("package has no staged payload")
    root = pkg.payload_root
    seen: set[str] = set()
    entries = sorted(pkg.files, key=lambda e: e.path)
    known = {e.path for e in entries}
    for e in entries:
        if parents:
            for parent in _parents(e.path):
                if parent not in seen and parent not in known:
                    seen.add(parent)
                    d = FileEntry(parent, FileKind.DIR, 0o755)
                    ti = _info(d, prefix + parent.lstrip("/"), mtime)
                    ti.type = tarfile.DIRTYPE
                    tar.addfile(ti)
        if e.path in seen:
            continue
        seen.add(e.path)
        arc = prefix + e.path.lstrip("/")
        ti = _info(e, arc, mtime)
        if e.kind is FileKind.DIR:
            ti.type = tarfile.DIRTYPE
            tar.addfile(ti)
        elif e.kind is FileKind.SYMLINK:
            ti.type = tarfile.SYMTYPE
            ti.linkname = e.link_target
            tar.addfile(ti)
        else:  # FILE and HARDLINK are both stored as regular files (simplest, portable)
            src = safety.staged_path(root, e.path)
            ti.size = src.stat().st_size
            with src.open("rb") as fh:
                tar.addfile(ti, fh)


def _parents(path: str) -> Iterable[str]:
    parts = path.strip("/").split("/")[:-1]
    for i in range(1, len(parts) + 1):
        yield "/" + "/".join(parts[:i])


def bytes_member(
    tar: tarfile.TarFile, name: str, data: bytes, mode: int = 0o644, mtime: int = 0
) -> None:
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    ti.mode = mode
    ti.uname = ti.gname = "root"
    ti.mtime = mtime
    tar.addfile(ti, io.BytesIO(data))
