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
    entries: dict[str, FileEntry] = {}  # later members replace earlier ones, as in tar
    for m in tar:
        ipath = safety.normalize_member(m.name)
        if ipath == "/":
            continue
        budget.take(m.size)
        if skip(ipath):
            if on_skipped is not None:
                fh = tar.extractfile(m) if m.isfile() else None
                on_skipped(ipath, m, fh.read() if fh is not None else None)
            continue
        safety.refuse_special(ipath, _tar_mode(m))
        dest = safety.staged_path(root, ipath)
        dest.parent.mkdir(parents=True, exist_ok=True)
        entries[ipath] = _stage_one(tar, m, ipath, root, dest)
    return list(entries.values())


def _is_real_dir(p: Path) -> bool:
    return p.is_dir() and not p.is_symlink()


def _clear_for_non_dir(ipath: str, dest: Path) -> None:
    """Make room for a file or symlink at ``dest``. A directory already there
    is a conflict we refuse: replacing it would silently drop its contents,
    and a symlink over it is the classic redirect-later-writes trick."""
    if _is_real_dir(dest):
        raise UnsafePackageError(f"{ipath!r} would replace a directory from the same package")
    if dest.is_symlink() or dest.exists():
        dest.unlink()


def _stage_one(
    tar: tarfile.TarFile, m: tarfile.TarInfo, ipath: str, root: Path, dest: Path
) -> FileEntry:
    if m.isdir():
        if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
            raise UnsafePackageError(f"{ipath!r} is a directory over a file or symlink")
        dest.mkdir(exist_ok=True)
        return _entry(m, ipath, FileKind.DIR, link="", size=0)
    if m.issym():
        safety.check_symlink_target(ipath, m.linkname)
        _clear_for_non_dir(ipath, dest)
        os.symlink(m.linkname, dest)
        return _entry(m, ipath, FileKind.SYMLINK, link=m.linkname, size=0)
    if m.islnk():
        target = safety.check_hardlink_target(m.linkname)
        src = safety.staged_path(root, target)
        if src.is_symlink() or not src.is_file():
            raise UnsafePackageError(f"hard link {ipath!r} points at missing {target!r}")
        _clear_for_non_dir(ipath, dest)
        shutil.copyfile(src, dest, follow_symlinks=False)
        dest.chmod(safety.safe_mode(m.mode))
        return _entry(m, ipath, FileKind.HARDLINK, link=target, size=src.stat().st_size)
    if m.isfile():
        _clear_for_non_dir(ipath, dest)
        src_fh = tar.extractfile(m)
        if src_fh is None:
            raise TransposeError(f"cannot read {ipath!r}")
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(src_fh, out)
        dest.chmod(safety.safe_mode(m.mode))
        return _entry(m, ipath, FileKind.FILE, link="", size=m.size)
    raise UnsafePackageError(f"{ipath!r}: unsupported tar member type {m.type!r}")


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
            with open_staged(root, e.path) as fh:
                ti.size = os.fstat(fh.fileno()).st_size
                tar.addfile(ti, fh)


def open_staged(root: Path, install_path: str) -> IO[bytes]:
    """Open a staged regular file for reading without following a symlink at
    the leaf, so a manifest cannot claim a symlink to a host file is a regular
    file and smuggle that host file into the output package."""
    src = safety.staged_path(root, install_path)
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError as e:
        raise TransposeError(f"{install_path!r} is listed but missing from the payload") from e
    except OSError as e:  # ELOOP: it is a symlink
        raise UnsafePackageError(f"{install_path!r} is listed as a file but is not one") from e
    fh = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        fh.close()
        raise UnsafePackageError(f"{install_path!r} is listed as a file but is not one")
    return fh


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
