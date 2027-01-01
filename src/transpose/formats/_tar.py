"""Shared tar plumbing: safe staging of tar members, and building tars from a
Package manifest. deb (data.tar), Arch, Alpine and the portable tarball all
use it, so path-safety lives in exactly one place."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import shutil
import stat
import tarfile
import weakref
import zlib
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import IO, TYPE_CHECKING, Protocol, Self, cast

from .. import safety
from ..model import FileEntry, FileKind, Package, TransposeError, UnsafePackageError

if TYPE_CHECKING:
    from _typeshed import WriteableBuffer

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


class CorruptArchiveError(TransposeError):
    """The archive is damaged: bad compressed data, a broken tar header, or
    data after the end that should not be there."""


def _corrupt_errors() -> tuple[type[BaseException], ...]:
    errs: list[type[BaseException]] = [
        CorruptArchiveError,
        tarfile.TarError,
        EOFError,
        zlib.error,
        lzma.LZMAError,
        gzip.BadGzipFile,
        RecursionError,  # thousands of nested PAX headers
    ]
    try:
        from compression import zstd  # type: ignore[import-not-found,unused-ignore]

        errs.append(zstd.ZstdError)
    except (ImportError, AttributeError):
        pass
    try:
        import zstandard  # type: ignore[import-not-found,unused-ignore]

        errs.append(zstandard.ZstdError)
    except (ImportError, AttributeError):
        pass
    return tuple(errs)


# Exceptions that mean "this archive is damaged", for readers to turn into a
# clean TransposeError.
CORRUPT: tuple[type[BaseException], ...] = _corrupt_errors()


# tarfile reads a whole GNU longname/longlink or PAX header body into memory
# before any budget sees the member, so those are bounded here, per header.
# Real ones hold a path (PATH_MAX 4096) and a few attributes.
EXT_HEADER_MAX = 1024**2
NAME_MAX = 4096
_EXT_DEPTH_MAX = 8  # extended headers in a row before one member
_EXT_TYPES = frozenset(
    (
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.SOLARIS_XHDTYPE,
    )
)
_DEPTH: weakref.WeakKeyDictionary[tarfile.TarFile, int] = weakref.WeakKeyDictionary()


# CPython documents TarInfo._proc_member as the hook for subclasses; typeshed
# leaves it out, so it is taken from the class dict once, typed.
_BASE_PROC = cast(
    "Callable[[tarfile.TarInfo, tarfile.TarFile], tarfile.TarInfo]",
    vars(tarfile.TarInfo)["_proc_member"],
)


class BoundedTarInfo(tarfile.TarInfo):
    """A TarInfo that refuses oversized extended headers before reading them,
    long chains of them, and names or link targets longer than NAME_MAX."""

    def _proc_member(self, tarfile: tarfile.TarFile) -> tarfile.TarInfo:
        if self.type not in _EXT_TYPES:
            return _BASE_PROC(self, tarfile)
        if self.size > EXT_HEADER_MAX:
            raise UnsafePackageError(
                f"tar extended header of {self.size} bytes (limit {EXT_HEADER_MAX}); refusing"
            )
        depth = _DEPTH.get(tarfile, 0)
        if depth >= _EXT_DEPTH_MAX:
            raise UnsafePackageError("too many tar extended headers in a row; refusing")
        _DEPTH[tarfile] = depth + 1
        try:
            return _BASE_PROC(self, tarfile)
        finally:
            _DEPTH[tarfile] = depth

    @classmethod
    def fromtarfile(cls, tarfile: tarfile.TarFile) -> Self:
        obj = super().fromtarfile(tarfile)
        if len(obj.name) > NAME_MAX or len(obj.linkname) > NAME_MAX:
            raise UnsafePackageError(f"tar member name longer than {NAME_MAX}; refusing")
        return obj


class ByteSource(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


class _LimitedReader(io.RawIOBase):
    """Counts decompressed bytes and refuses to go past ``limit``. Wrapping
    the stream (not the members) also bounds PAX/GNU extended headers, which
    tarfile parses before any per-entry budget can look at them."""

    TAIL = 1024**2  # enough to look back past tarfile's and the buffer's read-ahead

    def __init__(self, inner: ByteSource, limit: int) -> None:
        self.inner, self.limit, self.seen = inner, limit, 0
        self.tail = bytearray()  # the last TAIL bytes handed out

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: WriteableBuffer, /) -> int:
        buf = memoryview(buffer).cast("B")
        try:
            data = self.inner.read(len(buf))
        except OSError as e:  # bz2 "Invalid data stream", bad gzip header, ...
            raise CorruptArchiveError(f"damaged compressed data ({e})") from e
        self.seen += len(data)
        if self.seen > self.limit:
            raise UnsafePackageError(f"decompresses to more than {self.limit} bytes; refusing")
        self.tail += data
        del self.tail[: -self.TAIL]
        buf[: len(data)] = data
        return len(data)


_LIMITED: weakref.WeakKeyDictionary[tarfile.TarFile, _LimitedReader] = weakref.WeakKeyDictionary()


def verify_end(tar: tarfile.TarFile) -> None:
    """After iterating a tar from open_tar_limited: everything from the end of
    the last member to the end of the stream must be zero padding, and the
    compressed stream must end cleanly (its checksum is checked on the way).
    tarfile alone stops quietly at a broken header or a truncated stream."""
    reader = _LIMITED.get(tar)
    if reader is None:
        return
    back = reader.seen - tar.offset
    if back < 0 or back > len(reader.tail):
        raise CorruptArchiveError("cannot check the end of the archive")
    if bytes(reader.tail[len(reader.tail) - back :]).strip(b"\0"):
        raise CorruptArchiveError("damaged tar header or extra data after the last member")
    while chunk := reader.read(1024**2):
        if chunk.strip(b"\0"):
            raise CorruptArchiveError("extra data after the end of the tar")


def decompressed(fileobj: IO[bytes]) -> ByteSource:
    """A stream of the decompressed bytes of gzip, xz, bzip2, zstd or plain data."""
    head = fileobj.read(6)
    fileobj.seek(0)
    if head.startswith(b"\x1f\x8b"):
        return gzip.GzipFile(fileobj=fileobj, mode="rb")
    if head.startswith(b"\xfd7zXZ\x00"):
        return lzma.LZMAFile(fileobj, mode="rb")
    if head.startswith(b"BZh"):
        return bz2.BZ2File(fileobj, mode="rb")
    if head.startswith(ZSTD_MAGIC):
        return zstd_open(fileobj)
    return fileobj


class FileSlice(io.RawIOBase):
    """A read-only, seekable window onto part of an open file (a deb ar member,
    an apk data stream), so open_tar_limited can sniff and rewind within it."""

    def __init__(self, fh: IO[bytes], start: int, size: int) -> None:
        super().__init__()
        self._fh, self._start, self._size, self._pos = fh, start, size, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def readinto(self, buffer: WriteableBuffer, /) -> int:
        view = memoryview(buffer).cast("B")
        n = min(len(view), self._size - self._pos)
        if n <= 0:
            return 0
        self._fh.seek(self._start + self._pos)
        data = self._fh.read(n)
        view[: len(data)] = data
        self._pos += len(data)
        return len(data)

    def seek(self, offset: int, whence: int = os.SEEK_SET, /) -> int:
        base = {os.SEEK_SET: 0, os.SEEK_CUR: self._pos, os.SEEK_END: self._size}[whence]
        self._pos = max(0, base + offset)
        return self._pos

    def tell(self) -> int:
        return self._pos


# decompressed-stream cap for a payload tar: the extraction budget plus room
# for headers and padding
TAR_STREAM_MAX = safety.DEFAULT_MAX_TOTAL + 64 * 1024**2


def open_tar_limited(fileobj: IO[bytes], max_bytes: int = TAR_STREAM_MAX) -> tarfile.TarFile:
    """Open any-compression tar as a *stream* (members in order) with a hard
    cap on decompressed bytes. Prefer this for untrusted input."""
    reader = _LimitedReader(decompressed(fileobj), max_bytes)
    tar = tarfile.open(  # noqa: SIM115 (caller closes)
        fileobj=io.BufferedReader(reader), mode="r|", tarinfo=BoundedTarInfo
    )
    _LIMITED[tar] = reader
    return tar


_TAR_MAGICS = (b"\x1f\x8b", b"\xfd7zXZ\x00", b"BZh", ZSTD_MAGIC)


def looks_like_tar(head: bytes) -> bool:
    """Cheap, bounded check on the first bytes: compressed, or a ustar header."""
    return head.startswith(_TAR_MAGICS) or head[257:262] == b"ustar"


# ── staging ──────────────────────────────────────────────────────────────────

MemberFilter = Callable[[str], bool]


def stage_members(
    tar: tarfile.TarFile,
    root: Path,
    *,
    skip: MemberFilter = lambda _p: False,
    budget: safety.ExtractBudget | None = None,
    on_skipped: Callable[[str, tarfile.TarInfo, bytes | None], None] | None = None,
    max_meta: int = 16 * 1024**2,
) -> list[FileEntry]:
    """Extract every member of ``tar`` under ``root`` safely; return the manifest.

    ``skip(install_path)`` lets a reader divert metadata members (``.PKGINFO``,
    ``.INSTALL``) to ``on_skipped`` instead of the payload. Works on streamed
    tars (``r|``) because members are read in order. Skipped members larger
    than ``max_meta`` bytes are refused before they are read into memory.
    """
    budget = budget or safety.ExtractBudget()
    root.mkdir(parents=True, exist_ok=True)
    entries: dict[str, FileEntry] = {}  # later members replace earlier ones, as in tar
    for m in tar:
        budget.take(m.size)  # every entry counts, including ones we then ignore
        ipath = safety.normalize_member(m.name)
        if ipath == "/":
            continue
        # a device node is refused even where the member would only be diverted
        safety.refuse_special(ipath, _tar_mode(m))
        if skip(ipath):
            if m.size > max_meta:
                raise UnsafePackageError(f"{ipath} is {m.size} bytes; metadata limit is {max_meta}")
            if on_skipped is not None:
                fh = tar.extractfile(m) if m.isfile() else None
                on_skipped(ipath, m, fh.read() if fh is not None else None)
            continue
        dest = safety.staged_path(root, ipath)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            entries[ipath] = _stage_one(tar, m, ipath, root, dest, budget)
        except (FileExistsError, NotADirectoryError, IsADirectoryError, RuntimeError) as e:
            raise UnsafePackageError(f"{ipath!r} conflicts with an earlier entry ({e})") from e
    verify_end(tar)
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
    tar: tarfile.TarFile,
    m: tarfile.TarInfo,
    ipath: str,
    root: Path,
    dest: Path,
    budget: safety.ExtractBudget,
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
        budget.charge(src.stat().st_size)  # the copy is real bytes on disk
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


def _account(name: str, num: int) -> str:
    """A tar header's user/group as a safe name: the name if it is plain,
    otherwise the number, otherwise root."""
    try:
        safety.check_account("owner", name)
        return name
    except UnsafePackageError:
        return str(num) if num > 0 else "root"


def _mtime(value: float) -> int:
    try:
        t = int(value)
    except (OverflowError, ValueError):  # PAX mtime can be inf or nan
        return 0
    return min(max(t, 0), MAX_MTIME)


MAX_MTIME = 2**40


def _entry(m: tarfile.TarInfo, ipath: str, kind: FileKind, *, link: str, size: int) -> FileEntry:
    return FileEntry(
        path=ipath,
        kind=kind,
        mode=stat.S_IMODE(m.mode),
        owner=_account(m.uname, m.uid),
        group=_account(m.gname, m.gid),
        size=size,
        link_target=link,
        mtime=_mtime(m.mtime),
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
    # Names are authoritative (ids differ between distros); an owner recorded
    # only as a number keeps that number and no name.
    ti.uname, ti.uid = ("", int(entry.owner)) if entry.owner.isdigit() else (entry.owner, 0)
    ti.gname, ti.gid = ("", int(entry.group)) if entry.group.isdigit() else (entry.group, 0)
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
