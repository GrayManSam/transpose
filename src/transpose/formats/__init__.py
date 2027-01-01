"""Format registry: detection plus lookup of readers and writers."""

from __future__ import annotations

import importlib
from pathlib import Path

from ..model import Format, TransposeError, UnsafePackageError
from ._tar import CORRUPT
from .base import Reader, WriteOptions, Writer

__all__ = [
    "Reader",
    "WriteOptions",
    "Writer",
    "detect",
    "reader_for",
    "writer_for",
    "readable",
    "writable",
]

_NOT_THIS_FORMAT: tuple[type[BaseException], ...] = (*CORRUPT, UnsafePackageError)

# format -> module under transpose.formats
_MODULES: dict[Format, str] = {
    Format.DEB: "deb",
    Format.RPM: "rpm",
    Format.ARCH: "arch",
    Format.APK: "apk",
    Format.TARBALL: "tarball",
}


def _module_attr(fmt: Format, attr: str) -> object | None:
    name = f"{__name__}.{_MODULES[fmt]}"
    try:
        mod = importlib.import_module(name)
    except ModuleNotFoundError as e:
        if e.name != name:  # the format exists but something it imports is missing
            raise
        return None
    return getattr(mod, attr, None)


def reader_for(fmt: Format) -> Reader:
    obj = _module_attr(fmt, "READER")
    if not isinstance(obj, Reader):
        raise TransposeError(f"reading {fmt.value} packages is not supported yet")
    return obj


def writer_for(fmt: Format) -> Writer:
    obj = _module_attr(fmt, "WRITER")
    if not isinstance(obj, Writer):
        raise TransposeError(f"writing {fmt.value} packages is not supported yet")
    return obj


def readable() -> list[Format]:
    return [f for f in Format if isinstance(_module_attr(f, "READER"), Reader)]


def writable() -> list[Format]:
    return [f for f in Format if isinstance(_module_attr(f, "WRITER"), Writer)]


def detect(path: Path) -> Format:
    """Identify a package by content, never by extension alone."""
    with path.open("rb") as fh:
        head = fh.read(4096)
    for fmt in readable():
        try:
            if reader_for(fmt).sniff(path, head):
                return fmt
        except _NOT_THIS_FORMAT:  # a damaged file is simply not this format
            continue
    raise TransposeError(f"{path.name}: not a package format transpose can read")
