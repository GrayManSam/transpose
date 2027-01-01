"""The two interfaces each package format implements.

A format module (``formats/deb.py`` ...) exposes module-level ``READER`` and/or
``WRITER`` objects satisfying these protocols. The registry in
``formats/__init__.py`` finds them; nothing else needs to know a format exists.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from ..distros import Distro
from ..model import Format, Package


@runtime_checkable
class Reader(Protocol):
    format: Format

    def sniff(self, path: Path, head: bytes) -> bool:
        """True if ``path`` (first bytes in ``head``, >= 512 bytes when the
        file is that long) is this format. Must not read the whole file."""
        ...

    def read(self, path: Path, staging: Path) -> Package:
        """Parse metadata and extract the payload under ``staging`` (an empty
        directory the caller owns and deletes). Must use transpose.safety for
        every member and must never execute anything from the package."""
        ...


@dataclass(slots=True)
class WriteOptions:
    target: Distro | None = None
    out_dir: Path = field(default_factory=Path.cwd)
    keep_scripts: bool = True  # carry maintainer scripts over (with warnings)
    compression: str = "auto"  # format-specific: gzip | xz | zstd | auto


@runtime_checkable
class Writer(Protocol):
    format: Format

    def file_name(self, pkg: Package, opts: WriteOptions) -> str:
        """The conventional output file name, e.g. ``foo_1.2-1_amd64.deb``."""
        ...

    def preview(self, pkg: Package, opts: WriteOptions) -> list[str]:
        """The notes :meth:`write` will add (names, versions, relations or
        scripts it must change or drop), worked out without building anything,
        so the report can show them before the user decides to write."""
        ...

    def write(self, pkg: Package, opts: WriteOptions) -> Path:
        """Build the package file in ``opts.out_dir`` and return its path.
        Raise transpose.model.MissingToolError if an external tool is needed
        and absent, with an install hint for the *host* distro."""
        ...
