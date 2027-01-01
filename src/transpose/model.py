"""The neutral package model every reader produces and every writer consumes.

A package is converted in three steps: a reader turns a file into a
:class:`Package` (metadata + a staged payload directory + a file manifest),
dependency mapping rewrites its relations for the target distro, and a writer
turns the :class:`Package` back into a file. Nothing here touches the running
system: no scriptlet is ever executed and nothing is installed.
"""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass, field
from pathlib import Path


class Format(enum.StrEnum):
    """Package container formats transpose can read and/or write."""

    DEB = "deb"  # Debian, Ubuntu, Mint, Pop!_OS, Kali, Raspberry Pi OS ...
    RPM = "rpm"  # Fedora, RHEL, Rocky, Alma, CentOS Stream, openSUSE, Mageia ...
    ARCH = "arch"  # Arch, Manjaro, EndeavourOS, CachyOS (.pkg.tar.zst / .xz)
    APK = "apk"  # Alpine, postmarketOS (.apk, musl)
    TARBALL = "tarball"  # portable .tar.gz/.tar.zst with install/uninstall script


# Dependency names and versions end up inside control files and spec files,
# so they may not contain whitespace or control characters (no line breaks
# that could inject a new field or %macro line).
_PLAIN = re.compile(r"[!-~]+")  # printable ASCII, no spaces: all any format allows


class Relation(enum.StrEnum):
    """Kinds of package relationships, named the way most formats name them."""

    DEPENDS = "depends"
    RECOMMENDS = "recommends"
    SUGGESTS = "suggests"
    PROVIDES = "provides"
    CONFLICTS = "conflicts"
    REPLACES = "replaces"
    BREAKS = "breaks"


class FileKind(enum.StrEnum):
    FILE = "file"
    DIR = "dir"
    SYMLINK = "symlink"
    HARDLINK = "hardlink"


@dataclass(frozen=True, slots=True)
class Dependency:
    """One relation to another package, e.g. ``libssl3 >= 3.0``.

    ``op`` is one of ``"" "=" "<" "<=" ">" ">="``; ``alternatives`` holds the
    other choices of an OR group (Debian ``a | b``, RPM rich ``(a or b)``).
    """

    name: str
    op: str = ""
    version: str = ""
    alternatives: tuple[Dependency, ...] = ()

    VALID_OPS = ("", "=", "<", "<=", ">", ">=")

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("dependency name is empty")
        if self.op not in self.VALID_OPS:
            raise ValueError(f"bad version operator {self.op!r} for {self.name}")
        if bool(self.op) != bool(self.version):
            raise ValueError(f"operator and version must come together for {self.name}")
        if not _PLAIN.fullmatch(self.name) or (self.version and not _PLAIN.fullmatch(self.version)):
            raise ValueError(
                f"dependency {self.name!r} {self.version!r} has spaces or control characters"
            )

    def __str__(self) -> str:
        own = f"{self.name} {self.op} {self.version}" if self.op else self.name
        if not self.alternatives:
            return own
        return " | ".join([own, *(str(a) for a in self.alternatives)])


@dataclass(frozen=True, slots=True)
class FileEntry:
    """One entry of the payload manifest.

    ``path`` is absolute in the installed system (``/usr/bin/foo``). Ownership
    is kept by *name* because extraction runs unprivileged: the staged files
    on disk all belong to the current user, the manifest holds the truth.
    """

    path: str
    kind: FileKind
    mode: int
    owner: str = "root"
    group: str = "root"
    size: int = 0
    link_target: str = ""
    is_config: bool = False
    mtime: int = 0


@dataclass(slots=True)
class Scriptlets:
    """Maintainer scripts, kept as text and never executed by transpose.

    Names follow the install lifecycle, not any one format: Debian preinst /
    postinst / prerm / postrm, RPM %pre/%post/%preun/%postun, Arch
    pre_install/post_install/..., Alpine .pre-install/.post-install/....
    ``interpreter`` is the shebang/program the scripts expect (``/bin/sh``).
    """

    pre_install: str = ""
    post_install: str = ""
    pre_remove: str = ""
    post_remove: str = ""
    pre_upgrade: str = ""
    post_upgrade: str = ""
    interpreter: str = "/bin/sh"

    def present(self) -> dict[str, str]:
        names = (
            "pre_install",
            "post_install",
            "pre_remove",
            "post_remove",
            "pre_upgrade",
            "post_upgrade",
        )
        return {n: getattr(self, n) for n in names if getattr(self, n).strip()}


@dataclass(slots=True)
class Package:
    """A package in neutral form, plus where its files are staged on disk."""

    name: str
    version: str  # upstream version only, e.g. "1.2.3"
    release: str = "1"  # distro revision: deb "-1ubuntu2", rpm "1.fc43", arch pkgrel
    epoch: int = 0
    arch: str = "x86_64"  # canonical (see transpose.distros.canonical_arch)
    summary: str = ""
    description: str = ""
    license: str = ""
    url: str = ""
    maintainer: str = ""
    vendor: str = ""
    group: str = ""  # deb Section / rpm Group / arch groups
    relations: dict[Relation, list[Dependency]] = field(default_factory=dict)
    scripts: Scriptlets = field(default_factory=Scriptlets)
    files: list[FileEntry] = field(default_factory=list)
    payload_root: Path | None = None  # staged tree; files[i].path lives at root/path
    source_format: Format | None = None
    notes: list[str] = field(default_factory=list)  # warnings that need a human look
    info: list[str] = field(default_factory=list)  # facts worth telling that need no action

    def deps(self, rel: Relation) -> list[Dependency]:
        return self.relations.setdefault(rel, [])

    @property
    def full_version(self) -> str:
        head = f"{self.epoch}:" if self.epoch else ""
        return f"{head}{self.version}-{self.release}" if self.release else f"{head}{self.version}"

    def config_files(self) -> list[FileEntry]:
        return [f for f in self.files if f.is_config]

    def installed_size(self) -> int:
        # hard links are stored as full copies by the writers, so they count too
        return sum(f.size for f in self.files if f.kind in (FileKind.FILE, FileKind.HARDLINK))

    def note(self, message: str, *, info: bool = False) -> None:
        """Record a warning, or with ``info`` a fact that needs no action
        (the report shows it without lowering the verdict)."""
        target = self.info if info else self.notes
        if message not in target:
            target.append(message)


class TransposeError(Exception):
    """A conversion failed for a reason the user can act on."""


class UnsafePackageError(TransposeError):
    """The input tried something transpose refuses (path escape, device node ...)."""


class MissingToolError(TransposeError):
    """An optional external tool (e.g. rpmbuild) is needed but not installed."""

    def __init__(self, tool: str, hint: str) -> None:
        super().__init__(f"{tool} is not installed. {hint}")
        self.tool = tool
        self.hint = hint
