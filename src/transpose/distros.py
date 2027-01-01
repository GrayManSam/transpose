"""Target distro profiles, architecture naming and host detection.

All values come from ``data/distros.json`` so a new distro release is a data
change, not a code change.
"""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

from .model import Format, TransposeError


@dataclass(frozen=True, slots=True)
class Distro:
    key: str  # "ubuntu:24.04"
    label: str
    family: str  # debian | fedora | rhel | suse | arch | alpine
    format: Format
    libc: str  # glibc | musl
    glibc: str | None  # None = rolling or musl
    mapping: str  # which dependency-name table to use
    install_local: str  # command template installing an unsigned local file: {path}


@cache
def _data() -> dict[str, Any]:
    text = resources.files("transpose").joinpath("data/distros.json").read_text("utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


def all_distros() -> list[Distro]:
    return [get(k) for k in _data()["distros"]]


def get(key: str) -> Distro:
    data = _data()
    entry = data["distros"].get(key)
    if entry is None:
        known = ", ".join(data["distros"])
        raise TransposeError(f"unknown target distro {key!r}. Known: {known}")
    fam = data["families"][entry["family"]]
    return Distro(
        key=key,
        label=entry["label"],
        family=entry["family"],
        format=Format(fam["format"]),
        libc=fam["libc"],
        glibc=entry["glibc"],
        mapping=fam["mapping"],
        install_local=fam["install_local"],
    )


def family_install(family: str) -> str:
    """The family's command template for installing an unsigned local package file."""
    fam = _data()["families"].get(family)
    if fam is None:
        raise TransposeError(f"unknown distro family {family!r}")
    return str(fam["install_local"])


def install_command(path: Path, target: Distro) -> str:
    """The exact command that installs the package file ``path`` on ``target``."""
    return target.install_local.format(path=shlex.quote(str(path.absolute())))


def default_for(fmt: Format) -> Distro | None:
    """A sensible target when the user names only a format (from data/distros.json)."""
    key = _data()["defaults"].get(fmt.value)
    return get(key) if key else None


def canonical_arch(name: str) -> str:
    """Turn any format's architecture name into transpose's canonical one.

    ``amd64`` -> ``x86_64``, ``arm64`` -> ``aarch64``, ``all``/``any`` -> ``noarch``.
    Unknown names pass through unchanged so nothing is silently rewritten.
    """
    data = _data()
    alias = data["arch_aliases"].get(name)
    if alias:
        return str(alias)
    for canon, names in data["arch_names"].items():
        if name == canon or name in names.values():
            return str(canon)
    return name


def is_known_arch(canon: str) -> bool:
    return canon in _data()["arch_names"]


def arch_for(canon: str, fmt: Format) -> str:
    """Name a canonical architecture the way a target format spells it."""
    if fmt is Format.TARBALL:
        return canon
    names = _data()["arch_names"].get(canon)
    if names is None:
        return canon
    return str(names[fmt.value])


def detect_host(
    os_release: Path = Path("/etc/os-release"),
    fallback: Path = Path("/usr/lib/os-release"),
) -> Distro | None:
    """Best-effort guess of the running distro, for the wizard's default target."""
    for candidate in (os_release, fallback):
        try:
            text = candidate.read_text("utf-8")
        except OSError:
            continue
        return _match_os_release(_parse_os_release(text))
    return None


def _parse_os_release(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        fields[k.strip()] = v
    return fields


def _match_os_release(fields: dict[str, str]) -> Distro | None:
    data = _data()
    known = data["distros"]
    aliases = data["host_aliases"]
    ident = fields.get("ID", "")
    like = fields.get("ID_LIKE", "").split()
    version = fields.get("VERSION_ID", "")
    nums = version.split(".")
    versions = [version, ".".join(nums[:2]), nums[0]] if version else []

    def by_version(names: list[str]) -> Distro | None:
        for name in names:
            for v in versions:
                if name and f"{name}:{v}" in known:
                    return get(f"{name}:{v}")
        return None

    # strongest evidence first: the distro itself, its declared base, then relatives
    found = by_version([ident, aliases.get(ident, "")])
    if found:
        return found
    platform = fields.get("PLATFORM_ID", "")  # "platform:el9" on RHEL rebuilds
    if platform.startswith("platform:el") and f"rhel:{platform[11:]}" in known:
        return get(f"rhel:{platform[11:]}")
    codename = fields.get("UBUNTU_CODENAME", "")
    if codename:
        for key, entry in known.items():
            if entry.get("codename") == codename:
                return get(key)
    found = by_version(like)
    if found:
        return found
    for name in (ident, *like):
        if name in data["family_fallbacks"]:
            return get(data["family_fallbacks"][name])
    return None
