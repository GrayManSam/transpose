"""Target distro profiles, architecture naming and host detection.

All values come from ``data/distros.json`` so a new distro release is a data
change, not a code change.
"""

from __future__ import annotations

import json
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
    )


def default_for(fmt: Format) -> Distro | None:
    """A sensible target when the user names only a format (newest LTS-ish)."""
    preferred = {
        Format.DEB: "ubuntu:24.04",
        Format.RPM: "fedora:43",
        Format.ARCH: "arch:rolling",
        Format.APK: "alpine:3.21",
    }
    key = preferred.get(fmt)
    return get(key) if key else None


def canonical_arch(name: str) -> str:
    """Turn any format's architecture name into transpose's canonical one.

    ``amd64`` -> ``x86_64``, ``arm64`` -> ``aarch64``, ``all``/``any`` -> ``noarch``.
    Unknown names pass through unchanged so nothing is silently rewritten.
    """
    for canon, names in _data()["arch_names"].items():
        if name == canon or name in names.values():
            return str(canon)
    return name


def arch_for(canon: str, fmt: Format) -> str:
    """Name a canonical architecture the way a target format spells it."""
    if fmt is Format.TARBALL:
        return canon
    names = _data()["arch_names"].get(canon)
    if names is None:
        return canon
    return str(names[fmt.value])


def detect_host(os_release: Path = Path("/etc/os-release")) -> Distro | None:
    """Best-effort guess of the running distro, for the wizard's default target."""
    try:
        text = os_release.read_text("utf-8")
    except OSError:
        return None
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
    ident = fields.get("ID", "")
    version = fields.get("VERSION_ID", "")
    like = fields.get("ID_LIKE", "").split()
    nums = version.split(".")
    short = [".".join(nums[:2]), nums[0]] if version else []
    aliases = {"rocky": "rhel", "almalinux": "rhel", "centos": "rhel", "linuxmint": "mint"}
    names = [ident] + ([aliases[ident]] if ident in aliases else [])
    candidates = [f"{n}:{v}" for n in names for v in [version, *short]]
    for key in candidates:
        if key in _data()["distros"]:
            return get(key)
    codename = fields.get("UBUNTU_CODENAME", "")
    if codename:
        for key, entry in _data()["distros"].items():
            if entry.get("codename") == codename:
                return get(key)
    family_default = {
        "arch": "arch:rolling",
        "manjaro": "arch:rolling",
        "endeavouros": "arch:rolling",
        "cachyos": "arch:rolling",
        "opensuse-tumbleweed": "opensuse:tumbleweed",
    }
    for name in (ident, *like):
        if name in family_default:
            return get(family_default[name])
    return None
