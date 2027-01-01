"""Regenerate src/transpose/deps/data/sonames.json from real repository indexes.

    python scripts/gen_deps_tables.py CACHE_DIR WANTED.txt > src/transpose/deps/data/sonames.json

CACHE_DIR holds the downloaded indexes named as in SOURCES below (the script
never downloads: fetch them with curl first, into a directory of their own).
WANTED.txt lists sonames (``libz.so.1``) and commands (``cmd:python3``, found in
any of /bin, /sbin, /usr/bin, /usr/sbin), one per line, ``#`` comments allowed.
Nothing is guessed: a name appears in the output only if the index says that
package ships that soname or command. Sonames packaged in fewer than
MIN_FAMILIES families are left out (they are app-private, not shared), except
those written with a leading ``+``: system libraries whose older ABI is packaged
only by older releases (OpenSSL 1.1), kept when MIN_FAMILIES_OLD families ship them.

The indexes are untrusted data; they are only parsed (gzip/zstd, tar, XML,
text), never executed.
"""

from __future__ import annotations

import gzip
import io
import json
import sys
import tarfile
import xml.etree.ElementTree as ET  # noqa: S405  (trusted-enough mirror metadata, no DTDs)
from collections.abc import Iterator
from pathlib import Path

try:
    from compression import zstd  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    zstd = None

RETRIEVED = "2027-01-01"
DEB_LIBDIRS = ("lib/x86_64-linux-gnu", "usr/lib/x86_64-linux-gnu", "lib64", "lib", "usr/lib")

# distro key -> (kind, [file names in CACHE_DIR], [urls]). rpm urls are repo roots:
# the primary metadata is the <data type="primary"> entry of repodata/repomd.xml.
# RHEL columns come from AlmaLinux, a binary-compatible RHEL rebuild.
_ALMA = "https://repo.almalinux.org/almalinux/{v}/{repo}/x86_64/os/"
SOURCES: dict[str, tuple[str, list[str], list[str]]] = {
    "debian:11": ("deb", ["debian-11.gz"], [
        "https://deb.debian.org/debian/dists/bullseye/main/Contents-amd64.gz",
    ]),
    "debian:12": ("deb", ["debian-12.gz"], [
        "https://deb.debian.org/debian/dists/bookworm/main/Contents-amd64.gz",
    ]),
    "debian:13": ("deb", ["debian-13.gz"], [
        "https://deb.debian.org/debian/dists/trixie/main/Contents-amd64.gz",
    ]),
    "ubuntu:20.04": ("deb", ["ubuntu-20.04.gz"], [
        "http://archive.ubuntu.com/ubuntu/dists/focal/Contents-amd64.gz",
    ]),
    "ubuntu:22.04": ("deb", ["ubuntu-22.04.gz"], [
        "http://archive.ubuntu.com/ubuntu/dists/jammy/Contents-amd64.gz",
    ]),
    "ubuntu:24.04": ("deb", ["ubuntu-24.04.gz"], [
        "http://archive.ubuntu.com/ubuntu/dists/noble/Contents-amd64.gz",
    ]),
    "fedora:41": ("rpm", ["fedora-41.primary.xml.gz"], [
        "https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/41/Everything/x86_64/os/",
    ]),
    "fedora:42": ("rpm", ["fedora-42.primary.xml.zst"], [
        "https://archives.fedoraproject.org/pub/archive/fedora/linux/releases/42/Everything/x86_64/os/",
    ]),
    "fedora:43": ("rpm", ["fedora-43.primary.xml.zst"], [
        "https://dl.fedoraproject.org/pub/fedora/linux/releases/43/Everything/x86_64/os/",
    ]),
    **{
        f"rhel:{v}": (
            "rpm",
            [f"rhel-{v}-baseos.primary.xml.gz", f"rhel-{v}-appstream.primary.xml.gz"],
            [_ALMA.format(v=v, repo="BaseOS"), _ALMA.format(v=v, repo="AppStream")],
        )
        for v in (8, 9, 10)
    },
    "opensuse:tumbleweed": ("rpm", ["suse-tw.primary.xml.zst"], [
        "https://download.opensuse.org/tumbleweed/repo/oss/",
    ]),
    "arch:rolling": ("arch", ["arch-core.files.tar.gz", "arch-extra.files.tar.gz"], [
        "https://geo.mirror.pkgbuild.com/core/os/x86_64/core.files.tar.gz",
        "https://geo.mirror.pkgbuild.com/extra/os/x86_64/extra.files.tar.gz",
    ]),
    **{
        f"alpine:{v}": (
            "apk",
            [f"alpine-{v}-main.tar.gz", f"alpine-{v}-community.tar.gz"],
            [
                f"https://dl-cdn.alpinelinux.org/alpine/v{v}/{repo}/x86_64/APKINDEX.tar.gz"
                for repo in ("main", "community")
            ],
        )
        for v in ("3.20", "3.21")
    },
}  # fmt: skip
# The column a family falls back to; other distros of the family store only differences.
REFERENCE = {
    "debian": "debian:12",
    "fedora": "fedora:43",
    "suse": "opensuse:tumbleweed",
    "arch": "arch:rolling",
    "alpine": "alpine:3.21",
}
FAMILY_OF = {
    "debian": "debian",
    "ubuntu": "debian",
    "fedora": "fedora",
    "rhel": "fedora",
    "opensuse": "suse",
    "arch": "arch",
    "alpine": "alpine",
}
MAX_ALTERNATIVES = 3
MIN_FAMILIES = 3
MIN_FAMILIES_OLD = 2
BIN_DIRS = ("usr/bin", "bin", "usr/sbin", "sbin")

Found = dict[str, set[str]]  # wanted key -> packages shipping it


def _open(path: Path) -> io.BufferedIOBase:
    raw = path.read_bytes()
    if path.name.endswith(".zst"):
        if zstd is None:
            raise SystemExit("zstd index needs Python 3.14+ (compression.zstd)")
        return io.BytesIO(zstd.decompress(raw))
    if path.name.endswith(".gz"):
        return io.BytesIO(gzip.decompress(raw))
    return io.BytesIO(raw)


def _cmd_paths(cmds: set[str]) -> dict[str, str]:
    """``cmd:sh`` -> {"usr/bin/sh": "cmd:sh", "bin/sh": "cmd:sh", ...}."""
    return {f"{d}/{c[4:]}": c for c in cmds for d in BIN_DIRS}


def scan_deb(path: Path, sonames: set[str], cmds: set[str]) -> Found:
    found: Found = {}
    rank: dict[tuple[str, str], int] = {}
    by_name = _cmd_paths(cmds)
    for raw in _open(path):
        line = raw.decode("utf-8", "replace").rstrip("\n")
        if not line or line.startswith("FILE "):
            continue
        name, _, pkgs = line.rpartition(" ")
        name = name.strip()
        base = name.rsplit("/", 1)[-1]
        key, prio = "", 0
        libdir = name.rsplit("/", 1)[0] if "/" in name else ""
        if base in sonames and libdir in DEB_LIBDIRS:
            key, prio = base, 0 if "-linux-gnu" in libdir else 1
        elif name in by_name:
            key = by_name[name]
        if not key:
            continue
        for pkg in pkgs.split(","):
            pname = pkg.rsplit("/", 1)[-1]
            rank[(key, pname)] = min(prio, rank.get((key, pname), prio))
            found.setdefault(key, set()).add(pname)
    # Prefer the multiarch directory when a soname shows up in several places.
    for key, names in found.items():
        best = min(rank[(key, p)] for p in names)
        found[key] = {p for p in names if rank[(key, p)] == best}
    return found


def scan_rpm(path: Path, sonames: set[str], cmds: set[str]) -> Found:
    found: Found = {}
    paths = {"/" + k: v for k, v in _cmd_paths(cmds).items()}
    ns = "{http://linux.duke.edu/metadata/common}"
    rpmns = "{http://linux.duke.edu/metadata/rpm}"
    want = {f"{s}()(64bit)": s for s in sonames}
    for _ev, el in ET.iterparse(_open(path)):  # noqa: S314
        if el.tag != f"{ns}package":
            continue
        name = el.findtext(f"{ns}name") or ""
        arch = el.findtext(f"{ns}arch") or ""
        if arch in ("x86_64", "noarch") and name:
            fmt = el.find(f"{ns}format")
            if fmt is not None:
                for entry in fmt.iterfind(f"{rpmns}provides/{rpmns}entry"):
                    prov = entry.get("name", "")
                    if prov in want:
                        found.setdefault(want[prov], set()).add(name)
                    elif prov in paths:
                        found.setdefault(paths[prov], set()).add(name)
                for f in fmt.iterfind(f"{ns}file"):
                    text = f.text or ""
                    if text in paths:
                        found.setdefault(paths[text], set()).add(name)
        el.clear()
    return found


def scan_arch(path: Path, sonames: set[str], cmds: set[str]) -> Found:
    found: Found = {}
    paths = _cmd_paths(cmds)
    names: dict[str, str] = {}
    files: dict[str, list[str]] = {}
    with tarfile.open(fileobj=_open(path), mode="r:") as tar:
        for m in tar:
            if not m.isfile():
                continue
            top, _, leaf = m.name.partition("/")
            data = tar.extractfile(m)
            if data is None:
                continue
            text = data.read().decode("utf-8", "replace")
            if leaf == "desc":
                lines = text.splitlines()
                names[top] = lines[lines.index("%NAME%") + 1]
            elif leaf == "files":
                files[top] = text.splitlines()
    for top, lines in files.items():
        for line in lines:
            if line.startswith("usr/lib/") and line[8:] in sonames:
                found.setdefault(line[8:], set()).add(names[top])
            elif line in paths:
                found.setdefault(paths[line], set()).add(names[top])
    return found


def scan_apk(path: Path, sonames: set[str], cmds: set[str]) -> Found:
    found: Found = {}
    with tarfile.open(fileobj=_open(path), mode="r:") as tar:
        member = tar.extractfile("APKINDEX")
        if member is None:
            raise SystemExit(f"{path}: no APKINDEX member")
        text = member.read().decode("utf-8", "replace")
    for record in text.split("\n\n"):
        fields = [ln.split(":", 1) for ln in record.splitlines() if ":" in ln]
        pkg = next((v for k, v in fields if k == "P"), "")
        for k, v in fields:
            if k != "p":
                continue
            for prov in v.split():
                kind, _, rest = prov.partition(":")
                item = rest.split("=", 1)[0]
                if kind == "so" and item in sonames:
                    found.setdefault(item, set()).add(pkg)
                elif kind == "cmd" and f"cmd:{item}" in cmds:
                    found.setdefault(f"cmd:{item}", set()).add(pkg)
    return found


SCANNERS = {"deb": scan_deb, "rpm": scan_rpm, "arch": scan_arch, "apk": scan_apk}


# Variants that ship a soname but are not what a user should get by default
# (development/bootstrap builds, minimal or compat flavours, old-GCC runtimes,
# vendor GL shims, Ubuntu's container "systemctl" replacement, dropbear's ssh).
# Dropped from a cell when a mainstream candidate exists.
DEMOTE = (
    "devel", "-dev", "stage1", "mini", "compat", "nvidia", "-gles", "legacy", "-gcc",
    "primus", "shim", "elogind", "oss4", "libudev-zero", "single", "uutils", "amber", "-lts",
    "dropbear",
)  # fmt: skip
DEMOTE_EXACT = ("systemctl",)
# The default /bin/sh provider where several packages ship it: openSUSE uses bash as
# /bin/sh (package bash-sh); Alpine's default /bin/sh is busybox (busybox-binsh).
# Fedora 40 made wget2 the provider of /usr/bin/wget (Fedora 40 change "Wget2asWget").
# Alpine's openssh-client metapackage pulls openssh-client-default for /usr/bin/ssh.
PREFER = {
    ("cmd:sh", "opensuse"): "bash-sh",
    ("cmd:sh", "alpine"): "busybox-binsh",
    ("cmd:wget", "fedora"): "wget2-wget",
    ("cmd:ssh", "alpine"): "openssh-client-default",
}


def _stem(item: str) -> str:
    """``libgtk-3.so.0`` -> ``gtk3``; ``cmd:sh`` -> ``sh`` (for name similarity)."""
    base = item.removeprefix("cmd:").split(".so")[0].removeprefix("lib")
    return "".join(ch for ch in base.lower() if ch.isalnum())


def _choice(item: str, key: str, pkgs: set[str]) -> list[str]:
    main = {p for p in pkgs if not any(m in p for m in DEMOTE) and p not in DEMOTE_EXACT} or pkgs
    stem = _stem(item)

    def rank(p: str) -> tuple[int, int, int, str]:
        preferred = PREFER.get((item, key)) or PREFER.get((item, key.split(":")[0]))
        norm = "".join(ch for ch in p.lower() if ch.isalnum())
        return (p != preferred, stem not in norm, len(p), p)

    return sorted(main, key=rank)[:MAX_ALTERNATIVES]


def _wanted(path: Path) -> Iterator[str]:
    """Wanted items; a leading ``+`` stays on the item (see the module docstring)."""
    for line in path.read_text("utf-8").splitlines():
        item = line.split("#", 1)[0].strip()
        if item:
            yield item


def main(cache: Path, wanted_file: Path) -> None:
    raw = list(dict.fromkeys(_wanted(wanted_file)))
    old_abi = {w[1:] for w in raw if w.startswith("+")}
    wanted = list(dict.fromkeys(w.removeprefix("+") for w in raw))
    cmds = {w for w in wanted if w.startswith("cmd:")}
    sonames = set(wanted) - cmds
    columns: dict[str, Found] = {}
    for key, (kind, files, _urls) in SOURCES.items():
        merged: Found = {}
        for name in files:
            for item, pkgs in SCANNERS[kind](cache / name, sonames, cmds).items():
                merged.setdefault(item, set()).update(pkgs)
        columns[key] = merged
        print(f"{key}: {len(merged)} of {len(wanted)} found", file=sys.stderr)

    def families(item: str) -> int:
        return len({FAMILY_OF[k.split(":")[0]] for k, col in columns.items() if item in col})

    def enough(s: str) -> bool:
        return families(s) >= (MIN_FAMILIES_OLD if s in old_abi else MIN_FAMILIES)

    shared = [s for s in wanted if s in sonames and enough(s)]
    print(f"kept {len(shared)} of {len(sonames)} sonames", file=sys.stderr)

    def row(item: str) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for family, ref in REFERENCE.items():
            ref_val = _choice(item, ref, columns[ref].get(item, set()))
            if ref_val:
                out[family] = ref_val
            for key in SOURCES:
                if FAMILY_OF[key.split(":")[0]] != family or key == ref:
                    continue
                val = _choice(item, key, columns[key].get(item, set()))
                if val != ref_val:
                    out[key] = val  # [] = not packaged on that release
        return out

    doc = {
        "_source": (
            "Generated by scripts/gen_deps_tables.py from the repository indexes listed in"
            f" 'sources' (x86_64, retrieved {RETRIEVED}). A name appears only where that index"
            " ships the soname (Debian/Ubuntu Contents in the multiarch lib dir, rpm"
            " 'Provides: SONAME()(64bit)', Arch /usr/lib/SONAME in the .files db, Alpine"
            " 'p: so:SONAME') or the command in a bin dir (rpm/Arch/Debian file lists, Alpine"
            " 'p: cmd:NAME'). Sonames are ranked by how many ELF files need them on a Fedora 43"
            " host, plus common ones it lacks, and kept when packaged in 3+ families (2+ for"
            " system libraries whose older ABI only older releases package, e.g. OpenSSL 1.1)."
            " Values are lists: first is preferred, the rest are alternatives; [] means not"
            " packaged on that release. Family keys hold the reference release in 'reference';"
            " release keys hold only differences from it."
        ),
        "sources": {k: " + ".join(v[2]) for k, v in SOURCES.items()},
        "reference": REFERENCE,
        "sonames": {s: row(s) for s in shared},
        "commands": {c: row(c) for c in wanted if c in cmds},
    }
    # One row per line: easy to review and to diff when an index changes.
    out = ["{"]
    for i, (k, v) in enumerate(doc.items()):
        comma = "," if i < len(doc) - 1 else ""
        if isinstance(v, dict) and k in ("sonames", "commands", "sources"):
            rows = [f"  {json.dumps(rk)}: {json.dumps(rv)}" for rk, rv in v.items()]
            out.append(f"  {json.dumps(k)}: {{\n" + ",\n".join(rows) + f"\n  }}{comma}")
        else:
            out.append(f"  {json.dumps(k)}: {json.dumps(v)}{comma}")
    out.append("}")
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(Path(sys.argv[1]), Path(sys.argv[2]))
