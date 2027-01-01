"""Alpine apk v2 packages (``.apk``), read and write; output is unsigned.

An apk v2 file is gzip streams laid end to end:

1. optional signature stream: a tar with ``.SIGN.RSA.<key>.rsa.pub`` and no
   end-of-archive blocks;
2. control stream: a tar with ``.PKGINFO`` and the scripts ``.pre-install``,
   ``.post-install``, ``.pre-upgrade``, ``.post-upgrade``, ``.pre-deinstall``,
   ``.post-deinstall`` and ``.trigger``, end-of-archive blocks cut;
3. data stream: a tar of the files where each regular file and symlink is
   preceded by a pax header ``APK-TOOLS.checksum.SHA1=<hex>`` (a symlink hashes
   its target string). ``.PKGINFO``'s ``datahash`` is the sha256 of this
   compressed stream.

Sources: abuild ``abuild.in`` (``prepare_metafiles`` field list and the
``/bin/sh`` script dependency, ``create_apks`` stream assembly) and
``abuild-tar.c`` (``--hash``/``--cut``) from gitlab.alpinelinux.org/alpine/abuild;
apk-tools 2.14-stable ``package.c`` (``read_info_line`` fields, script names,
``datahash`` check, ``apk_blob_pull_dep`` operators), ``version.c`` (version
grammar) and ``database.c`` (default protected paths ``+etc @etc/init.d
!etc/apk``). apk v3 (ADB container) is detected and refused.
"""

from __future__ import annotations

import dataclasses
import gzip
import hashlib
import io
import re
import shutil
import stat
import tarfile
import tempfile
import zlib
from collections.abc import Buffer
from pathlib import Path
from typing import IO

from .. import __version__, safety, versions
from ..distros import arch_for, canonical_arch
from ..model import (
    Dependency,
    FileEntry,
    FileKind,
    Format,
    Package,
    Relation,
    Scriptlets,
    TransposeError,
    UnsafePackageError,
)
from ._tar import BoundedTarInfo, FileSlice, bytes_member, open_tar_limited
from .arch import (
    build_date,
    first_choice,
    hash_file,
    one_line,
    open_regular,
    parse_pkginfo,
    payload_members,
    shebang,
    split_full_version,
    stage_payload,
)
from .base import WriteOptions
from .deb import OBSOLETING, dpkg_phases

GZIP_MAGIC = b"\x1f\x8b"
ADB_MAGIC = b"ADB"  # apk v3 container
CHECKSUM_KEY = "APK-TOOLS.checksum.SHA1"
_CONTROL_MAX = 16 * 1024**2

# control member -> Scriptlets field (apk-tools package.c apk_script_types)
SCRIPTS = {
    ".pre-install": "pre_install",
    ".post-install": "post_install",
    ".pre-upgrade": "pre_upgrade",
    ".post-upgrade": "post_upgrade",
    ".pre-deinstall": "pre_remove",
    ".post-deinstall": "post_remove",
}

# apk-tools database.c: built-in protected paths when none are configured.
# Files under a "+" path are config (changed copies kept as .apk-new).
_PROTECTED = ("/etc/",)
_UNPROTECTED = ("/etc/apk/", "/etc/init.d/")

# ── versions and dependencies ────────────────────────────────────────────────

# apk-tools version.c token grammar: digits with dots, one optional letter,
# suffixes _alpha/_beta/_pre/_rc (older) or _cvs/_svn/_git/_hg/_p (newer), each
# with an optional number, then an optional -rN revision.
_VERSION_RE = re.compile(
    r"^[0-9]+(\.[0-9]+)*[a-z]?(_(alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*(-r[0-9]+)?$"
)
_NAME_BAD = re.compile(r"[^a-z0-9+_.@-]")
# abuild check_depver accepts these separators
_DEP_RE = re.compile(r"^(?P<name>[^<>=~]+?)(?P<op>>=|<=|>~|<~|=|<|>|~)(?P<ver>[^<>=~]+)$")
_APPROX = {"~": ">=", ">~": ">=", "<~": "<="}


def valid_version(v: str) -> bool:
    return bool(_VERSION_RE.match(v))


_MARKED = (Format.DEB, Format.RPM)


def apk_version(version: str, notes: list[str]) -> str:
    """An apk-valid version for ``version``; notes when it had to change."""
    if valid_version(version):
        return version
    # read the markers as deb (~ +) or rpm (~ ^) would, and spell them the apk way
    candidates = (versions.translate(version.lower(), f, Format.APK) for f in _MARKED)
    out = next((c for c in candidates if valid_version(c)), "")
    if not out:
        m = re.match(r"[0-9]+(\.[0-9]+)*", version.lower().removeprefix("v"))
        if m is None:
            raise TransposeError(
                f"version {version!r} has no apk equivalent (apk versions start with a digit)"
            )
        out = m.group(0)
    notes.append(f"version {version!r} is not a valid apk version; written as {out!r}")
    return out


def apk_release(release: str, notes: list[str]) -> str:
    if release.isdigit():
        return release
    m = re.match(r"[0-9]+", release)
    rel = m.group(0) if m else "0"
    notes.append(
        f"release {release!r} is not an apk revision (-rN); using r{rel}, so upgrades "
        "between rebuilds of the same version may not order correctly"
    )
    return rel


def apk_name(name: str, notes: list[str]) -> str:
    clean = _NAME_BAD.sub("-", name.lower()).lstrip("-.") or "unnamed"
    if clean != name:
        notes.append(f"package name {name!r} written as {clean!r} for apk")
    return clean


def parse_dep(text: str, notes: list[str]) -> tuple[Dependency, bool]:
    """One apk dependency -> (Dependency, is_conflict). ``!name`` is a conflict;
    the fuzzy ``~`` operators are approximated and noted."""
    conflict = text.startswith("!")
    body = text[1:] if conflict else text
    if "@" in body:
        notes.append(f"dependency {text!r}: repository tag dropped")
        body = re.sub(r"@[^<>=~]*", "", body)
    m = _DEP_RE.match(body)
    if m is None:
        return Dependency(body), conflict
    op = m["op"]
    if op in _APPROX:
        notes.append(f"dependency {text!r}: apk fuzzy match read as {_APPROX[op]} {m['ver']}")
        op = _APPROX[op]
    return Dependency(m["name"], op, m["ver"]), conflict


def _dep_version(v: str) -> str | None:
    """A version usable after an apk operator, or None."""
    _epoch, ver, rel = split_full_version(v)
    candidates = [v, f"{ver}-r{rel}" if rel.isdigit() else ver, ver]
    return next((c for c in candidates if c and valid_version(c)), None)


def negative_dep(d: Dependency, notes: list[str], *, conflict: bool = False) -> str | None:
    """A conflict or replaces: one whose bound apk cannot spell is left out, since
    dropping the bound would make it cover every version (deps/__init__.py policy)."""
    if d.op and _dep_version(d.version) is None:
        notes.append(f"{d}: {d.version!r} is not an apk version; left out, not widened")
        return None
    return format_dep(d, notes, conflict=conflict)


def format_dep(d: Dependency, notes: list[str], *, conflict: bool = False) -> str:
    bang = "!" if conflict else ""
    if not d.op:
        return f"{bang}{d.name}"
    ver = _dep_version(d.version)
    if ver is None:
        notes.append(f"{d}: {d.version!r} is not an apk version; constraint dropped")
        return f"{bang}{d.name}"
    return f"{bang}{d.name}{d.op}{ver}"


# ── gzip stream splitting ────────────────────────────────────────────────────


def _read_stream(fh: IO[bytes], limit: int) -> tuple[bytes, int]:
    """Decompress one gzip member starting at the current offset.

    Returns (decompressed bytes, offset just past the member). Input is fed in
    16 KiB pieces so a bomb can overshoot ``limit`` by at most ~16 MiB before
    it is refused (deflate expands at most about 1032:1).
    """
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = bytearray()
    while not d.eof:
        chunk = fh.read(16 * 1024)
        if not chunk:
            raise TransposeError("apk: truncated gzip stream")
        out += d.decompress(chunk)
        if len(out) > limit:
            raise UnsafePackageError(f"apk control stream inflates beyond {limit} bytes")
    end = fh.tell() - len(d.unused_data)
    fh.seek(end)
    return bytes(out), end


_CONTROL_ENTRIES = 1000  # .PKGINFO, a few scripts, triggers: far below this


def _checked_members(blob: bytes, what: str) -> list[tarfile.TarInfo]:
    """The members of an inflated control or signature tar, each checked: safe
    name, no special files, no sparse members (their logical size is not in the
    blob), and at most _CONTROL_MAX logical bytes and _CONTROL_ENTRIES entries."""
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:", tarinfo=BoundedTarInfo) as tar:
        members = tar.getmembers()
    if len(members) > _CONTROL_ENTRIES:
        raise UnsafePackageError(f"apk {what} has more than {_CONTROL_ENTRIES} entries")
    total = 0
    for m in members:
        name = safety.normalize_member(m.name)
        safety.refuse_special(name, _mode(m))
        if m.issparse():
            raise UnsafePackageError(f"apk {what}: sparse member {name}; refusing")
        total += m.size
        if total > _CONTROL_MAX:
            raise UnsafePackageError(f"apk {what} holds more than {_CONTROL_MAX} bytes")
    return members


class _Control:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.signed = False
        self.data_offset = 0


def _read_control(fh: IO[bytes]) -> _Control:
    ctl = _Control()
    blob, end = _read_stream(fh, _CONTROL_MAX)
    members = _checked_members(blob, "control")
    if members and members[0].name.startswith(".SIGN."):
        # the signature stream: only .SIGN.* files belong here (abuild-sign)
        for m in members:
            if not (m.isfile() and m.name.startswith(".SIGN.")):
                raise UnsafePackageError(f"apk signature stream holds {m.name!r}; refusing")
        ctl.signed = True
        blob, end = _read_stream(fh, _CONTROL_MAX)
        members = _checked_members(blob, "control")
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:", tarinfo=BoundedTarInfo) as tar:
        for m in members:
            if m.isfile():
                data = tar.extractfile(m)
                name = safety.normalize_member(m.name)
                ctl.files[name.lstrip("/")] = data.read() if data else b""
    ctl.data_offset = end
    return ctl


def _mode(m: tarfile.TarInfo) -> int:
    kinds = {
        tarfile.CHRTYPE: stat.S_IFCHR,
        tarfile.BLKTYPE: stat.S_IFBLK,
        tarfile.FIFOTYPE: stat.S_IFIFO,
    }
    return kinds.get(m.type, 0) | stat.S_IMODE(m.mode)


# ── reader ───────────────────────────────────────────────────────────────────


class ApkReader:
    format = Format.APK

    def sniff(self, path: Path, head: bytes) -> bool:
        if head.startswith(ADB_MAGIC):
            return True  # apk v3: claimed so read() can say it is unsupported
        if not head.startswith(GZIP_MAGIC):
            return False
        try:
            with path.open("rb") as fh:
                ctl = _read_control(fh)
        except Exception:  # gzip, tar and limit errors all mean "not an apk"
            return False
        info = ctl.files.get(".PKGINFO")
        if info is None:
            return False
        fields = parse_pkginfo(info.decode("utf-8", "replace"))
        ver = next((v for k, v in fields if k == "pkgver"), "")
        return bool(re.search(r"-r[0-9]+$", ver)) or any(k == "datahash" for k, _ in fields)

    def read(self, path: Path, staging: Path) -> Package:
        notes: list[str] = []
        with path.open("rb") as fh:
            if fh.read(3) == ADB_MAGIC:
                raise TransposeError(f"{path.name}: apk v3 (ADB) packages are not supported yet")
            fh.seek(0)
            ctl = _read_control(fh)
            if ctl.data_offset >= path.stat().st_size:
                raise TransposeError(f"{path.name}: no data stream after the control stream")
            if ".PKGINFO" not in ctl.files:
                raise TransposeError(f"{path.name}: no .PKGINFO; not an apk v2 package")
            fields = parse_pkginfo(ctl.files[".PKGINFO"].decode("utf-8", "replace"))
            _check_datahash(fh, ctl.data_offset, fields, notes)
            size = path.stat().st_size - ctl.data_offset
            with (
                io.BufferedReader(FileSlice(fh, ctl.data_offset, size)) as data,
                open_tar_limited(data) as tar,
            ):
                files = stage_payload(tar, staging)
                _check_checksums(tar.getmembers(), staging)
        pkg = _from_pkginfo(fields, notes)
        pkg.scripts = _scripts(ctl, fields, notes)
        pkg.files = _mark_config(files, notes)
        pkg.payload_root = staging
        pkg.source_format = Format.APK
        for n in notes:
            pkg.note(n)
        if ctl.signed:
            pkg.note("apk signature not verified and not carried over (output unsigned)", info=True)
        return pkg


def _check_datahash(
    fh: IO[bytes], offset: int, fields: list[tuple[str, str]], notes: list[str]
) -> None:
    expected = next((v for k, v in fields if k == "datahash"), "")
    if not expected:
        notes.append("package has no datahash; data stream not verified")
        return
    fh.seek(offset)
    h = hashlib.sha256()
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
    if h.hexdigest() != expected.lower():
        raise UnsafePackageError("apk data stream does not match .PKGINFO datahash")


def _sha1(data: bytes) -> str:
    """apk v2's per-file checksum is SHA1 (abuild-tar --hash); integrity, not security:
    the sha256 datahash covers the whole data stream."""
    return hashlib.sha1(data, usedforsecurity=False).hexdigest()


def _check_checksums(members: list[tarfile.TarInfo], root: Path) -> None:
    # Staging lets the last member for a path win, so only that header
    # describes what is on disk; an earlier one is stale and is not checked.
    last = {safety.normalize_member(m.name): m for m in members}
    for ipath, m in last.items():
        want = m.pax_headers.get(CHECKSUM_KEY)
        if not want:
            continue
        if m.issym():
            got = _sha1(m.linkname.encode("utf-8", "surrogateescape"))
        elif m.isfile():
            got = hash_file(safety.staged_path(root, ipath), "sha1")
        else:
            continue
        if got != want.lower():
            raise UnsafePackageError(f"{m.name}: content does not match its apk SHA1 checksum")


def _from_pkginfo(fields: list[tuple[str, str]], notes: list[str]) -> Package:
    single: dict[str, str] = {}
    multi: dict[str, list[str]] = {}
    for k, v in fields:
        single.setdefault(k, v)
        multi.setdefault(k, []).append(v)
    if "pkgname" not in single or "pkgver" not in single:
        raise TransposeError(".PKGINFO lacks pkgname or pkgver")
    full = single["pkgver"]
    m = re.match(r"^(?P<ver>.+?)(?:-r(?P<rel>[0-9]+))?$", full)
    version, release = (m["ver"], m["rel"] or "0") if m else (full, "0")
    rels: dict[Relation, list[Dependency]] = {}
    for text in " ".join(multi.get("depend", [])).split():
        dep, conflict = parse_dep(text, notes)
        rels.setdefault(Relation.CONFLICTS if conflict else Relation.DEPENDS, []).append(dep)
    for key, rel in (("provides", Relation.PROVIDES), ("replaces", Relation.REPLACES)):
        for text in " ".join(multi.get(key, [])).split():
            rels.setdefault(rel, []).append(parse_dep(text, notes)[0])
    if "install_if" in multi:
        notes.append(f"install_if ({' '.join(multi['install_if'])}) has no equivalent; dropped")
    known = {
        "pkgname", "pkgver", "pkgdesc", "url", "builddate", "packager", "size", "arch",
        "origin", "commit", "maintainer", "license", "depend", "provides", "replaces",
        "datahash", "triggers", "install_if", "provider_priority", "replaces_priority",
    }  # fmt: skip
    for k in sorted(set(multi) - known):
        notes.append(f".PKGINFO field {k!r} has no equivalent; dropped")
    return Package(
        name=single["pkgname"],
        version=version,
        release=release,
        arch=canonical_arch(single.get("arch", "noarch")),
        summary=single.get("pkgdesc", ""),
        license=single.get("license", ""),
        url=single.get("url", ""),
        maintainer=single.get("maintainer", single.get("packager", "")),
        relations=rels,
    )


def _scripts(ctl: _Control, fields: list[tuple[str, str]], notes: list[str]) -> Scriptlets:
    s = Scriptlets()
    interp = ""
    for member, attr in SCRIPTS.items():
        if member in ctl.files:
            body = ctl.files[member].decode("utf-8", "surrogateescape")
            setattr(s, attr, body)
            interp = interp or shebang(body).split(" ")[0]
    s.interpreter = interp or "/bin/sh"
    if ".trigger" in ctl.files:
        paths = " ".join(v for k, v in fields if k == "triggers")
        notes.append(
            f".trigger script (runs when files change under {paths or 'unknown paths'}) "
            "has no equivalent in other formats; dropped"
        )
    for name in sorted(set(ctl.files) - set(SCRIPTS) - {".PKGINFO", ".trigger"}):
        notes.append(f"control file {name} is not understood; dropped")
    return s


def _is_protected(path: str) -> bool:
    return path.startswith(_PROTECTED) and not path.startswith(_UNPROTECTED)


def _mark_config(files: list[FileEntry], notes: list[str]) -> list[FileEntry]:
    out: list[FileEntry] = []
    marked = False
    for f in files:
        if f.kind is FileKind.FILE and _is_protected(f.path):
            f = dataclasses.replace(f, is_config=True)
            marked = True
        out.append(f)
    if marked:
        notes.append(
            "apk protects files under /etc by default (apk-tools protected paths); "
            "they are marked as config files"
        )
    return out


# ── writer ───────────────────────────────────────────────────────────────────


_CHUNK = 1 << 20


def _gzip(data: bytes) -> bytes:
    """``gzip -n -9`` as abuild runs it: no name, mtime 0."""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9, mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def _gzip_stream(src: IO[bytes], dst: IO[bytes]) -> str:
    """Gzip ``src`` into ``dst`` in chunks like ``_gzip``; return the sha256 of
    the compressed bytes (the datahash)."""

    class _Hashing(io.RawIOBase):
        def __init__(self) -> None:
            self.h = hashlib.sha256()

        def writable(self) -> bool:
            return True

        def write(self, b: Buffer) -> int:
            view = memoryview(b)
            self.h.update(view)
            dst.write(view)
            return view.nbytes

    sink = _Hashing()
    with gzip.GzipFile(fileobj=sink, mode="wb", compresslevel=9, mtime=0) as gz:
        for chunk in iter(lambda: src.read(_CHUNK), b""):
            gz.write(chunk)
    return sink.h.hexdigest()


class ApkWriter:
    format = Format.APK

    def _version(self, pkg: Package, notes: list[str]) -> str:
        return f"{apk_version(pkg.version, notes)}-r{apk_release(pkg.release or '0', notes)}"

    def file_name(self, pkg: Package, opts: WriteOptions) -> str:
        notes: list[str] = []
        return f"{apk_name(pkg.name, notes)}-{self._version(pkg, notes)}.apk"

    def preview(self, pkg: Package, opts: WriteOptions) -> list[str]:
        notes: list[str] = []
        scripts = _control_scripts(pkg, opts, notes)
        _pkginfo(pkg, self._version(pkg, notes), 0, 0, scripts, notes)
        return notes

    def write(self, pkg: Package, opts: WriteOptions) -> Path:
        if pkg.payload_root is None:
            raise TransposeError("package has no staged payload")
        notes: list[str] = []
        if opts.compression not in ("auto", "gzip"):
            notes.append(f"apk v2 is always gzip; compression {opts.compression!r} ignored")
        when = build_date()
        opts.out_dir.mkdir(parents=True, exist_ok=True)
        out = opts.out_dir / self.file_name(pkg, opts)
        with tempfile.TemporaryFile() as data_gz:
            datahash, size = _data_stream(pkg, when, data_gz)
            scripts = _control_scripts(pkg, opts, notes)
            pkginfo = _pkginfo(pkg, self._version(pkg, notes), size, when, scripts, notes)
            pkginfo += f"datahash = {datahash}\n"
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                bytes_member(tar, ".PKGINFO", pkginfo.encode("utf-8"), 0o644, when)
                for name, body in scripts.items():
                    bytes_member(tar, name, body.encode("utf-8", "surrogateescape"), 0o755, when)
                end = raw.tell()  # before close() appends the end-of-archive blocks
            control_gz = _gzip(raw.getvalue()[:end])  # abuild-tar --cut
            tmp = out.with_name(out.name + ".part")
            with tmp.open("wb") as fh:
                fh.write(control_gz)
                data_gz.seek(0)
                shutil.copyfileobj(data_gz, fh, _CHUNK)
        tmp.replace(out)
        for n in notes:
            pkg.note(n)
        return out


def _data_stream(pkg: Package, when: int, out: IO[bytes]) -> tuple[str, int]:
    """Write data.tar.gz with abuild-tar's per-member SHA1 pax headers to ``out``;
    return its sha256 (datahash) and the installed size. The tar is spooled to a
    temporary file and files are hashed in chunks, so memory stays flat however
    large the payload is."""
    size = 0
    with tempfile.TemporaryFile() as spool:
        with tarfile.open(fileobj=spool, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for m, src in payload_members(pkg, when):
                if m.issym():
                    digest = _sha1(m.linkname.encode("utf-8", "surrogateescape"))
                    m.pax_headers = {CHECKSUM_KEY: digest}
                    tar.addfile(m)
                elif src is not None:
                    m.pax_headers = {CHECKSUM_KEY: hash_file(src, "sha1")}
                    size += m.size
                    with open_regular(src) as fh:
                        tar.addfile(m, fh)
                else:
                    tar.addfile(m)
        spool.seek(0)
        datahash = _gzip_stream(spool, out)
    # abuild never writes size 0: apk-tools misbehaves on it (abuild.in prepare_metafiles)
    return datahash, max(size, 1)


def _control_scripts(pkg: Package, opts: WriteOptions, notes: list[str]) -> dict[str, str]:
    s = pkg.scripts
    if not s.present():
        return {}
    if not opts.keep_scripts:
        notes.append("maintainer scripts were not carried over (keep_scripts is off)")
        return {}
    source = pkg.source_format
    if source is Format.DEB:
        s, source = dpkg_phases(s, notes), None
    bodies = {name: getattr(s, attr) for name, attr in SCRIPTS.items() if getattr(s, attr).strip()}
    if not bodies:
        return {}
    interp = s.interpreter or "/bin/sh"
    if not interp.startswith("/"):
        notes.append(f"maintainer scripts need interpreter {interp!r}; dropped")
        return {}
    if source in (Format.DEB, Format.RPM) and not (
        ".pre-upgrade" in bodies or ".post-upgrade" in bodies
    ):
        for inst, upg in ((".pre-install", ".pre-upgrade"), (".post-install", ".post-upgrade")):
            if inst in bodies:
                bodies[upg] = bodies[inst]
                notes.append(
                    f"{source.value} runs its {SCRIPTS[inst]} script on upgrades too; "
                    f"written as both {inst} and {upg}"
                )
        if ".pre-deinstall" in bodies or ".post-deinstall" in bodies:
            notes.append(
                "deinstall scripts run only on removal under apk, not when an upgrade "
                f"replaces the old version as {source.value} does"
            )
    if source is not None and source is not Format.APK:
        notes.append(
            "scripts now run under apk, which passes the new version (and on upgrade the "
            "old one) as $1/$2; review any use of $1/$2"
        )
    out: dict[str, str] = {}
    for name, body in bodies.items():
        text = body if body.startswith("#!") else f"#!{interp}\n{body}"
        prog = shebang(text).split(" ")[0]
        if prog not in ("/bin/sh", "/bin/busybox"):
            notes.append(f"{name} needs {prog}, which Alpine does not install by default")
        out[name] = text
    return out


def _pkginfo(
    pkg: Package,
    pkgver: str,
    size: int,
    when: int,
    scripts: dict[str, str],
    notes: list[str],
) -> str:
    name = apk_name(pkg.name, notes)
    rel = pkg.relations
    if pkg.epoch:
        notes.append(f"epoch {pkg.epoch} dropped: apk versions have no epoch")
    lines = [
        f"# Generated by transpose {__version__}",
        f"pkgname = {name}",
        f"pkgver = {pkgver}",
        f"pkgdesc = {one_line(pkg.summary or pkg.description.split(chr(10), 1)[0])}",
        f"url = {pkg.url}",
        f"builddate = {when}",
        f"size = {size}",
        f"arch = {arch_for(pkg.arch, Format.APK)}",
        f"origin = {name}",
    ]
    if pkg.maintainer:
        lines.append(f"maintainer = {pkg.maintainer}")
    if pkg.license:
        lines.append(f"license = {pkg.license}")
    else:
        notes.append("no license recorded; .PKGINFO has no license line")
    replaces = first_choice(rel.get(Relation.REPLACES, []), "replaces", notes)
    lines += [f"replaces = {t}" for d in replaces if (t := negative_dep(d, notes))]
    needs = first_choice(rel.get(Relation.DEPENDS, []), "depend", notes)
    depends = [format_dep(d, notes) for d in needs]
    conflicts = first_choice(rel.get(Relation.CONFLICTS, []), "depend", notes)
    breaks = first_choice(rel.get(Relation.BREAKS, []), "depend", notes)
    if breaks:
        notes.append("Breaks has no apk equivalent; written as a conflict (!name)")
    # rpm Obsoletes / pacman replaces remove the old package; apk's replaces only
    # lets files be taken over, so a conflict does the removing
    if pkg.source_format in OBSOLETING:
        named = {d.name for d in conflicts + breaks}
        breaks = [*breaks, *(d for d in replaces if d.name not in named)]
    depends += [t for d in conflicts + breaks if (t := negative_dep(d, notes, conflict=True))]
    # abuild adds /bin/sh when a script starts with #!/bin/sh and nothing provides it yet
    sh_script = any(shebang(t).split(" ")[0] == "/bin/sh" for t in scripts.values())
    if sh_script and not {d.name for d in needs} & {"/bin/sh", "busybox"}:
        depends.append("/bin/sh")
    lines += [f"depend = {d}" for d in depends]
    for rtype in (Relation.RECOMMENDS, Relation.SUGGESTS):
        weak = rel.get(rtype, [])
        if weak:
            names = ", ".join(str(d) for d in weak)
            notes.append(f"apk has no {rtype.value}; dropped: {names}")
    for d in first_choice(rel.get(Relation.PROVIDES, []), "provides", notes):
        if d.op not in ("", "="):
            notes.append(f"provides {d} needs '=' or no version under apk; version dropped")
            d = Dependency(d.name)
        lines.append(f"provides = {format_dep(d, notes)}")
    outside = [f.path for f in pkg.files if f.is_config and not _is_protected(f.path)]
    if outside:
        notes.append(
            "apk only protects config files under /etc; these will be overwritten on "
            "upgrade: " + ", ".join(outside)
        )
    return "\n".join(lines) + "\n"


READER = ApkReader()
WRITER = ApkWriter()
