"""apk v2 reader/writer: abuild-recipe fixture, stream layout, checksums, round trips,
hostile input. apk-tools and abuild are not installed here, so the checks follow the
written format (abuild.in, abuild-tar.c, apk-tools package.c) plus bsdtar listings."""

from __future__ import annotations

import gzip
import hashlib
import io
import shutil
import subprocess
import tarfile
import zlib
from dataclasses import replace
from pathlib import Path

import pytest

from transpose.formats import WriteOptions, detect
from transpose.formats import apk as apk_mod
from transpose.formats.apk import (
    CHECKSUM_KEY,
    READER,
    WRITER,
    _pkginfo,
    apk_release,
    apk_version,
    format_dep,
    negative_dep,
    parse_dep,
    valid_version,
)
from transpose.formats.arch import READER as ARCH_READER
from transpose.formats.arch import WRITER as ARCH_WRITER
from transpose.model import (
    Dependency,
    FileEntry,
    FileKind,
    Format,
    Package,
    Relation,
    TransposeError,
    UnsafePackageError,
)

FIXTURE = Path(__file__).parent / "fixtures" / "apk" / "hello-fixture-2.10_rc1-r3.apk"
BSDTAR = shutil.which("bsdtar")
needs_bsdtar = pytest.mark.skipif(BSDTAR is None, reason="bsdtar is not installed")


def _streams(blob: bytes) -> list[tuple[int, int, bytes]]:
    """(start, end, inflated) for each gzip member laid end to end."""
    out = []
    pos = 0
    while pos < len(blob):
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        data = d.decompress(blob[pos:])
        end = len(blob) - len(d.unused_data)
        out.append((pos, end, data))
        pos = end
    return out


def _tar(data: bytes) -> list[tuple[tarfile.TarInfo, bytes | None]]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        out = []
        for m in tar.getmembers():
            f = tar.extractfile(m) if m.isfile() else None
            out.append((m, f.read() if f else None))
        return out


def _sha1_text(text: str) -> str:
    return hashlib.sha1(text.encode(), usedforsecurity=False).hexdigest()


def _pkginfo_lines(path: Path) -> list[str]:
    control = _streams(path.read_bytes())[0][2]
    body = dict((m.name, d) for m, d in _tar(control))[".PKGINFO"]
    assert body is not None
    return body.decode().splitlines()


# ── reading the abuild-recipe fixture ───────────────────────────────────────


def test_reads_fixture(tmp_path: Path) -> None:
    assert detect(FIXTURE) is Format.APK
    pkg = READER.read(FIXTURE, tmp_path / "stage" / "root")
    assert (pkg.name, pkg.version, pkg.release, pkg.epoch) == ("hello-fixture", "2.10_rc1", "3", 0)
    assert pkg.arch == "x86_64"
    assert pkg.source_format is Format.APK
    assert pkg.summary == "Say hello (fixture)"
    assert pkg.maintainer == "Fixture Maker <fixtures@example.org>"
    assert pkg.license == "MIT AND GPL-2.0-or-later"
    rel = {r: [str(d) for d in ds] for r, ds in pkg.relations.items()}
    assert rel == {
        Relation.DEPENDS: ["so:libc.musl-x86_64.so.1", "busybox >= 1.36", "hello-data >= 2.10"],
        Relation.CONFLICTS: ["hello-legacy"],
        Relation.PROVIDES: ["cmd:hello = 2.10_rc1-r3", "greeter = 2.10"],
        Relation.REPLACES: ["hello-old"],
    }
    assert pkg.scripts.post_install == '#!/bin/sh\necho "installed $1"\n'
    assert pkg.scripts.post_remove == "#!/bin/sh\nrm -rf /var/lib/hello\nexit 0\n"
    assert pkg.scripts.interpreter == "/bin/sh"
    assert [f.path for f in pkg.config_files()] == ["/etc/hello/hello.conf"]
    by_path = {f.path: f for f in pkg.files}
    assert by_path["/usr/bin/hi"].kind is FileKind.SYMLINK
    assert by_path["/var/lib/hello"].mode == 0o750
    assert pkg.payload_root is not None
    assert (pkg.payload_root / "usr/share/doc/hello/read me.txt").is_file()
    notes = " ".join(pkg.notes)
    assert "fuzzy" in notes
    assert ".trigger" in notes and "/usr/share/hello/plugins" in notes
    assert "protects files under /etc" in notes


def test_arch_is_not_sniffed_as_apk() -> None:
    arch = Path(__file__).parent / "fixtures" / "arch" / "hello-fixture-2.10-3-x86_64.pkg.tar.zst"
    assert not READER.sniff(arch, arch.read_bytes()[:4096])
    assert not ARCH_READER.sniff(FIXTURE, FIXTURE.read_bytes()[:4096])


# ── writing ─────────────────────────────────────────────────────────────────


def test_write_stream_layout(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    assert out.name == "hello-1.2.3-r1.apk"
    assert detect(out) is Format.APK
    blob = out.read_bytes()
    streams = _streams(blob)
    assert len(streams) == 2  # control + data, no signature
    control, data = streams[0][2], streams[1][2]
    # control: abuild-tar --cut leaves no end-of-archive blocks
    assert len(control) % 512 == 0
    assert control[-512:] != b"\0" * 512
    names = [m.name for m, _ in _tar(control)]
    assert names == [".PKGINFO", ".post-install"]
    ctl = dict((m.name, (m, d)) for m, d in _tar(control))
    assert ctl[".post-install"][0].mode == 0o755
    assert ctl[".post-install"][1] == b"#!/bin/sh\necho installed\n"
    # datahash = sha256 of the compressed data stream
    lines = _pkginfo_lines(out)
    assert f"datahash = {hashlib.sha256(blob[streams[1][0] :]).hexdigest()}" in lines
    assert lines[-1].startswith("datahash = ")
    # every regular file and symlink carries abuild-tar's SHA1 header
    seen = 0
    for m, body in _tar(data):
        assert not m.name.startswith(("./", "/"))
        assert (m.uname, m.gname, m.uid, m.gid) == ("root", "root", 0, 0)
        if m.isfile():
            assert body is not None
            assert (
                m.pax_headers[CHECKSUM_KEY] == hashlib.sha1(body, usedforsecurity=False).hexdigest()
            )
            seen += 1
        elif m.issym():
            assert m.pax_headers[CHECKSUM_KEY] == _sha1_text(m.linkname)
            seen += 1
        else:
            assert CHECKSUM_KEY not in m.pax_headers
    assert seen == 4


def test_write_pkginfo(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    lines = _pkginfo_lines(out)
    size = sum(
        (tmp_path / "root" / f.path.lstrip("/")).stat().st_size
        for f in sample_package.files
        if f.kind is FileKind.FILE
    )
    for want in [
        "pkgname = hello",
        "pkgver = 1.2.3-r1",
        "pkgdesc = Say hello",
        "url = https://example.org/hello",
        f"size = {size}",
        "arch = x86_64",
        "origin = hello",
        "maintainer = Test <test@example.org>",
        "license = MIT",
        "depend = glibc>=2.31",
        "depend = bash",
        "depend = /bin/sh",  # abuild adds it for #!/bin/sh scripts
        "provides = greeter",
    ]:
        assert want in lines, want
    notes = " ".join(sample_package.notes)
    assert "OR group" in notes


@needs_bsdtar
def test_bsdtar_lists_written_package(sample_package: Package, tmp_path: Path) -> None:
    assert BSDTAR is not None
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    done = subprocess.run([BSDTAR, "-tvf", str(out)], capture_output=True, text=True, check=True)
    rows = [line.split() for line in done.stdout.splitlines()]
    names = [r[-3] if "->" in r else r[-1] for r in rows]
    assert names[:2] == [".PKGINFO", ".post-install"]
    assert "usr/bin/hello" in names and "etc/hello.conf" in names
    hello = rows[names.index("usr/bin/hello")]
    assert hello[0] == "-rwxr-xr-x" and hello[2:4] == ["root", "root"]


def test_round_trip(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    back = READER.read(out, tmp_path / "stage" / "root")
    assert (back.name, back.version, back.release, back.arch) == ("hello", "1.2.3", "1", "x86_64")
    assert back.summary == "Say hello"
    assert [str(d) for d in back.relations[Relation.DEPENDS]] == [
        "glibc >= 2.31",
        "bash",
        "/bin/sh",
    ]
    assert [str(d) for d in back.relations[Relation.PROVIDES]] == ["greeter"]
    assert [f.path for f in back.config_files()] == ["/etc/hello.conf"]
    assert back.scripts.post_install == "#!/bin/sh\necho installed\n"
    assert back.payload_root is not None
    assert (back.payload_root / "usr/bin/hi").is_symlink()
    assert (back.payload_root / "usr/bin/hello").read_text() == "#!/bin/sh\necho hello\n"
    assert {f.path: f.mode for f in back.files}["/usr/bin/hello"] == 0o755


def test_fixture_round_trip(tmp_path: Path) -> None:
    first = READER.read(FIXTURE, tmp_path / "a" / "root")
    out = WRITER.write(first, WriteOptions(out_dir=tmp_path))
    assert out.name == FIXTURE.name
    lines = _pkginfo_lines(out)
    assert "depend = !hello-legacy" in lines
    assert "depend = hello-data>=2.10" in lines
    assert "provides = cmd:hello=2.10_rc1-r3" in lines
    assert "replaces = hello-old" in lines
    second = READER.read(out, tmp_path / "b" / "root")
    assert second.relations == first.relations
    assert second.scripts.present() == first.scripts.present()
    assert {f.path: (f.kind, f.mode) for f in second.files} == {
        f.path: (f.kind, f.mode) for f in first.files
    }


def test_cross_format_arch_to_apk_and_back(tmp_path: Path) -> None:
    arch = Path(__file__).parent / "fixtures" / "arch" / "hello-fixture-2.10-3-x86_64.pkg.tar.zst"
    pkg = ARCH_READER.read(arch, tmp_path / "a" / "root")
    out = WRITER.write(pkg, WriteOptions(out_dir=tmp_path))
    assert out.name == "hello-fixture-2.10-r3.apk"
    notes = " ".join(pkg.notes)
    assert "epoch 1 dropped" in notes
    assert "apk has no suggests" in notes
    assert "/bin/bash" in notes  # Arch scripts are bash; Alpine lacks it by default
    back = READER.read(out, tmp_path / "b" / "root")
    assert back.scripts.present().keys() == pkg.scripts.present().keys()
    assert back.scripts.interpreter == "/bin/bash"
    arch_out = ARCH_WRITER.write(back, WriteOptions(out_dir=tmp_path / "arch"))
    assert arch_out.name == "hello-fixture-2.10-3-x86_64.pkg.tar.zst"


def test_deb_scripts_also_run_on_upgrade(sample_package: Package, tmp_path: Path) -> None:
    sample_package.source_format = Format.DEB
    sample_package.scripts.pre_remove = "echo bye\n"
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    names = [m.name for m, _ in _tar(_streams(out.read_bytes())[0][2])]
    assert names == [".PKGINFO", ".post-install", ".post-upgrade", ".pre-deinstall"]
    notes = " ".join(sample_package.notes)
    assert "dpkg's arguments" in notes and "upgrade calls to prerm/postrm" in notes


def test_weak_deps_breaks_and_config_outside_etc(sample_package: Package, tmp_path: Path) -> None:
    sample_package.relations[Relation.RECOMMENDS] = [Dependency("less")]
    sample_package.relations[Relation.BREAKS] = [Dependency("hello-old", "<", "1.0")]
    sample_package.files = [
        replace(f, is_config=True) if f.path == "/usr/share/doc/hello/README" else f
        for f in sample_package.files
    ]
    sample_package.epoch = 1
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    lines = _pkginfo_lines(out)
    assert "depend = !hello-old<1.0" in lines
    assert not any("less" in line for line in lines)
    notes = " ".join(sample_package.notes)
    assert "apk has no recommends; dropped: less" in notes
    assert "/usr/share/doc/hello/README" in notes and "only protects" in notes
    assert "epoch 1 dropped" in notes


def test_version_rules() -> None:
    notes: list[str] = []
    assert apk_version("1.2.3", notes) == "1.2.3" and not notes
    assert apk_version("2.10_rc1", notes) == "2.10_rc1"
    assert apk_version("1.0~rc1", notes) == "1.0_rc1"
    assert apk_version("1.0~beta2", notes) == "1.0_beta2"
    # post-release markers stay post-release: 2.10_p sorts after 2.10 (apk version.c)
    assert apk_version("2.10+dfsg", notes) == "2.10_p"
    assert apk_version("1.0+git20240101", notes) == "1.0_git20240101"
    assert apk_version("1.0^20230101git", notes) == "1.0_git20230101"
    assert apk_version("v1.2", notes) == "1.2"
    assert len(notes) == 6  # every version that changed, not 2.10_rc1
    with pytest.raises(TransposeError, match="no apk equivalent"):
        apk_version("weird", notes)
    assert apk_release("7", notes) == "7"
    assert apk_release("1.fc43", notes) == "1"
    assert valid_version("1.2a_p3-r0")
    assert not valid_version("1.2-3")


def test_dependency_syntax() -> None:
    notes: list[str] = []
    assert parse_dep("!foo<2", notes) == (Dependency("foo", "<", "2"), True)
    assert parse_dep("so:libc.musl-x86_64.so.1", notes) == (
        Dependency("so:libc.musl-x86_64.so.1"),
        False,
    )
    assert parse_dep("foo>~1.2", notes)[0] == Dependency("foo", ">=", "1.2")
    assert parse_dep("foo@testing>=1", notes)[0] == Dependency("foo", ">=", "1")
    assert format_dep(Dependency("libc6", ">=", "1:2.36-9"), notes) == "libc6>=2.36-r9"
    assert format_dep(Dependency("x", "=", "2.0"), notes, conflict=True) == "!x=2.0"
    assert format_dep(Dependency("y", ">=", "1.0+dfsg~b"), notes) == "y"
    assert any("constraint dropped" in n for n in notes)


def test_compression_option_is_noted(sample_package: Package, tmp_path: Path) -> None:
    WRITER.write(sample_package, WriteOptions(out_dir=tmp_path, compression="zstd"))
    assert any("always gzip" in n for n in sample_package.notes)


# ── hostile and unusual input ───────────────────────────────────────────────


def _member(name: str, data: bytes = b"", kind: bytes = tarfile.REGTYPE) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.size = len(data) if kind == tarfile.REGTYPE else 0
    return ti


def _cut_tar(members: list[tuple[tarfile.TarInfo, bytes]], *, cut: bool) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for ti, data in members:
            tar.addfile(ti, io.BytesIO(data) if ti.isfile() else None)
        end = raw.tell()
    return raw.getvalue()[:end] if cut else raw.getvalue()


def _make_apk(
    tmp_path: Path,
    data_members: list[tuple[tarfile.TarInfo, bytes]],
    *,
    datahash: str | None = None,
    signature: bool = False,
    extra_control: list[tuple[tarfile.TarInfo, bytes]] | None = None,
    extra_signature: list[tuple[tarfile.TarInfo, bytes]] | None = None,
) -> Path:
    data_gz = gzip.compress(_cut_tar(data_members, cut=False), mtime=0)
    digest = hashlib.sha256(data_gz).hexdigest() if datahash is None else datahash
    info = f"pkgname = evil\npkgver = 1.0-r0\narch = x86_64\ndatahash = {digest}\n".encode()
    control = [(_member(".PKGINFO", info), info), *(extra_control or [])]
    blob = gzip.compress(_cut_tar(control, cut=True), mtime=0) + data_gz
    if signature:
        sig = [(_member(".SIGN.RSA.test.rsa.pub", b"x" * 64), b"x" * 64), *(extra_signature or [])]
        blob = gzip.compress(_cut_tar(sig, cut=True), mtime=0) + blob
    out = tmp_path / "evil-1.0-r0.apk"
    out.write_bytes(blob)
    return out


def test_signed_package_reads_with_note(tmp_path: Path) -> None:
    src = _make_apk(tmp_path, [(_member("usr/bin/x", b"y"), b"y")], signature=True)
    assert detect(src) is Format.APK
    pkg = READER.read(src, tmp_path / "stage" / "root")
    assert [f.path for f in pkg.files] == ["/usr/bin/x"]
    assert any("signature not verified" in n for n in pkg.info)


def test_signature_stream_with_other_members_is_refused(tmp_path: Path) -> None:
    extra = [(_member(".PKGINFO", b"pkgname = x\n"), b"pkgname = x\n")]
    src = _make_apk(
        tmp_path, [(_member("usr/bin/x", b"y"), b"y")], signature=True, extra_signature=extra
    )
    with pytest.raises(UnsafePackageError, match="signature stream"):
        READER.read(src, tmp_path / "stage" / "root")


def test_control_with_too_many_entries_is_refused(tmp_path: Path) -> None:
    extra = [(_member(f".trigger{i}", b""), b"") for i in range(1001)]
    src = _make_apk(tmp_path, [(_member("usr/bin/x", b"y"), b"y")], extra_control=extra)
    with pytest.raises(UnsafePackageError, match="entries"):
        READER.read(src, tmp_path / "stage" / "root")


def test_datahash_mismatch_is_refused(tmp_path: Path) -> None:
    src = _make_apk(tmp_path, [(_member("usr/bin/x", b"y"), b"y")], datahash="0" * 64)
    with pytest.raises(UnsafePackageError, match="datahash"):
        READER.read(src, tmp_path / "stage" / "root")


def test_file_checksum_mismatch_is_refused(tmp_path: Path) -> None:
    ti = _member("usr/bin/x", b"y")
    ti.pax_headers = {CHECKSUM_KEY: "0" * 40}
    src = _make_apk(tmp_path, [(ti, b"y")])
    with pytest.raises(UnsafePackageError, match="SHA1"):
        READER.read(src, tmp_path / "stage" / "root")


def test_path_escape_is_refused(tmp_path: Path) -> None:
    src = _make_apk(tmp_path, [(_member("../../etc/shadow", b"x"), b"x")])
    with pytest.raises(UnsafePackageError):
        READER.read(src, tmp_path / "stage" / "root")


def test_device_node_is_refused(tmp_path: Path) -> None:
    src = _make_apk(tmp_path, [(_member("dev/mem", kind=tarfile.CHRTYPE), b"")])
    with pytest.raises(UnsafePackageError):
        READER.read(src, tmp_path / "stage" / "root")


def test_device_node_in_control_is_refused(tmp_path: Path) -> None:
    src = _make_apk(
        tmp_path,
        [(_member("usr/bin/x", b"y"), b"y")],
        extra_control=[(_member(".evil", kind=tarfile.BLKTYPE), b"")],
    )
    with pytest.raises(UnsafePackageError):
        READER.read(src, tmp_path / "stage" / "root")


def test_control_bomb_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big = b"\0" * (4 * 1024 * 1024)
    src = _make_apk(
        tmp_path,
        [(_member("usr/bin/x", b"y"), b"y")],
        extra_control=[(_member(".post-install", big), big)],
    )
    monkeypatch.setattr(apk_mod, "_CONTROL_MAX", 1024 * 1024)
    with pytest.raises(UnsafePackageError, match="inflates"):
        READER.read(src, tmp_path / "stage" / "root")


def test_unknown_control_file_is_noted(tmp_path: Path) -> None:
    src = _make_apk(
        tmp_path,
        [(_member("usr/bin/x", b"y"), b"y")],
        extra_control=[(_member(".INSTALL", b"old"), b"old")],
    )
    pkg = READER.read(src, tmp_path / "stage" / "root")
    assert any(".INSTALL" in n for n in pkg.notes)


def test_apk_v3_is_refused_clearly(tmp_path: Path) -> None:
    src = tmp_path / "new.apk"
    src.write_bytes(b"ADB.pckg" + b"\0" * 600)
    assert detect(src) is Format.APK
    with pytest.raises(TransposeError, match="v3"):
        READER.read(src, tmp_path / "stage" / "root")


def test_control_only_is_refused(tmp_path: Path) -> None:
    info = b"pkgname = evil\npkgver = 1.0-r0\n"
    src = tmp_path / "evil.apk"
    src.write_bytes(gzip.compress(_cut_tar([(_member(".PKGINFO", info), info)], cut=True)))
    with pytest.raises(TransposeError, match="no data stream"):
        READER.read(src, tmp_path / "stage" / "root")


def test_missing_license_is_not_invented(sample_package: Package, tmp_path: Path) -> None:
    sample_package.license = ""
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    assert not any(line.startswith("license") for line in _pkginfo_lines(out))
    assert any("no license recorded" in n for n in sample_package.notes)


def test_pipeline_apk_to_arch(tmp_path: Path) -> None:
    from transpose import convert

    with convert.prepare(FIXTURE, "arch") as plan:
        out = plan.write(tmp_path / "out")
    assert out.name == "hello-fixture-2.10rc1-3-x86_64.pkg.tar.zst"  # vercmp: before 2.10
    assert detect(out) is Format.ARCH


def _link(name: str, target: str) -> tarfile.TarInfo:
    ti = _member(name, kind=tarfile.SYMTYPE)
    ti.linkname = target
    return ti


@pytest.mark.parametrize("with_sha1", [False, True])
def test_file_then_symlink_at_same_path_keeps_only_the_symlink(
    tmp_path: Path, with_sha1: bool
) -> None:
    """Last member wins (core staging); the stale file header's SHA1 is not
    checked against the symlink now on disk, and no host bytes are read."""
    secret = tmp_path / "host" / "secret"
    secret.parent.mkdir()
    secret.write_bytes(b"HOST-SECRET\n")
    locked = tmp_path / "host" / "locked"
    locked.write_bytes(b"x")
    locked.chmod(0)
    content = b"hello\n"
    for i, target in enumerate([str(secret), str(locked), "/dev/zero"]):
        ti = _member("usr/x", content)
        if with_sha1:
            digest = hashlib.sha1(content, usedforsecurity=False).hexdigest()
            ti.pax_headers = {CHECKSUM_KEY: digest}
        src = _make_apk(tmp_path, [(ti, content), (_link("usr/x", target), b"")])
        pkg = READER.read(src, tmp_path / f"stage{i}" / "root")
        assert [(f.path, f.kind, f.link_target) for f in pkg.files if f.path == "/usr/x"] == [
            ("/usr/x", FileKind.SYMLINK, target)
        ]
        out = WRITER.write(pkg, WriteOptions(out_dir=tmp_path / f"out{i}"))
        assert b"HOST-SECRET" not in gzip.decompress(out.read_bytes())


def test_last_member_checksum_is_the_one_checked(tmp_path: Path) -> None:
    """A repeated path is verified against its last header, the one staged."""
    first, last = b"old\n", b"new\n"
    a = _member("usr/x", first)
    a.pax_headers = {CHECKSUM_KEY: hashlib.sha1(first, usedforsecurity=False).hexdigest()}
    b = _member("usr/x", last)
    b.pax_headers = {CHECKSUM_KEY: "0" * 40}
    src = _make_apk(tmp_path, [(a, first), (b, last)])
    with pytest.raises(UnsafePackageError, match="SHA1"):
        READER.read(src, tmp_path / "stage" / "root")


def test_large_payload_is_streamed(tmp_path: Path) -> None:
    """The writer spools the data tar and hashes in chunks; the output must still
    carry a datahash and SHA1 that the reader accepts."""
    root = tmp_path / "root"
    (root / "usr").mkdir(parents=True)
    blob = bytes(range(256)) * (3 * 1024**2 // 256 + 7)  # several read chunks, odd tail
    (root / "usr" / "big").write_bytes(blob)
    pkg = Package(name="big", version="1", release="0", arch="noarch", license="MIT")
    pkg.files = [
        FileEntry("/usr", FileKind.DIR, 0o755),
        FileEntry("/usr/big", FileKind.FILE, 0o644, size=len(blob)),
    ]
    pkg.payload_root = root
    out = WRITER.write(pkg, WriteOptions(out_dir=tmp_path / "out"))
    back = READER.read(out, tmp_path / "stage" / "root")
    assert (tmp_path / "stage" / "root" / "usr" / "big").read_bytes() == blob
    assert f"size = {len(blob)}" in _pkginfo_lines(out)
    assert [f.path for f in back.files] == ["/usr", "/usr/big"]


def test_obsoletes_become_replaces_and_a_conflict(sample_package: Package) -> None:
    sample_package.source_format = Format.RPM
    sample_package.relations[Relation.REPLACES] = [Dependency("fixture-legacy", "<=", "1.9")]
    lines = _pkginfo(sample_package, "1.2.3-r1", 0, 0, {}, []).splitlines()
    assert "replaces = fixture-legacy<=1.9" in lines
    assert "depend = !fixture-legacy<=1.9" in lines


def test_unrepresentable_negative_bound_is_left_out_not_widened() -> None:
    notes: list[str] = []
    assert negative_dep(Dependency("demo", "<", "bad"), notes, conflict=True) is None
    assert negative_dep(Dependency("demo", "<", "bad"), notes) is None
    assert negative_dep(Dependency("demo", "<", "2.0"), notes, conflict=True) == "!demo<2.0"
    assert negative_dep(Dependency("demo"), notes, conflict=True) == "!demo"
    assert len(notes) == 2 and "not widened" in notes[0]
