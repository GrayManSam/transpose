"""Arch reader/writer: makepkg fixtures, round trips, bsdtar/pacman checks, hostile input."""

from __future__ import annotations

import gzip
import hashlib
import io
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from transpose.formats import WriteOptions, detect
from transpose.formats import arch as arch_module
from transpose.formats._tar import zstd_compress, zstd_open
from transpose.formats.apk import READER as APK_READER
from transpose.formats.arch import (
    READER,
    WRITER,
    arch_name,
    arch_pkgrel,
    arch_pkgver,
    gunzip_capped,
    install_script,
    mtree_quote,
    mtree_unquote,
    parse_install,
    parse_mtree,
)
from transpose.model import (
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

FIXTURES = Path(__file__).parent / "fixtures" / "arch"
APK_FIXTURE = Path(__file__).parent / "fixtures" / "apk" / "hello-fixture-2.10_rc1-r3.apk"
BSDTAR = shutil.which("bsdtar")
PACMAN = shutil.which("pacman")
VERCMP = shutil.which("vercmp")
BASH = shutil.which("bash")
needs_bsdtar = pytest.mark.skipif(BSDTAR is None, reason="bsdtar is not installed")
needs_pacman = pytest.mark.skipif(PACMAN is None, reason="pacman is not installed")


def _run(*args: str) -> str:
    done = subprocess.run(list(args), capture_output=True, text=True, check=True)
    return done.stdout


def _pacman(tmp_path: Path, *args: str) -> str:
    """pacman against a private, empty database and no repositories (no root)."""
    assert PACMAN is not None
    db = tmp_path / "pacdb"
    db.mkdir(exist_ok=True)
    conf = tmp_path / "pacman.conf"
    conf.write_text("[options]\n")
    return _run(PACMAN, "--config", str(conf), "--dbpath", str(db), *args)


def _members(path: Path) -> dict[str, bytes | None]:
    with path.open("rb") as fh, tarfile.open(fileobj=zstd_open(fh), mode="r|") as tar:
        out: dict[str, bytes | None] = {}
        for m in tar:
            f = tar.extractfile(m) if m.isfile() else None
            out[m.name] = f.read() if f else None
        return out


def _staged_size(pkg: Package) -> int:
    """Installed size from the staged bytes (the fixture manifest's sizes are hand-typed)."""
    assert pkg.payload_root is not None
    root = pkg.payload_root
    return sum(
        (root / f.path.lstrip("/")).stat().st_size for f in pkg.files if f.kind is FileKind.FILE
    )


# ── reading real makepkg output ─────────────────────────────────────────────


@pytest.mark.parametrize("ext", ["zst", "xz"])
def test_reads_makepkg_fixture(ext: str, tmp_path: Path) -> None:
    src = FIXTURES / f"hello-fixture-2.10-3-x86_64.pkg.tar.{ext}"
    assert detect(src) is Format.ARCH
    pkg = READER.read(src, tmp_path / "stage" / "root")
    assert (pkg.name, pkg.epoch, pkg.version, pkg.release) == ("hello-fixture", 1, "2.10", "3")
    assert pkg.arch == "x86_64"
    assert pkg.source_format is Format.ARCH
    assert pkg.summary == "Say hello (fixture)"
    assert pkg.url == "https://example.org/hello"
    assert pkg.maintainer == "Fixture Maker <fixtures@example.org>"
    assert pkg.license == "MIT AND GPL-2.0-or-later"
    rel = {r: [str(d) for d in ds] for r, ds in pkg.relations.items()}
    assert rel == {
        Relation.DEPENDS: ["glibc >= 2.34", "bash"],
        Relation.PROVIDES: ["greeter = 2.10"],
        Relation.CONFLICTS: ["hello-legacy < 2.0"],
        Relation.REPLACES: ["hello-old"],
        Relation.SUGGESTS: ["less", "hello-doc = 2.10"],
    }
    assert [f.path for f in pkg.config_files()] == ["/etc/hello/hello.conf"]
    by_path = {f.path: f for f in pkg.files}
    assert by_path["/usr/bin/hello"].mode == 0o755
    assert by_path["/usr/bin/hi"].kind is FileKind.SYMLINK
    assert by_path["/usr/bin/hi"].link_target == "hello"
    assert by_path["/var/lib/hello"].mode == 0o750
    assert by_path["/usr/share/doc/hello/read me.txt"].size == 53
    assert not any(p.startswith("/.") for p in by_path)
    assert pkg.payload_root is not None
    assert (pkg.payload_root / "usr/bin/hello").read_text() == "#!/bin/sh\necho hello\n"
    # the fixture's .INSTALL has a helper function, so each hook keeps the whole file
    present = pkg.scripts.present()
    assert sorted(present) == ["post_install", "post_remove", "pre_upgrade"]
    assert present["post_install"].endswith('}\npost_install "$@"\n')
    assert "note() {" in present["pre_upgrade"]
    assert pkg.scripts.interpreter == "/bin/bash"
    assert any("code outside its hook functions" in n for n in pkg.notes)
    assert any(".BUILDINFO" in n for n in pkg.notes)
    assert any("optional dependency descriptions" in n for n in pkg.notes)


def test_apk_is_not_sniffed_as_arch() -> None:
    head = APK_FIXTURE.read_bytes()[:4096]
    assert not READER.sniff(APK_FIXTURE, head)
    arch = FIXTURES / "hello-fixture-2.10-3-x86_64.pkg.tar.zst"
    assert not APK_READER.sniff(arch, arch.read_bytes()[:4096])


# ── writing ─────────────────────────────────────────────────────────────────


def test_write_layout_and_metadata(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    assert out.name == "hello-1.2.3-1-x86_64.pkg.tar.zst"
    assert detect(out) is Format.ARCH
    members = _members(out)
    names = list(members)
    assert names[:3] == [".INSTALL", ".MTREE", ".PKGINFO"]
    assert "usr/bin/hello" in names and "etc/hello.conf" in names
    info = members[".PKGINFO"]
    assert info is not None
    lines = info.decode().splitlines()
    for want in [
        "pkgname = hello",
        "pkgbase = hello",
        "pkgver = 1.2.3-1",
        "pkgdesc = Say hello",
        "url = https://example.org/hello",
        "packager = Test <test@example.org>",
        f"size = {_staged_size(sample_package)}",
        "arch = x86_64",
        "license = MIT",
        "provides = greeter",
        "backup = etc/hello.conf",
        "depend = glibc>=2.31",
        "depend = bash",
    ]:
        assert want in lines, want
    assert any("OR group" in n and "bash" in n for n in sample_package.notes)


def test_mtree_matches_payload(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    members = _members(out)
    blob = members[".MTREE"]
    assert blob is not None
    tree = parse_mtree(gzip.decompress(blob).decode())
    assert "/.MTREE" not in tree
    hello = members["usr/bin/hello"]
    assert hello is not None
    assert tree["/usr/bin/hello"]["sha256digest"] == hashlib.sha256(hello).hexdigest()
    assert tree["/usr/bin/hello"]["mode"] == "755"
    assert tree["/usr/bin/hello"]["size"] == str(len(hello))
    assert (tree["/usr/bin/hi"]["type"], tree["/usr/bin/hi"]["link"]) == ("link", "hello")
    assert tree["/usr/share/doc"]["type"] == "dir"
    assert tree["/etc/hello.conf"]["uid"] == "0"  # from /set
    info = members[".PKGINFO"]
    assert info is not None
    assert tree["/.PKGINFO"]["sha256digest"] == hashlib.sha256(info).hexdigest()


@needs_bsdtar
def test_bsdtar_lists_written_package(sample_package: Package, tmp_path: Path) -> None:
    assert BSDTAR is not None
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    listing = _run(BSDTAR, "-tvf", str(out))
    rows = [line.split() for line in listing.splitlines()]
    by_name = {r[-1] if "->" not in r else r[-3]: r for r in rows}
    assert by_name[".PKGINFO"][0] == "-rw-r--r--"
    assert by_name["usr/bin/hello"][0] == "-rwxr-xr-x"
    assert by_name["usr/bin/hello"][2:4] == ["root", "root"]
    assert by_name["usr/bin/hi"][0].startswith("l")
    assert listing.splitlines()[0].endswith(".INSTALL")
    # bsdtar also reads the .MTREE itself as an mtree archive
    mtree = tmp_path / "mtree.gz"
    mtree.write_bytes(_members(out)[".MTREE"] or b"")
    mlist = _run(BSDTAR, "-tf", str(mtree)).split()
    assert "./usr/bin/hello" in mlist and "./.PKGINFO" in mlist


@needs_pacman
def test_pacman_accepts_written_package(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    info = _pacman(tmp_path, "-Qip", str(out))
    assert "Name            : hello" in info
    assert "Version         : 1.2.3-1" in info
    assert "Depends On      : glibc>=2.31  bash" in info
    assert "Provides        : greeter" in info
    assert "Install Script  : Yes" in info
    files = _pacman(tmp_path, "-Qlp", str(out)).splitlines()
    assert "hello /usr/bin/hello" in files and "hello /etc/hello.conf" in files
    root = tmp_path / "target"
    root.mkdir()
    printed = _pacman(tmp_path, "-U", "--print", "-dd", "--root", str(root), str(out))
    assert out.name in printed


@needs_pacman
def test_pacman_reads_fixture_like_we_do(tmp_path: Path) -> None:
    src = FIXTURES / "hello-fixture-2.10-3-x86_64.pkg.tar.zst"
    info = _pacman(tmp_path, "-Qip", str(src))
    assert "Version         : 1:2.10-3" in info


def test_round_trip(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    back = READER.read(out, tmp_path / "stage" / "root")
    assert (back.name, back.version, back.release, back.epoch, back.arch) == (
        "hello",
        "1.2.3",
        "1",
        0,
        "x86_64",
    )
    assert back.summary == "Say hello"
    assert back.license == "MIT"
    assert [str(d) for d in back.relations[Relation.DEPENDS]] == ["glibc >= 2.31", "bash"]
    assert [str(d) for d in back.relations[Relation.PROVIDES]] == ["greeter"]
    assert [f.path for f in back.config_files()] == ["/etc/hello.conf"]
    assert back.scripts.post_install == "echo installed\n"
    assert back.scripts.present().keys() == {"post_install"}
    assert back.payload_root is not None
    assert (back.payload_root / "usr/bin/hi").is_symlink()
    assert (back.payload_root / "usr/bin/hello").read_text() == "#!/bin/sh\necho hello\n"
    modes = {f.path: f.mode for f in back.files}
    assert modes["/usr/bin/hello"] == 0o755


def test_fixture_round_trip_is_stable(tmp_path: Path) -> None:
    src = FIXTURES / "hello-fixture-2.10-3-x86_64.pkg.tar.zst"
    first = READER.read(src, tmp_path / "a" / "root")
    out = WRITER.write(first, WriteOptions(out_dir=tmp_path))
    assert out.name == "hello-fixture-1:2.10-3-x86_64.pkg.tar.zst"
    second = READER.read(out, tmp_path / "b" / "root")
    assert second.scripts.present() == first.scripts.present()
    assert second.relations == first.relations
    assert second.epoch == 1
    assert [f.path for f in second.config_files()] == ["/etc/hello/hello.conf"]
    assert {f.path: f.mode for f in second.files} == {f.path: f.mode for f in first.files}


def test_xz_and_gzip_output(sample_package: Package, tmp_path: Path) -> None:
    for comp, suffix in (("xz", ".pkg.tar.xz"), ("gzip", ".pkg.tar.gz")):
        out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path, compression=comp))
        assert out.name.endswith(suffix)
        assert detect(out) is Format.ARCH
        back = READER.read(out, tmp_path / comp / "root")
        assert back.name == "hello"
    with pytest.raises(TransposeError, match="unknown compression"):
        WRITER.write(sample_package, WriteOptions(out_dir=tmp_path, compression="lz4"))


def test_foreign_metadata_is_mapped_with_notes(sample_package: Package, tmp_path: Path) -> None:
    pkg = sample_package
    pkg.name = "Hello World"
    pkg.version = "1.0~rc1"
    pkg.release = "3ubuntu1"
    pkg.epoch = 2
    pkg.source_format = Format.DEB
    pkg.group = "utils"
    pkg.relations[Relation.BREAKS] = [Dependency("hello-old", "<", "1.0")]
    pkg.relations[Relation.RECOMMENDS] = [Dependency("less")]
    pkg.relations[Relation.PROVIDES] = [Dependency("greeter", ">=", "1")]
    out = WRITER.write(pkg, WriteOptions(out_dir=tmp_path))
    assert out.name == "Hello-World-2:1.0rc1-3-x86_64.pkg.tar.zst"
    info = (_members(out)[".PKGINFO"] or b"").decode().splitlines()
    assert "pkgver = 2:1.0rc1-3" in info
    assert "conflict = hello-old<1.0" in info
    assert "optdepend = less" in info
    assert "provides = greeter" in info
    assert not any(line.startswith("group") for line in info)  # deb Section is not a group
    text = " ".join(pkg.notes)
    for fragment in ("pkgname", "pkgrel", "Breaks", "Recommends", "version dropped"):
        assert fragment in text, fragment
    # deb postinst runs on upgrades too, so it becomes post_install and post_upgrade
    install = (_members(out)[".INSTALL"] or b"").decode()
    assert "post_install() {" in install and "post_upgrade() {" in install


def test_version_rules() -> None:
    notes: list[str] = []
    assert arch_pkgver("1.2.3", notes) == "1.2.3" and not notes
    assert arch_pkgver("1.0~rc1", notes) == "1.0rc1"
    assert arch_pkgver("2.0-beta 1", notes) == "2.0_beta_1"
    assert arch_pkgrel("3", notes) == "3"
    assert arch_pkgrel("1.2", notes) == "1.2"
    assert arch_pkgrel("1.fc43", notes) == "1"
    assert arch_pkgrel("ubuntu", notes) == "1"
    assert arch_name(".hidden", notes) == "hidden"
    assert arch_name("a/b c", notes) == "a-b-c"


@pytest.mark.skipif(VERCMP is None, reason="vercmp (pacman) is not installed")
def test_tilde_rewrite_keeps_pre_release_order() -> None:
    assert VERCMP is not None
    # Debian/RPM: 1.0~rc1 sorts before 1.0. pacman needs the '~' removed for that.
    assert _run(VERCMP, arch_pkgver("1.0~rc1", []), "1.0").strip() == "-1"
    assert _run(VERCMP, "1.0~rc1", "1.0").strip() == "1"


# ── .INSTALL ────────────────────────────────────────────────────────────────


def test_parse_simple_install() -> None:
    text = (
        "# comment\n\npost_install() {\n  echo hi $1\n}\n\n"
        "function pre_remove() {\n  rm -f /tmp/x\n}\n"
    )
    s = parse_install(text, [])
    assert s.post_install == "  echo hi $1\n"
    assert s.pre_remove == "  rm -f /tmp/x\n"
    assert s.interpreter == "/bin/bash"


def test_install_script_round_trip_and_delimiter_collision() -> None:
    body = "echo start\nTRANSPOSE_POST_INSTALL\necho end\n"
    s = Scriptlets(post_install=body, pre_remove="#!/usr/bin/env python3\nprint(1)\n")
    text = install_script(s, None, [])
    assert "<<'TRANSPOSE_POST_INSTALL_'" in text
    assert '/usr/bin/env python3 - "$@"' in text
    back = parse_install(text, [])
    assert back.post_install == body
    assert back.pre_remove == s.pre_remove


@pytest.mark.skipif(BASH is None, reason="bash is not installed")
def test_install_hooks_pass_arguments(tmp_path: Path) -> None:
    """Runs a test-authored body (never a package's) the way pacman does:
    source .INSTALL in bash, call the hook with the versions."""
    assert BASH is not None
    s = Scriptlets(post_upgrade='echo "new=$1 old=$2"\nexit 0\n')
    (tmp_path / ".INSTALL").write_text(install_script(s, None, []))
    done = subprocess.run(
        [BASH, "-c", ". ./.INSTALL; post_upgrade 2.0-1 1.0-1; echo after"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert done.stdout == "new=2.0-1 old=1.0-1\nafter\n"


def test_scripts_dropped_when_not_kept(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path, keep_scripts=False))
    assert ".INSTALL" not in _members(out)
    assert any("not carried over" in n for n in sample_package.notes)


@pytest.mark.parametrize("path", ["/.INSTALL", "/.PKGINFO", "/.MTREE/x"])
def test_payload_in_pacman_metadata_namespace_is_refused(
    sample_package: Package, tmp_path: Path, path: str
) -> None:
    root = sample_package.payload_root
    assert root is not None
    dest = root / path.lstrip("/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("post_install() { echo owned; }\n")
    sample_package.files.append(FileEntry(path, FileKind.FILE, 0o644, size=dest.stat().st_size))
    out_dir = tmp_path / "out"
    with pytest.raises(UnsafePackageError, match="metadata namespace"):
        WRITER.write(sample_package, WriteOptions(out_dir=out_dir, keep_scripts=False))
    assert not out_dir.exists() or not any(out_dir.iterdir())


# ── mtree encoding ──────────────────────────────────────────────────────────


@needs_bsdtar
def test_mtree_quoting_matches_bsdtar(tmp_path: Path) -> None:
    assert BSDTAR is not None
    names = ["a b", "a#b", "c\\d", "e=f", "gé", "t\tx", 'q"r', "*star"]
    d = tmp_path / "t"
    d.mkdir()
    for n in names:
        (d / n).write_text("")
    text = subprocess.run(
        [BSDTAR, "-cf", "-", "--format=mtree", "--options=!all,type", *names],
        cwd=d,
        capture_output=True,
        check=True,
    ).stdout.decode()
    tokens = {line.split()[0] for line in text.splitlines() if not line.startswith(("#", "/"))}
    assert tokens == {"./" + mtree_quote(n) for n in names}
    assert {mtree_unquote(t.removeprefix("./")) for t in tokens} == set(names)


def test_parse_mtree_set_and_unset() -> None:
    text = (
        "#mtree\n/set type=file uid=0 gid=0 mode=644\n./a size=1\n"
        "/set mode=755\n./b type=dir\n/unset mode\n./c\\040d size=2\n"
    )
    tree = parse_mtree(text)
    assert tree["/a"] == {"type": "file", "uid": "0", "gid": "0", "mode": "644", "size": "1"}
    assert tree["/b"]["mode"] == "755" and tree["/b"]["type"] == "dir"
    assert "mode" not in tree["/c d"]


# ── hostile input ───────────────────────────────────────────────────────────


def _pkginfo() -> bytes:
    return b"pkgname = evil\npkgver = 1-1\narch = x86_64\n"


def _hostile(tmp_path: Path, build: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        info = tarfile.TarInfo(".PKGINFO")
        data = _pkginfo()
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
        for ti, payload in build:
            tar.addfile(ti, io.BytesIO(payload) if payload is not None else None)
    out = tmp_path / "evil-1-1-x86_64.pkg.tar.zst"
    out.write_bytes(zstd_compress(raw.getvalue()))
    return out


def _file(name: str, data: bytes) -> tuple[tarfile.TarInfo, bytes]:
    ti = tarfile.TarInfo(name)
    ti.size = len(data)
    return ti, data


def test_path_escape_is_refused(tmp_path: Path) -> None:
    src = _hostile(tmp_path, [_file("../../etc/passwd", b"x")])
    with pytest.raises(UnsafePackageError):
        READER.read(src, tmp_path / "stage" / "root")


def test_device_node_is_refused(tmp_path: Path) -> None:
    dev = tarfile.TarInfo("dev/sda")
    dev.type = tarfile.BLKTYPE
    src = _hostile(tmp_path, [(dev, None)])
    with pytest.raises(UnsafePackageError):
        READER.read(src, tmp_path / "stage" / "root")


def test_write_through_symlink_is_refused(tmp_path: Path) -> None:
    link = tarfile.TarInfo("usr/lib")
    link.type = tarfile.SYMTYPE
    link.linkname = "/etc"
    src = _hostile(tmp_path, [(link, None), _file("usr/lib/cron.d/evil", b"* * * * * root sh")])
    with pytest.raises(UnsafePackageError):
        READER.read(src, tmp_path / "stage" / "root")


def test_content_not_matching_mtree_is_refused(tmp_path: Path) -> None:
    fake = b"#mtree\n./usr/bin/x type=file size=1 sha256digest=" + b"0" * 64 + b"\n"
    mtree = gzip.compress(fake)
    src = _hostile(tmp_path, [_file(".MTREE", mtree), _file("usr/bin/x", b"y")])
    with pytest.raises(UnsafePackageError, match="MTREE"):
        READER.read(src, tmp_path / "stage" / "root")


def test_mtree_gzip_bomb_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bomb = gzip.compress(b"\n" * 1024**2)  # about 1 KiB that inflates to 1 MiB
    monkeypatch.setattr(arch_module, "_MTREE_MAX", 64 * 1024)
    src = _hostile(tmp_path, [_file(".MTREE", bomb), _file("usr/bin/x", b"y")])
    with pytest.raises(UnsafePackageError, match="inflates beyond"):
        READER.read(src, tmp_path / "stage" / "root")


def test_gunzip_capped() -> None:
    assert gunzip_capped(gzip.compress(b"abc"), 3, "x") == b"abc"
    with pytest.raises(UnsafePackageError, match="inflates beyond"):
        gunzip_capped(gzip.compress(b"abcd"), 3, "x")
    with pytest.raises(UnsafePackageError, match="not valid gzip"):
        gunzip_capped(b"not gzip", 100, "x")
    with pytest.raises(UnsafePackageError, match="truncated"):
        gunzip_capped(gzip.compress(b"abc" * 100)[:-9], 1000, "x")


def test_unknown_top_level_dotfile_is_dropped_with_note(tmp_path: Path) -> None:
    src = _hostile(tmp_path, [_file(".hook", b"x"), _file("usr/bin/x", b"y")])
    pkg = READER.read(src, tmp_path / "stage" / "root")
    assert [f.path for f in pkg.files if f.kind is FileKind.FILE] == ["/usr/bin/x"]
    assert any("/.hook" in n for n in pkg.notes)
    assert any("no .MTREE" in n for n in pkg.notes)


def test_non_root_owner_is_noted(sample_package: Package, tmp_path: Path) -> None:
    files = sample_package.files
    i = next(i for i, f in enumerate(files) if f.path == "/usr/share/doc/hello/README")
    f = files[i]
    files[i] = FileEntry(f.path, f.kind, f.mode, "games", "games", f.size)
    WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    assert any("games" in n for n in sample_package.notes)


def test_pipeline_arch_to_apk(tmp_path: Path) -> None:
    from transpose import convert

    src = FIXTURES / "hello-fixture-2.10-3-x86_64.pkg.tar.xz"
    with convert.prepare(src, "alpine:3.21") as plan:
        out = plan.write(tmp_path / "out")
    assert out.name == "hello-fixture-2.10-r3.apk"
    assert detect(out) is Format.APK


def _symlink(name: str, target: str) -> tuple[tarfile.TarInfo, None]:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.SYMTYPE
    ti.linkname = target
    return ti, None


def _host_targets(tmp_path: Path) -> list[str]:
    """A readable host file, an unreadable one and an endless device, all outside staging."""
    secret = tmp_path / "host" / "secret"
    secret.parent.mkdir()
    secret.write_bytes(b"HOST-SECRET\n")
    locked = tmp_path / "host" / "locked"
    locked.write_bytes(b"x")
    locked.chmod(0)
    return [str(secret), str(locked), "/dev/zero"]


@pytest.mark.parametrize("with_mtree", [False, True])
def test_file_then_symlink_at_same_path_keeps_only_the_symlink(
    tmp_path: Path, with_mtree: bool
) -> None:
    """Core staging lets the last member win, as tar does. The stale file entry
    must not survive in the manifest, and no host bytes may reach the output."""
    content = b"hello\n"
    digest = hashlib.sha256(content).hexdigest()
    mtree = gzip.compress(
        f"#mtree\n./usr/x type=file size={len(content)} sha256digest={digest}\n".encode()
    )
    for i, target in enumerate(_host_targets(tmp_path)):
        head = [_file(".MTREE", mtree)] if with_mtree else []
        src = _hostile(tmp_path, [*head, _file("usr/x", content), _symlink("usr/x", target)])
        pkg = READER.read(src, tmp_path / f"stage{i}" / "root")
        assert [(f.path, f.kind, f.link_target) for f in pkg.files if f.path == "/usr/x"] == [
            ("/usr/x", FileKind.SYMLINK, target)
        ]
        out = WRITER.write(pkg, WriteOptions(out_dir=tmp_path / f"out{i}"))
        members = _members(out)
        assert members["usr/x"] is None  # written as a symlink, not as content
        assert all(b"HOST-SECRET" not in (data or b"") for data in members.values())


def test_hard_link_over_a_symlink_never_writes_outside_staging(tmp_path: Path) -> None:
    """A symlink to a host file, then a hard link at the same path: staging must
    replace the symlink, never copy through it (core regression guard)."""
    victim = tmp_path / "host" / "victim.txt"
    victim.parent.mkdir()
    victim.write_bytes(b"original\n")
    victim.chmod(0o600)
    link = tarfile.TarInfo("usr/x")
    link.type = tarfile.LNKTYPE
    link.linkname = "usr/y"
    src = _hostile(
        tmp_path,
        [_file("usr/y", b"ATTACKER-WROTE-THIS\n"), _symlink("usr/x", str(victim)), (link, None)],
    )
    pkg = READER.read(src, tmp_path / "stage" / "root")
    assert victim.read_bytes() == b"original\n"
    assert victim.stat().st_mode & 0o777 == 0o600
    assert {f.path: f.kind for f in pkg.files}["/usr/x"] is FileKind.HARDLINK


def test_directory_listed_twice_is_kept_once(tmp_path: Path) -> None:
    d = tarfile.TarInfo("usr/share")
    d.type = tarfile.DIRTYPE
    src = _hostile(tmp_path, [(d, None), (d, None), _file("usr/share/x", b"y")])
    pkg = READER.read(src, tmp_path / "stage" / "root")
    assert [f.path for f in pkg.files].count("/usr/share") == 1


@pytest.mark.parametrize("target", ["secret", "/dev/zero"])
def test_writers_refuse_symlink_planted_under_file_entry(tmp_path: Path, target: str) -> None:
    from transpose.formats.apk import WRITER as APK_WRITER

    secret = tmp_path / "secret"
    secret.write_bytes(b"HOST-SECRET\n")
    root = tmp_path / "root"
    (root / "usr").mkdir(parents=True)
    (root / "usr" / "x").symlink_to(secret if target == "secret" else target)
    pkg = Package(name="evil", version="1", release="1", arch="noarch")
    pkg.files = [FileEntry("/usr", FileKind.DIR, 0o755), FileEntry("/usr/x", FileKind.FILE, 0o644)]
    pkg.payload_root = root
    for writer in (WRITER, APK_WRITER):
        with pytest.raises(UnsafePackageError, match="symlink"):
            writer.write(pkg, WriteOptions(out_dir=tmp_path / "out"))
    assert not list((tmp_path / "out").glob("*"))


def test_sniff_stops_at_a_huge_leading_dot_member(tmp_path: Path) -> None:
    big = b"\0" * (17 * 1024**2)  # over _META_MAX; zeros compress to almost nothing
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for ti, data in (_file(".BIG", big), _file(".PKGINFO", _pkginfo())):
            tar.addfile(ti, io.BytesIO(data))
    src = tmp_path / "big-1-1-x86_64.pkg.tar.zst"
    src.write_bytes(zstd_compress(raw.getvalue(), level=1))
    assert READER.sniff(src, src.read_bytes()[:512]) is False
