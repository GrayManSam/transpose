"""deb reader/writer: real dpkg-deb fixtures, round trips, dpkg-deb checks, hostile input."""

from __future__ import annotations

import bz2
import io
import lzma
import shutil
import subprocess
import tarfile
from collections.abc import Callable
from pathlib import Path
from typing import IO

import pytest

from transpose.formats import WriteOptions, detect
from transpose.formats.deb import (
    READER,
    WRITER,
    _ar_header,
    _interpreter,
    debian_name,
    debian_section,
    debian_version,
    maintainer_scripts,
    parse_relations,
    split_version,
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

FIXTURES = Path(__file__).parent / "fixtures" / "deb"
DPKG_DEB = shutil.which("dpkg-deb")
needs_dpkg = pytest.mark.skipif(DPKG_DEB is None, reason="dpkg-deb is not installed")


def _dpkg_deb(*args: str) -> str:
    assert DPKG_DEB is not None
    done = subprocess.run([DPKG_DEB, *args], capture_output=True, text=True, check=True)
    return done.stdout


def _ar_members(path: Path) -> dict[str, bytes]:
    data = path.read_bytes()
    assert data.startswith(b"!<arch>\n")
    out: dict[str, bytes] = {}
    pos = 8
    while pos + 60 <= len(data):
        hdr = data[pos : pos + 60]
        name = hdr[:16].decode().rstrip(" ").removesuffix("/")
        size = int(hdr[48:58])
        out[name] = data[pos + 60 : pos + 60 + size]
        pos += 60 + size + (size & 1)
    return out


def _control_tar(path: Path) -> dict[str, tarfile.TarInfo]:
    members = _ar_members(path)
    name = next(n for n in members if n.startswith("control.tar"))
    blob: IO[bytes] = io.BytesIO(members[name])
    if name.endswith(".zst"):
        from transpose.formats._tar import zstd_open

        blob = zstd_open(blob)
    with tarfile.open(fileobj=blob, mode="r|*") as tar:
        return {m.name: m for m in tar}


def _control_text(path: Path) -> str:
    members = _ar_members(path)
    name = next(n for n in members if n.startswith("control.tar"))
    with tarfile.open(fileobj=io.BytesIO(members[name]), mode="r:*") as tar:
        fh = tar.extractfile("./control")
        assert fh is not None
        return fh.read().decode()


# ── reading real dpkg-deb output ────────────────────────────────────────────


@pytest.mark.parametrize("comp", ["gzip", "xz", "zstd"])
def test_reads_dpkg_deb_fixture(comp: str, tmp_path: Path) -> None:
    src = FIXTURES / f"hello-fixture_{comp}.deb"
    assert detect(src) is Format.DEB
    pkg = READER.read(src, tmp_path / "stage" / "root")
    assert (pkg.name, pkg.epoch, pkg.version, pkg.release) == (
        "hello-fixture",
        1,
        "2.10",
        "3ubuntu1",
    )
    assert pkg.arch == "x86_64"
    assert pkg.source_format is Format.DEB
    assert pkg.summary == "Say hello (fixture)"
    assert pkg.description == "A tiny test package built with dpkg-deb.\n\nSecond paragraph."
    assert pkg.maintainer == "Fixture Maker <fixtures@example.org>"
    assert pkg.url == "https://example.org/hello"
    assert pkg.group == "utils"
    rel = {r: [str(d) for d in ds] for r, ds in pkg.relations.items()}
    assert rel[Relation.DEPENDS] == [
        "dpkg >= 1.19.0",  # from Pre-Depends
        "libc6 >= 2.34",
        "bash | dash",
        "python3 < 3.14",  # "<<" -> "<", ":any" dropped with a note
    ]
    assert rel[Relation.RECOMMENDS] == ["less"]
    assert rel[Relation.SUGGESTS] == ["hello-doc = 1:2.10-3ubuntu1"]
    assert rel[Relation.PROVIDES] == ["greeter = 2.10"]
    assert rel[Relation.CONFLICTS] == ["hello-legacy < 2.0"]
    assert rel[Relation.BREAKS] == ["hello-old <= 1.9"]
    assert rel[Relation.REPLACES] == ["hello-legacy > 0.1"]
    assert [f.path for f in pkg.config_files()] == ["/etc/hello/hello.conf"]
    present = pkg.scripts.present()
    assert sorted(present) == ["post_install", "post_remove", "pre_install", "pre_remove"]
    assert present["post_install"] == '#!/bin/sh\nset -e\necho postinst "$@"\n'
    assert pkg.scripts.interpreter == "/bin/sh"
    by_path = {f.path: f for f in pkg.files}
    assert by_path["/usr/bin/hi"].kind is FileKind.SYMLINK
    assert by_path["/usr/bin/hi"].link_target == "hello"
    assert by_path["/usr/bin/hello"].mode == 0o755
    assert all((f.owner, f.group) == ("root", "root") for f in pkg.files)
    assert pkg.payload_root is not None
    assert (pkg.payload_root / "usr/bin/hello").read_text() == "#!/bin/sh\necho hello\n"
    notes = "\n".join(pkg.notes)
    for expected in ("python3:any", "Pre-Depends", "Enhances", "remove-on-upgrade", "triggers"):
        assert expected in notes
    assert "md5sums mismatch" not in notes


def test_md5sums_mismatch_is_reported(tmp_path: Path) -> None:
    control = _ctl()
    md5 = b"00000000000000000000000000000000  usr/bin/tool\n"
    deb = _deb(tmp_path, _tar({"./control": control, "./md5sums": md5}), _payload_tar())
    pkg = READER.read(deb, tmp_path / "st")
    assert any("md5sums mismatch for /usr/bin/tool" in n for n in pkg.notes)


# ── writing, checked with dpkg-deb ──────────────────────────────────────────


def test_file_name(sample_package: Package) -> None:
    assert WRITER.file_name(sample_package, WriteOptions()) == "hello_1.2.3-1_amd64.deb"
    sample_package.epoch = 2
    assert WRITER.file_name(sample_package, WriteOptions()) == "hello_1.2.3-1_amd64.deb"
    sample_package.arch = "noarch"
    sample_package.name = "Hello_World"
    assert WRITER.file_name(sample_package, WriteOptions()) == "hello-world_1.2.3-1_all.deb"


def test_written_control(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    assert out.name == "hello_1.2.3-1_amd64.deb"
    assert list(_ar_members(out)) == ["debian-binary", "control.tar.xz", "data.tar.xz"]
    assert _ar_members(out)["debian-binary"] == b"2.0\n"
    text = _control_text(out)
    assert text.splitlines()[:4] == [
        "Package: hello",
        "Version: 1.2.3-1",
        "Architecture: amd64",
        "Maintainer: Test <test@example.org>",
    ]
    # deb-substvars(5): ceil(size/1024) per file and symlink, one per directory.
    # 3 small files + 1 symlink + 7 directories (/, /etc, /usr, /usr/bin,
    # /usr/share, /usr/share/doc, /usr/share/doc/hello) = 11 KiB.
    assert "Installed-Size: 11\n" in text
    assert "Depends: glibc (>= 2.31), bash | dash\n" in text
    assert "Provides: greeter\n" in text
    assert "Homepage: https://example.org/hello\n" in text
    assert text.endswith("Description: Say hello\n A tiny test package.\n Second line.\n")
    ctl = _control_tar(out)
    assert ctl["./postinst"].mode == 0o755
    assert ctl["./control"].mode == 0o644
    assert all((m.uname, m.gname, m.uid, m.gid) == ("root", "root", 0, 0) for m in ctl.values())
    assert any("license 'MIT'" in n for n in sample_package.notes)


@needs_dpkg
@pytest.mark.parametrize("comp", ["auto", "gzip", "xz", "zstd", "none"])
def test_dpkg_deb_accepts_output(sample_package: Package, tmp_path: Path, comp: str) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path, compression=comp))
    info = _dpkg_deb("--info", str(out))
    assert "new Debian package, version 2.0." in info
    assert " Package: hello\n" in info
    for line in ("conffiles", "md5sums", "control"):
        assert line in info
    assert "*  postinst" in info  # dpkg-deb marks executable control members with '*'
    contents = _dpkg_deb("--contents", str(out))
    lines = contents.splitlines()
    assert all(" root/root " in ln for ln in lines)
    assert any(ln.startswith("-rw-r--r-- root/root") and "./etc/hello.conf" in ln for ln in lines)
    assert any(ln.startswith("-rwxr-xr-x") and ln.endswith("./usr/bin/hello") for ln in lines)
    assert any(ln.startswith("lrwxrwxrwx") and ln.endswith("./usr/bin/hi -> hello") for ln in lines)
    assert _dpkg_deb("--field", str(out), "Installed-Size").strip() == "11"
    assert _dpkg_deb("--field", str(out), "Version").strip() == "1.2.3-1"


@needs_dpkg
def test_dpkg_deb_rebuilds_extracted_output(sample_package: Package, tmp_path: Path) -> None:
    """dpkg-deb --build runs dpkg's own control-file parser over our output."""
    sample_package.epoch = 1
    sample_package.relations[Relation.CONFLICTS] = [Dependency("oldhello", "<", "1.0")]
    sample_package.relations[Relation.BREAKS] = [Dependency("hello-x", ">", "2")]
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "o"))
    tree = tmp_path / "tree"
    _dpkg_deb("--raw-extract", str(out), str(tree))
    assert (tree / "DEBIAN/conffiles").read_text() == "/etc/hello.conf\n"
    md5 = (tree / "DEBIAN/md5sums").read_text()
    assert "  etc/hello.conf\n" in md5 and "  usr/bin/hello\n" in md5
    assert "usr/bin/hi" not in md5  # symlinks have no md5sum
    assert DPKG_DEB is not None
    done = subprocess.run(
        [DPKG_DEB, "--root-owner-group", "--build", str(tree), str(tmp_path / "re.deb")],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr
    assert "warning" not in done.stderr
    assert _dpkg_deb("--field", str(tmp_path / "re.deb"), "Version").strip() == "1:1.2.3-1"
    fields = _dpkg_deb("--field", str(out), "Conflicts", "Breaks")
    assert "Conflicts: oldhello (<< 1.0)" in fields
    assert "Breaks: hello-x (>> 2)" in fields


def test_unknown_compression(sample_package: Package, tmp_path: Path) -> None:
    with pytest.raises(TransposeError, match="unknown compression"):
        WRITER.write(sample_package, WriteOptions(out_dir=tmp_path, compression="lz4"))


def test_non_root_owner_is_reported(sample_package: Package, tmp_path: Path) -> None:
    sample_package.files = [
        FileEntry(f.path, f.kind, f.mode, "www-data", "www-data", f.size, f.link_target)
        if f.path == "/usr/bin/hello"
        else f
        for f in sample_package.files
    ]
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "o"))
    back = READER.read(out, tmp_path / "st")
    assert all((f.owner, f.group) == ("root", "root") for f in back.files)
    assert any("/usr/bin/hello" in n and "root:root" in n for n in sample_package.notes)


# ── round trip ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("comp", ["gzip", "xz", "zstd", "none"])
def test_round_trip(sample_package: Package, tmp_path: Path, comp: str) -> None:
    sample_package.epoch = 3
    sample_package.relations[Relation.RECOMMENDS] = [Dependency("less")]
    sample_package.relations[Relation.SUGGESTS] = [Dependency("hello-doc", "=", "1.2.3-1")]
    sample_package.relations[Relation.CONFLICTS] = [Dependency("oldhello", "<", "1.0")]
    sample_package.relations[Relation.REPLACES] = [Dependency("oldhello", "<=", "1.0")]
    sample_package.relations[Relation.BREAKS] = [Dependency("hello-x", ">", "2")]
    sample_package.scripts = Scriptlets(
        pre_install="#!/bin/sh\necho pre\n",
        post_install="echo installed\n",
        pre_remove="echo bye\n",
        post_remove="echo gone\n",
    )
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "o", compression=comp))
    assert detect(out) is Format.DEB
    back = READER.read(out, tmp_path / "stage" / "root")
    assert (back.name, back.version, back.release, back.epoch, back.arch) == (
        "hello",
        "1.2.3",
        "1",
        3,
        "x86_64",
    )
    assert back.relations == {rel: deps for rel, deps in sample_package.relations.items() if deps}
    assert [f.path for f in back.config_files()] == ["/etc/hello.conf"]
    link = next(f for f in back.files if f.path == "/usr/bin/hi")
    assert (link.kind, link.link_target) == (FileKind.SYMLINK, "hello")
    assert back.payload_root is not None
    assert (back.payload_root / "usr/bin/hi").is_symlink()
    assert back.scripts.pre_install == "#!/bin/sh\necho pre\n"
    assert back.scripts.post_install == "#!/bin/sh\necho installed\n"
    assert back.scripts.pre_remove == "#!/bin/sh\necho bye\n"
    assert back.scripts.post_remove == "#!/bin/sh\necho gone\n"
    assert (back.summary, back.description) == (sample_package.summary, sample_package.description)
    assert not any("md5sums mismatch" in n for n in back.notes)


@pytest.mark.parametrize("comp", ["gzip", "xz", "zstd"])
def test_fixture_deb_to_deb(comp: str, tmp_path: Path) -> None:
    pkg = READER.read(FIXTURES / f"hello-fixture_{comp}.deb", tmp_path / "a")
    out = WRITER.write(pkg, WriteOptions(out_dir=tmp_path / "o", compression=comp))
    assert out.name == "hello-fixture_2.10-3ubuntu1_amd64.deb"
    back = READER.read(out, tmp_path / "b")
    assert back.relations == pkg.relations
    assert back.scripts.present() == pkg.scripts.present()
    assert sorted(f.path for f in back.files) == sorted(f.path for f in pkg.files)


# ── names, versions, relations ──────────────────────────────────────────────


def test_debian_name() -> None:
    assert debian_name("Foo_Bar") == "foo-bar"
    assert debian_name("python3.12-Foo+x") == "python3.12-foo+x"
    assert debian_name("--lead") == "lead"
    with pytest.raises(TransposeError):
        debian_name("x")


def test_split_version() -> None:
    assert split_version("1:2.10-3ubuntu1") == (1, "2.10", "3ubuntu1")
    assert split_version("2.10") == (0, "2.10", "")
    assert split_version("1.0-2-3") == (0, "1.0-2", "3")
    with pytest.raises(TransposeError):
        split_version("x:1.0")


def test_parse_relations_ops_and_alternatives() -> None:
    notes: list[str] = []
    deps = parse_relations(
        "a (>> 1), b (<< 2) | c (= 3), d (<= 4),\n e:amd64 (>= 5), f (< 6), g [amd64] <!nocheck>",
        "Depends",
        notes,
    )
    assert [str(d) for d in deps] == ["a > 1", "b < 2 | c = 3", "d <= 4", "e >= 5", "f <= 6", "g"]
    assert any("obsolete operator '<'" in n for n in notes)
    assert any("e:amd64" in n for n in notes)
    assert any("restriction" in n for n in notes)
    notes.clear()
    assert parse_relations("ok, (broken", "Depends", notes) == [Dependency("ok")]
    assert any("could not parse" in n for n in notes)


def test_writer_cleans_foreign_relations(sample_package: Package, tmp_path: Path) -> None:
    sample_package.version = "1.2_rc1"
    sample_package.release = "1.fc43"
    sample_package.relations = {
        Relation.DEPENDS: [
            Dependency("/bin/sh"),
            Dependency("libc.so.6()(64bit)"),
            Dependency("Foo_Lib", ">=", "2.0_1"),
            Dependency("rpmlib(PayloadIsZstd)", "<=", "5.4.18-1"),
            Dependency("x", alternatives=(Dependency("good-alt"),)),
        ],
        Relation.PROVIDES: [Dependency("virt", ">=", "1"), Dependency("exact", "=", "2")],
        Relation.CONFLICTS: [Dependency("one", alternatives=(Dependency("two"),))],
    }
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    assert out.name == "hello_1.2.rc1-1.fc43_amd64.deb"
    text = _control_text(out)
    assert "Version: 1.2.rc1-1.fc43\n" in text
    assert "Depends: foo-lib (>= 2.0.1), good-alt\n" in text
    assert "Provides: virt, exact (= 2)\n" in text
    assert "Conflicts: one, two\n" in text
    notes = "\n".join(sample_package.notes)
    for expected in ("'/bin/sh'", "libc.so.6()(64bit)", "rpmlib(PayloadIsZstd)", "'x'", "Provides"):
        assert expected in notes


def test_version_edge_cases(sample_package: Package, tmp_path: Path) -> None:
    sample_package.version = "2:1-beta"
    sample_package.release = ""
    sample_package.maintainer = ""
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    text = _control_text(out)
    assert "Version: 0:2:1-beta-0\n" in text
    assert "Maintainer" not in text
    assert any("Maintainer field left out" in n for n in sample_package.notes)


def test_version_must_start_with_digit() -> None:
    notes: list[str] = []
    pkg = Package(name="my-pkg", version="git20240101", release="1", arch="aarch64")
    assert debian_version(pkg, notes) == ("0~git20240101-1", "0~git20240101-1")
    assert any("does not start with a digit" in n for n in notes)
    pkg.epoch = 1
    assert debian_version(pkg, [])[0] == "1:0~git20240101-1"
    pkg.version = "1.0"
    notes.clear()
    assert debian_version(pkg, notes)[0] == "1:1.0-1"
    assert notes == []


@needs_dpkg
def test_dpkg_deb_rebuilds_snapshot_version(sample_package: Package, tmp_path: Path) -> None:
    """A VCS snapshot version (Arch 'r1234.abc', 'git2024...') must pass dpkg's parser."""
    sample_package.version = "git20240101"
    sample_package.relations[Relation.DEPENDS] = [Dependency("libfoo", ">=", "r1234.abc-2")]
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "o"))
    assert out.name == "hello_0~git20240101-1_amd64.deb"
    tree = tmp_path / "tree"
    _dpkg_deb("--raw-extract", str(out), str(tree))
    assert DPKG_DEB is not None
    done = subprocess.run(
        [DPKG_DEB, "--root-owner-group", "--build", str(tree), str(tmp_path / "re.deb")],
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr
    fields = _dpkg_deb("--field", str(tmp_path / "re.deb"), "Version", "Depends")
    assert "Version: 0~git20240101-1" in fields
    assert "libfoo (>= 0~r1234.abc-2)" in fields


# ── maintainer scripts ──────────────────────────────────────────────────────


def test_scripts_verbatim_without_upgrade_phases() -> None:
    notes: list[str] = []
    s = Scriptlets(pre_install="echo a\n", post_remove="#!/bin/bash\necho b\n")
    out = maintainer_scripts(s, notes)
    assert out == {"preinst": "#!/bin/sh\necho a\n", "postrm": "#!/bin/bash\necho b\n"}


def test_scripts_split_by_phase() -> None:
    notes: list[str] = []
    s = Scriptlets(
        pre_install="echo pi\n",
        pre_upgrade="echo pu\n",
        post_install="echo i\n",
        post_upgrade="#!/usr/bin/python3\nprint('u')\n",
        pre_remove="echo r\n",
    )
    out = maintainer_scripts(s, notes)
    assert sorted(out) == ["postinst", "preinst", "prerm"]
    assert "install)\n(\necho pi\n)" in out["preinst"]
    assert "upgrade)\n(\necho pu\n)" in out["preinst"]
    assert out["postinst"].count("configure)") == 1
    assert 'if [ -z "${2:-}" ]; then\n(\necho i\n)\nelse\n' in out["postinst"]
    assert "/usr/bin/python3 - \"$@\" <<'TRANSPOSE_SCRIPT_EOF'\n" in out["postinst"]
    assert "remove)" in out["prerm"]
    sh = shutil.which("sh")
    if sh is not None:  # parse-only syntax check of our own generated text
        for body in out.values():
            subprocess.run([sh, "-n"], input=body, text=True, check=True)


def test_scripts_from_other_formats_get_an_arguments_note() -> None:
    notes: list[str] = []
    maintainer_scripts(Scriptlets(post_install="echo $1\n"), notes, Format.RPM)
    assert any("from rpm" in n and "$1" in n for n in notes)
    notes.clear()
    maintainer_scripts(Scriptlets(post_install="echo $1\n"), notes, Format.DEB)
    assert notes == []


@pytest.mark.parametrize(("fresh", "again"), [("false", ""), ("", "false"), ("false", "true")])
def test_split_postinst_keeps_failure_status(fresh: str, again: str) -> None:
    """The generated dispatcher must not hide a failing body's exit status.

    Runs only transpose's own generated wrapper around the shell builtin
    ``false``/``true``; nothing from a package is executed.
    """
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("no sh")
    s = Scriptlets(post_install=fresh, post_upgrade=again, pre_upgrade="true")
    script = maintainer_scripts(s, [])["postinst"]
    args = ["configure", ""] if fresh == "false" else ["configure", "1.0"]
    done = subprocess.run([sh, "-c", script, "postinst", *args], check=False)
    assert done.returncode != 0


def test_scripts_with_non_path_interpreter_are_dropped() -> None:
    notes: list[str] = []
    assert maintainer_scripts(Scriptlets(post_install="x", interpreter="<lua>"), notes) == {}
    assert any("<lua>" in n for n in notes)


def test_keep_scripts_off(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path, keep_scripts=False))
    assert "./postinst" not in _control_tar(out)
    assert any("keep_scripts" in n for n in sample_package.notes)


# ── other member compressions (hand-built, dpkg-deb cannot write these) ──────


@pytest.mark.parametrize(
    ("suffix", "pack"),
    [
        ("", lambda b: b),
        (".bz2", bz2.compress),
        (".lzma", lambda b: lzma.compress(b, format=lzma.FORMAT_ALONE)),
    ],
)
def test_reads_other_data_compressions(
    suffix: str, pack: Callable[[bytes], bytes], tmp_path: Path
) -> None:
    deb = _deb(tmp_path, _tar({"./control": _ctl()}), pack(_payload_tar()), data_suffix=suffix)
    pkg = READER.read(deb, tmp_path / "st")
    assert pkg.name == "tool"
    assert pkg.arch == "noarch"
    assert pkg.payload_root is not None
    assert (pkg.payload_root / "usr/bin/tool").read_bytes() == b"#!/bin/sh\n"


# ── hostile and malformed input ─────────────────────────────────────────────


def _ctl(extra: str = "") -> bytes:
    return f"Package: tool\nVersion: 1.0\nArchitecture: all\n{extra}Description: t\n".encode()


def _tar(files: dict[str, bytes], extra: Callable[[tarfile.TarFile], None] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tar:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o755
            tar.addfile(ti, io.BytesIO(data))
        if extra is not None:
            extra(tar)
    return buf.getvalue()


def _payload_tar(extra: Callable[[tarfile.TarFile], None] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        ti = tarfile.TarInfo("./usr/bin/tool")
        ti.size = 10
        ti.mode = 0o755
        tar.addfile(ti, io.BytesIO(b"#!/bin/sh\n"))
        if extra is not None:
            extra(tar)
    return buf.getvalue()


def _deb(
    tmp: Path,
    control: bytes,
    data: bytes,
    *,
    data_suffix: str = "",
    members: list[tuple[str, bytes]] | None = None,
) -> Path:
    parts = members or [
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz", control),
        ("data.tar" + data_suffix, data),
    ]
    blob = bytearray(b"!<arch>\n")
    for name, body in parts:
        blob += _ar_header(name, len(body), 0) + body + (b"\n" if len(body) & 1 else b"")
    path = tmp / "t.deb"
    path.write_bytes(bytes(blob))
    return path


def _member(name: str, kind: bytes, link: str = "") -> Callable[[tarfile.TarFile], None]:
    def add(tar: tarfile.TarFile) -> None:
        ti = tarfile.TarInfo(name)
        ti.type = kind
        ti.linkname = link
        ti.mode = 0o644
        data = b"x" if kind == tarfile.REGTYPE else b""
        ti.size = len(data)
        tar.addfile(ti, io.BytesIO(data))

    return add


@pytest.mark.parametrize(
    "extra",
    [
        _member("./../../escape", tarfile.REGTYPE),
        _member("./usr/../../escape", tarfile.REGTYPE),
        _member("./dev/evil", tarfile.CHRTYPE),
        _member("./dev/blk", tarfile.BLKTYPE),
        _member("./run/fifo", tarfile.FIFOTYPE),
        _member("./usr/shadow", tarfile.LNKTYPE, "../../etc/shadow"),
    ],
    ids=["dotdot", "nested-dotdot", "chardev", "blockdev", "fifo", "hardlink-escape"],
)
def test_hostile_data_member(extra: Callable[[tarfile.TarFile], None], tmp_path: Path) -> None:
    deb = _deb(tmp_path, _tar({"./control": _ctl()}), _payload_tar(extra))
    with pytest.raises(UnsafePackageError):
        READER.read(deb, tmp_path / "st")


def test_symlink_then_write_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()

    def extra(tar: tarfile.TarFile) -> None:
        _member("./usr/lib", tarfile.SYMTYPE, str(outside))(tar)
        _member("./usr/lib/planted", tarfile.REGTYPE)(tar)

    deb = _deb(tmp_path, _tar({"./control": _ctl()}), _payload_tar(extra))
    with pytest.raises(UnsafePackageError):
        READER.read(deb, tmp_path / "st")
    assert not (outside / "planted").exists()


def test_hostile_control_member(tmp_path: Path) -> None:
    control = _tar({"./control": _ctl(), "./../../evil": b"x"})
    deb = _deb(tmp_path, control, _payload_tar())
    with pytest.raises(UnsafePackageError):
        READER.read(deb, tmp_path / "st")
    assert not (tmp_path / "evil").exists()


@pytest.mark.parametrize(
    ("members", "match"),
    [
        ([("control.tar.gz", b""), ("debian-binary", b"2.0\n")], "first ar member"),
        ([("debian-binary", b"3.0\n"), ("control.tar.gz", b""), ("data.tar", b"")], "3.0"),
        ([("debian-binary", b"2.0\n"), ("data.tar", b""), ("control.tar.gz", b"")], "unexpected"),
        ([("debian-binary", b"2.0\n"), ("control.tar.gz", b"")], "missing"),
        (
            [("debian-binary", b"2.0\n"), ("control.tar.lz4", b""), ("data.tar", b"")],
            "unexpected",
        ),
    ],
)
def test_malformed_layout(members: list[tuple[str, bytes]], match: str, tmp_path: Path) -> None:
    deb = _deb(tmp_path, b"", b"", members=members)
    with pytest.raises(TransposeError, match=match):
        READER.read(deb, tmp_path / "st")


def test_truncated_archive(tmp_path: Path) -> None:
    deb = _deb(tmp_path, _tar({"./control": _ctl()}), _payload_tar())
    deb.write_bytes(deb.read_bytes()[:-200])
    with pytest.raises(TransposeError, match="past the end"):
        READER.read(deb, tmp_path / "st")


def test_underscore_and_trailing_members_are_tolerated(tmp_path: Path) -> None:
    members = [
        ("debian-binary", b"2.0\n"),
        ("_gpgorigin", b"sig"),
        ("control.tar.gz", _tar({"./control": _ctl()})),
        ("data.tar", _payload_tar()),
        ("extra", b"later"),
    ]
    pkg = READER.read(_deb(tmp_path, b"", b"", members=members), tmp_path / "st")
    assert pkg.name == "tool"
    assert any("'extra'" in n for n in pkg.notes)


def test_missing_control_file(tmp_path: Path) -> None:
    deb = _deb(tmp_path, _tar({"./md5sums": b""}), _payload_tar())
    with pytest.raises(TransposeError, match="no control file"):
        READER.read(deb, tmp_path / "st")


def test_sniff_rejects_other_ar(tmp_path: Path) -> None:
    other = tmp_path / "lib.a"
    other.write_bytes(b"!<arch>\n" + _ar_header("foo.o", 2, 0) + b"xx")
    assert not READER.sniff(other, other.read_bytes())


# The tests below run only transpose's own generated dispatchers around shell
# builtins (echo, false, true); nothing from a package is executed.


def _run(script: str, *args: str) -> subprocess.CompletedProcess[str]:
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("no sh")
    return subprocess.run(
        [sh, "-c", script, "maint", *args], capture_output=True, text=True, check=False
    )


@pytest.mark.parametrize("source", [Format.ARCH, Format.APK])
def test_phase_sources_are_guarded_without_upgrade_scripts(source: Format) -> None:
    """Arch/Alpine run pre_remove/post_remove only on removal, post_install only
    on first install; dpkg also calls prerm/postrm/postinst on every upgrade."""
    s = Scriptlets(
        post_install="echo add-user\n",
        pre_remove="echo del-user\n",
        post_remove="echo wipe-state\n",
    )
    out = maintainer_scripts(s, [], source)
    assert "remove)\n(\necho del-user\n)" in out["prerm"]
    assert "remove)\n(\necho wipe-state\n)" in out["postrm"]
    assert 'if [ -z "${2:-}" ]; then\n(\necho add-user\n)' in out["postinst"]
    for name in ("prerm", "postrm"):
        up = _run(out[name], "upgrade", "2.0")
        assert up.returncode == 0 and up.stdout == ""
    assert _run(out["prerm"], "remove").stdout == "del-user\n"
    assert _run(out["postrm"], "remove").stdout == "wipe-state\n"
    assert _run(out["postinst"], "configure", "").stdout == "add-user\n"
    assert _run(out["postinst"], "configure", "1.0").stdout == ""


def test_env_shebang_runs_the_named_program() -> None:
    s = Scriptlets(post_install='#!/usr/bin/env sh\necho "arg=$1"\n', pre_upgrade="true\n")
    out = maintainer_scripts(s, [])
    assert "env -" not in out["postinst"]
    done = _run(out["postinst"], "configure", "")
    assert done.returncode == 0, done.stderr
    assert done.stdout == "arg=configure\n"


def test_env_shebang_with_shell_options_reads_body_from_stdin() -> None:
    s = Scriptlets(
        post_install='#!/usr/bin/env bash -o pipefail\nfalse | true\necho "rc=$? $1"\n',
        pre_upgrade="true\n",
    )
    out = maintainer_scripts(s, [])
    assert "bash -o pipefail -s -- \"$@\" <<'TRANSPOSE_SCRIPT_EOF'\n" in out["postinst"]
    if shutil.which("bash") is None:
        pytest.skip("no bash")
    done = _run(out["postinst"], "configure", "")
    assert done.stdout == "rc=1 configure\n", done.stderr


def test_shebang_errexit_is_kept() -> None:
    s = Scriptlets(pre_remove="#!/bin/sh -e\nfalse\necho still-ran\n")
    out = maintainer_scripts(s, [], Format.ARCH)
    done = _run(out["prerm"], "remove")
    assert done.returncode != 0
    assert "still-ran" not in done.stdout


def test_unusable_env_shebang_is_dropped() -> None:
    notes: list[str] = []
    out = maintainer_scripts(Scriptlets(pre_remove="#!/usr/bin/env\necho x\n"), notes, Format.APK)
    assert out == {}
    assert any("unusable interpreter" in n for n in notes)


def test_reader_interpreter_from_shebang() -> None:
    assert _interpreter("#!/usr/bin/env bash\necho\n") == "/usr/bin/env bash"
    assert _interpreter("#!/usr/bin/env -S python3 -u\n") == "/usr/bin/env python3"
    assert _interpreter("#!/bin/sh -e\nset -x\n") == "/bin/sh"
    assert _interpreter("echo no shebang\n") == ""


@pytest.mark.parametrize(
    ("name", "args", "expected"),
    [
        ("preinst", ["install"], "n=1\n"),
        ("preinst", ["upgrade", "1.0"], "n=2\n"),
        ("preinst", ["abort-upgrade", "1.0"], ""),
        ("postinst", ["configure", ""], "n=1\n"),
        ("postinst", ["configure", "1.0"], "n=2\n"),
        ("postinst", ["abort-remove"], ""),
        ("prerm", ["remove"], "n=0\n"),
        ("prerm", ["upgrade", "2.0"], "n=1\n"),
        ("prerm", ["failed-upgrade", "2.0"], ""),
        ("postrm", ["remove"], "n=0\n"),
        ("postrm", ["upgrade", "2.0"], "n=1\n"),
        ("postrm", ["purge"], ""),
    ],
)
def test_rpm_scriptlets_see_rpm_count(name: str, args: list[str], expected: str) -> None:
    """RPM bodies test $1 as an instance count (Fedora %systemd_post: [ $1 -eq 1 ])."""
    body = 'echo "n=$1"\n'
    s = Scriptlets(pre_install=body, post_install=body, pre_remove=body, post_remove=body)
    notes: list[str] = []
    out = maintainer_scripts(s, notes, Format.RPM)
    done = _run(out[name], *args)
    assert done.returncode == 0, done.stderr
    assert done.stdout == expected


@pytest.mark.parametrize(
    ("group", "expected"),
    [
        ("utils", "utils"),
        ("Net", "net"),
        ("contrib/games", "contrib/games"),
        ("non-free-firmware/kernel", "non-free-firmware/kernel"),
        ("main/libs", "libs"),
        ("Applications/System", ""),
        ("System Environment/Base", ""),
        ("universe/net", ""),
        ("", ""),
    ],
)
def test_debian_section(group: str, expected: str) -> None:
    assert debian_section(group) == expected


def test_rpm_group_is_not_written_as_section(sample_package: Package, tmp_path: Path) -> None:
    sample_package.group = "Applications/System"
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    assert "Section:" not in _control_text(out)
    assert any("'Applications/System' is not a Debian section" in n for n in sample_package.notes)


@pytest.mark.parametrize("source", [Format.RPM, Format.ARCH])
def test_obsoletes_become_replaces_and_breaks(sample_package: Package, source: Format) -> None:
    sample_package.source_format = source
    sample_package.relations[Relation.REPLACES] = [Dependency("fixture-legacy", "<=", "1.9")]
    notes: list[str] = []
    control = WRITER.control_text(sample_package, 1, notes)
    assert "Replaces: fixture-legacy (<= 1.9)\n" in control
    assert "Breaks: fixture-legacy (<= 1.9)\n" in control
    assert any("also written as Breaks" in n for n in notes)


def test_deb_replaces_stay_alone_from_deb(sample_package: Package) -> None:
    sample_package.source_format = Format.DEB
    sample_package.relations[Relation.REPLACES] = [Dependency("old", "<", "2")]
    assert "Breaks:" not in WRITER.control_text(sample_package, 1, [])
