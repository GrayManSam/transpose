"""rpm reader/writer tests (SPEC §6 U2).

Reader tests run everywhere on committed fixtures built by rpmbuild from
tests/fixtures/rpm/fixture.spec. Writer tests need rpmbuild and are skipped
without it; where rpm is installed its query output is the judge.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from transpose import safety
from transpose.formats import WriteOptions, detect
from transpose.formats import rpm as rpmfmt
from transpose.formats.rpm import READER, WRITER
from transpose.model import (
    Dependency,
    FileEntry,
    FileKind,
    Format,
    MissingToolError,
    Package,
    Relation,
    Scriptlets,
    TransposeError,
    UnsafePackageError,
)

FIXTURES = Path(__file__).parent / "fixtures" / "rpm"
VARIANTS = ["gzip", "xz", "zstd", "none", "v6"]
HAVE_RPM = shutil.which("rpm") is not None
HAVE_RPMBUILD = shutil.which("rpmbuild") is not None
needs_rpm = pytest.mark.skipif(not HAVE_RPM, reason="rpm not installed")
needs_rpmbuild = pytest.mark.skipif(not HAVE_RPMBUILD, reason="rpmbuild not installed")


def fixture(variant: str) -> Path:
    return FIXTURES / f"fixture-{variant}.rpm"


def rpmq(*args: str) -> str:
    return subprocess.run(["rpm", *args], capture_output=True, text=True, check=True).stdout


def by_path(pkg: Package) -> dict[str, FileEntry]:
    return {f.path: f for f in pkg.files}


# ── reader ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("variant", VARIANTS)
def test_read_fixture(variant: str, tmp_path: Path) -> None:
    path = fixture(variant)
    assert detect(path) is Format.RPM
    pkg = READER.read(path, tmp_path / "root")
    assert (pkg.name, pkg.version, pkg.release, pkg.epoch) == ("fixture", "2.5.1", "3.fc43", 1)
    assert pkg.arch == "x86_64"
    assert pkg.summary == "Fixture package for transpose rpm reader tests"
    assert pkg.description.startswith("Fixture package used by")
    assert (pkg.license, pkg.url) == ("MIT AND Apache-2.0", "https://example.org/fixture")
    assert pkg.vendor == "Example Vendor"
    assert pkg.maintainer == "Fixture Packager <pkg@example.org>"
    assert pkg.group == "Applications/System"
    assert pkg.source_format is Format.RPM

    rel = {r: [str(d) for d in ds] for r, ds in pkg.relations.items()}
    assert "glibc >= 2.34" in rel[Relation.DEPENDS]
    assert "bash | dash" in rel[Relation.DEPENDS]
    assert "libfoo.so.1()(64bit)" in rel[Relation.DEPENDS]
    assert any(d.startswith("rpmlib(") and " <= " in d for d in rel[Relation.DEPENDS])
    assert rel[Relation.PROVIDES] == ["fixture-tool = 2.5"]  # self-provides dropped
    assert rel[Relation.CONFLICTS] == ["oldfixture < 2.0"]
    assert rel[Relation.REPLACES] == ["fixture-legacy <= 1.9"]
    assert rel[Relation.RECOMMENDS] == ["fixture-docs"]
    assert rel[Relation.SUGGESTS] == ["fixture-extras > 1"]

    s = pkg.scripts
    assert s.pre_install.strip() == 'echo pre "$1"'
    assert s.post_install.strip() == 'echo post "$1"'
    assert s.pre_remove.strip() == 'echo preun "$1"'
    assert s.post_remove.strip() == "/sbin/ldconfig"
    assert s.interpreter == "/bin/sh"

    f = by_path(pkg)
    assert f["/etc/fixture/fixture.conf"].is_config
    assert f["/etc/fixture/plain.conf"].is_config
    assert not f["/usr/bin/fixture"].is_config
    assert f["/usr/bin/fx"].kind is FileKind.SYMLINK and f["/usr/bin/fx"].link_target == "fixture"
    assert f["/usr/bin/fixture"].mode == 0o755
    helper = f["/usr/libexec/fixture/helper"]
    assert (helper.mode, helper.owner, helper.group) == (0o4750, "root", "wheel")
    libexec = f["/usr/libexec/fixture"]
    assert (libexec.kind, libexec.mode, libexec.owner) == (FileKind.DIR, 0o750, "nobody")
    assert f["/usr/share/fixture/empty"].kind is FileKind.DIR
    assert f["/usr/share/fixture/data-a"].kind is FileKind.FILE
    link = f["/usr/share/fixture/data-b"]
    assert (link.kind, link.link_target) == (FileKind.HARDLINK, "/usr/share/fixture/data-a")
    assert "/usr/share/fixture/ghost.log" not in f

    root = pkg.payload_root
    assert root is not None
    assert (root / "usr/bin/fixture").read_text() == "#!/bin/sh\necho fixture\n"
    assert (root / "usr/share/fixture/data-a").read_text() == "shared data\n"
    assert (root / "usr/share/fixture/data-b").read_text() == "shared data\n"
    assert (root / "usr/bin/fx").is_symlink()
    assert (root / "usr/share/fixture/empty").is_dir()
    assert not (root / "usr/libexec/fixture/helper").stat().st_mode & 0o4000  # setuid not staged

    notes = "\n".join(pkg.notes)
    assert "ghost.log" in notes
    assert "%pretrans" in notes and "triggers" in notes
    assert "Enhances (someshell)" in notes
    assert "/sbin/ldconfig" in notes


@needs_rpm
@pytest.mark.parametrize("variant", VARIANTS)
def test_reader_agrees_with_rpm(variant: str, tmp_path: Path) -> None:
    path = str(fixture(variant))
    pkg = READER.read(Path(path), tmp_path / "root")
    qf = "[%{FILENAMES}\t%{FILEMODES}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\t%{FILEFLAGS}\n]"
    expected = {}
    for line in rpmq("-qp", "--qf", qf, path).splitlines():
        name, mode, user, group, flags = line.split("\t")
        if int(flags) & rpmfmt.FILE_GHOST:
            continue
        expected[name] = (int(mode) & 0o7777, user, group, bool(int(flags) & rpmfmt.FILE_CONFIG))
    got = {f.path: (f.mode, f.owner, f.group, f.is_config) for f in pkg.files}
    assert got == expected


def test_read_from_rpm_sniff_rejects_other(tmp_path: Path) -> None:
    other = tmp_path / "x.rpm"
    other.write_bytes(b"!<arch>\n" + bytes(600))
    assert not READER.sniff(other, other.read_bytes()[:512])


# ── hostile input (synthesised rpms) ─────────────────────────────────────────


def _header(entries: list[tuple[int, int, object]]) -> bytes:
    """Serialise an rpm header the way rpm lays it out (format_header.md)."""
    index = b""
    data = b""
    for tag, typ, value in sorted(entries, key=lambda e: e[0]):
        align = {rpmfmt.T_INT16: 2, rpmfmt.T_INT32: 4, rpmfmt.T_INT64: 8}.get(typ, 1)
        data += b"\x00" * (-len(data) % align)
        off = len(data)
        if typ == rpmfmt.T_STRING:
            assert isinstance(value, str)
            blob, count = value.encode() + b"\x00", 1
        elif typ in (rpmfmt.T_STRING_ARRAY, rpmfmt.T_I18NSTRING):
            assert isinstance(value, list)
            blob, count = b"".join(v.encode() + b"\x00" for v in value), len(value)
        else:
            assert isinstance(value, list)
            fmt = {rpmfmt.T_INT16: "H", rpmfmt.T_INT32: "I", rpmfmt.T_INT64: "Q"}[typ]
            blob, count = struct.pack(f">{len(value)}{fmt}", *value), len(value)
        data += blob
        index += struct.pack(">IIII", tag, typ, off, count)
    intro = rpmfmt.HEADER_MAGIC + b"\x00" * 4 + struct.pack(">II", len(entries), len(data))
    return intro + index + data


def _newc(name: str, mode: int, data: bytes = b"", nlink: int = 1) -> bytes:
    raw = name.encode() + b"\x00"
    fields = [1, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(raw), 0]
    head = b"070701" + b"".join(f"{v:08x}".encode() for v in fields) + raw
    head += b"\x00" * (-len(head) % 4)
    return head + data + b"\x00" * (-len(data) % 4)


def _rpm(
    files: list[tuple[str, int, str]],
    cpio: bytes,
    *,
    source: bool = False,
    lead_type: int = 0,
    inodes: bool = True,
    inode_list: list[int] | None = None,
) -> bytes:
    """A minimal binary rpm: files are (path, mode, linkto); payload is raw cpio."""
    lead = rpmfmt.LEAD_MAGIC + bytes([3, 0]) + struct.pack(">HH", lead_type, 1)
    lead = lead.ljust(rpmfmt.LEAD_SIZE, b"\x00")
    sig = _header([(1000, rpmfmt.T_INT32, [0])])
    sig += b"\x00" * (-len(sig) % 8)
    dirs = sorted({p.rsplit("/", 1)[0] + "/" for p, _m, _l in files})
    entries: list[tuple[int, int, object]] = [
        (rpmfmt.TAG_NAME, rpmfmt.T_STRING, "evil"),
        (rpmfmt.TAG_VERSION, rpmfmt.T_STRING, "1"),
        (rpmfmt.TAG_RELEASE, rpmfmt.T_STRING, "1"),
        (rpmfmt.TAG_ARCH, rpmfmt.T_STRING, "noarch"),
    ]
    if not source:
        entries.append((rpmfmt.TAG_SOURCERPM, rpmfmt.T_STRING, "evil-1-1.src.rpm"))
    if files:
        entries += [
            (
                rpmfmt.TAG_BASENAMES,
                rpmfmt.T_STRING_ARRAY,
                [p.rsplit("/", 1)[1] for p, _, _ in files],
            ),
            (rpmfmt.TAG_DIRNAMES, rpmfmt.T_STRING_ARRAY, dirs),
            (
                rpmfmt.TAG_DIRINDEXES,
                rpmfmt.T_INT32,
                [dirs.index(p.rsplit("/", 1)[0] + "/") for p, _, _ in files],
            ),
            (rpmfmt.TAG_FILEMODES, rpmfmt.T_INT16, [m for _, m, _ in files]),
            (rpmfmt.TAG_FILESIZES, rpmfmt.T_INT32, [0 if m & 0o40000 else 4 for _, m, _ in files]),
            (rpmfmt.TAG_FILELINKTOS, rpmfmt.T_STRING_ARRAY, [link for _, _, link in files]),
        ]
        if inodes:
            numbers = inode_list or list(range(1, len(files) + 1))
            entries.append((rpmfmt.TAG_FILEINODES, rpmfmt.T_INT32, numbers))
    trailer = _newc("TRAILER!!!", 0)
    return lead + sig + _header(entries) + cpio + trailer


def _write(tmp_path: Path, blob: bytes) -> Path:
    p = tmp_path / "evil.rpm"
    p.write_bytes(blob)
    return p


def test_synthetic_rpm_is_readable(tmp_path: Path) -> None:
    blob = _rpm([("/opt/ok", 0o100644, "")], _newc("./opt/ok", 0o100644, b"data"))
    pkg = READER.read(_write(tmp_path, blob), tmp_path / "root")
    assert pkg.name == "evil" and pkg.arch == "noarch"
    assert (tmp_path / "root/opt/ok").read_bytes() == b"data"


def test_no_inode_tag_means_no_hardlinks(tmp_path: Path) -> None:
    files = [("/opt/a", 0o100644, ""), ("/opt/b", 0o100644, "")]
    cpio = _newc("./opt/a", 0o100644, b"aaaa") + _newc("./opt/b", 0o100644, b"bbbb")
    blob = _rpm(files, cpio, inodes=False)
    pkg = READER.read(_write(tmp_path, blob), tmp_path / "root")
    assert [f.kind for f in pkg.files] == [FileKind.FILE, FileKind.FILE]
    assert (tmp_path / "root/opt/b").read_bytes() == b"bbbb"


def test_path_escape_in_header(tmp_path: Path) -> None:
    blob = _rpm([("/opt/../../etc/passwd", 0o100644, "")], b"")
    with pytest.raises(UnsafePackageError):
        READER.read(_write(tmp_path, blob), tmp_path / "root")
    assert not (tmp_path / "etc").exists()


def test_cpio_member_not_in_header(tmp_path: Path) -> None:
    blob = _rpm([("/opt/ok", 0o100644, "")], _newc("./../../tmp/evil", 0o100644, b"data"))
    with pytest.raises(UnsafePackageError):
        READER.read(_write(tmp_path, blob), tmp_path / "root")
    blob = _rpm([("/opt/ok", 0o100644, "")], _newc("./opt/other", 0o100644, b"data"))
    with pytest.raises(UnsafePackageError, match="not in the header"):
        READER.read(_write(tmp_path, blob), tmp_path / "root")


def test_device_node_refused(tmp_path: Path) -> None:
    blob = _rpm([("/dev/evil", 0o20644, "")], _newc("./dev/evil", 0o20644))
    with pytest.raises(UnsafePackageError, match="device"):
        READER.read(_write(tmp_path, blob), tmp_path / "root")


def test_symlink_then_write_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    files = [("/opt/link", 0o120777, str(outside)), ("/opt/link/pwned", 0o100644, "")]
    cpio = _newc("./opt/link", 0o120777, str(outside).encode()) + _newc(
        "./opt/link/pwned", 0o100644, b"data"
    )
    with pytest.raises(UnsafePackageError):
        READER.read(_write(tmp_path, _rpm(files, cpio)), tmp_path / "root")
    assert not (outside / "pwned").exists()


def test_source_rpm_refused(tmp_path: Path) -> None:
    with pytest.raises(TransposeError, match="source rpm"):
        READER.read(_write(tmp_path, _rpm([], b"", source=True)), tmp_path / "root")
    with pytest.raises(TransposeError, match="source rpm"):
        READER.read(_write(tmp_path, _rpm([], b"", lead_type=1)), tmp_path / "root")


def test_truncated_and_oversized(tmp_path: Path) -> None:
    good = fixture("gzip").read_bytes()
    with pytest.raises(TransposeError):
        READER.read(_write(tmp_path, good[:2000]), tmp_path / "a")
    with pytest.raises(TransposeError):
        READER.read(_write(tmp_path, good[: len(good) // 2]), tmp_path / "b")
    huge = bytearray(good)
    huge[96 + 8 : 96 + 12] = struct.pack(">I", 0x7FFFFFFF)  # signature index length
    with pytest.raises(UnsafePackageError, match="refusing"):
        READER.read(_write(tmp_path, bytes(huge)), tmp_path / "c")


def test_huge_file_count_is_refused_before_decoding() -> None:
    # 16 MiB of NULs: every claimed string is empty, so the old code built
    # columns of millions of entries before it looked at a single path
    data = b"\x00" * (16 * 1024**2)
    n = len(data)
    index = {
        tag: (rpmfmt.T_STRING_ARRAY, 0, n)
        for tag in (rpmfmt.TAG_OLDFILENAMES, rpmfmt.TAG_FILEUSERNAME, rpmfmt.TAG_FILELINKTOS)
    }
    with pytest.raises(UnsafePackageError, match="claims"):
        rpmfmt._header_files(rpmfmt._Header(index, data))


def test_column_count_is_checked_before_decoding() -> None:
    data = b"/a\x00/b\x00" + b"\x00" * 400_000
    index = {
        rpmfmt.TAG_OLDFILENAMES: (rpmfmt.T_STRING_ARRAY, 0, 2),
        rpmfmt.TAG_FILEUSERNAME: (rpmfmt.T_STRING_ARRAY, 6, 400_000),
    }
    with pytest.raises(UnsafePackageError, match="has 400000 of 2 values"):
        rpmfmt._header_files(rpmfmt._Header(index, data))


def test_more_strings_than_bytes_is_refused() -> None:
    h = rpmfmt._Header({rpmfmt.TAG_OLDFILENAMES: (rpmfmt.T_STRING_ARRAY, 0, 10)}, b"/a\x00")
    with pytest.raises(TransposeError, match="more strings"):
        h.strings(rpmfmt.TAG_OLDFILENAMES)


def test_payload_size_mismatch(tmp_path: Path) -> None:
    blob = _rpm([("/opt/ok", 0o100644, "")], _newc("./opt/ok", 0o100644, b"toolong"))
    with pytest.raises(UnsafePackageError, match="size"):
        READER.read(_write(tmp_path, blob), tmp_path / "root")


def _link_set(count: int) -> bytes:
    """One inode listed *count* times in the header; the payload carries its data once."""
    files = [(f"/opt/l{k:03d}", 0o100644, "") for k in range(count)]
    return _rpm(files, _newc("./opt/l000", 0o100644, b"data"), inode_list=[7] * count)


def test_hard_link_set_is_staged(tmp_path: Path) -> None:
    pkg = READER.read(_write(tmp_path, _link_set(3)), tmp_path / "root")
    assert [f.kind for f in pkg.files] == [FileKind.FILE, FileKind.HARDLINK, FileKind.HARDLINK]
    assert all((tmp_path / f"root/opt/l{k:03d}").read_bytes() == b"data" for k in range(3))


def test_hard_link_copies_are_charged_to_the_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    small = safety.ExtractBudget
    monkeypatch.setattr(safety, "ExtractBudget", lambda: small(max_total=20))
    with pytest.raises(UnsafePackageError, match="more than 20 bytes"):
        READER.read(_write(tmp_path, _link_set(50)), tmp_path / "bytes")
    monkeypatch.setattr(safety, "ExtractBudget", lambda: small(max_entries=20))
    with pytest.raises(UnsafePackageError, match="more than 20 entries"):
        READER.read(_write(tmp_path, _link_set(50)), tmp_path / "entries")
    staged = [p for p in (tmp_path / "entries").rglob("*") if p.is_file()]
    assert len(staged) <= 20


def test_header_only_symlink_over_directory(tmp_path: Path) -> None:
    files = [("/opt/x/y", 0o40755, ""), ("/opt/x", 0o120777, "elsewhere")]
    with pytest.raises(UnsafePackageError, match="symlink over an existing entry"):
        READER.read(_write(tmp_path, _rpm(files, b"")), tmp_path / "root")


def test_plain_config_is_noted(tmp_path: Path) -> None:
    pkg = READER.read(fixture("v6"), tmp_path / "root")
    plain = [n for n in pkg.notes if "plain %config" in n]
    assert len(plain) == 1 and "/etc/fixture/plain.conf" in plain[0]


# ── writer ───────────────────────────────────────────────────────────────────


def test_file_name(sample_package: Package) -> None:
    assert WRITER.file_name(sample_package, WriteOptions()) == "hello-1.2.3-1.x86_64.rpm"
    sample_package.arch = "noarch"
    sample_package.version = "1.2-rc1"
    assert WRITER.file_name(sample_package, WriteOptions()) == "hello-1.2_rc1-1.noarch.rpm"


def test_missing_rpmbuild(
    sample_package: Package, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(MissingToolError) as err:
        WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    assert err.value.tool == "rpmbuild"
    assert "install" in err.value.hint.lower()


def test_system_dirs_from_data() -> None:
    assert rpmfmt.is_system_dir("/usr/bin")
    assert rpmfmt.is_system_dir("/usr/share/man/man1")
    assert rpmfmt.is_system_dir("/usr/share/locale/de/LC_MESSAGES")
    assert not rpmfmt.is_system_dir("/usr/share/doc/hello")
    assert not rpmfmt.is_system_dir("/opt/hello")


@needs_rpmbuild
@needs_rpm
def test_write_checked_by_rpm(
    sample_package: Package, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "out"))
    assert out.name == "hello-1.2.3-1.x86_64.rpm"
    assert detect(out) is Format.RPM
    assert not (home / "rpmbuild").exists()
    p = str(out)

    assert rpmq("-K", "--nosignature", p).strip().endswith("digests OK")
    info = rpmq("-qip", p)
    for expected in (
        "Name        : hello",
        "Version     : 1.2.3",
        "Release     : 1",
        "Architecture: x86_64",
        "License     : MIT",
        "Summary     : Say hello",
        "URL         : https://example.org/hello",
        "Packager    : Test <test@example.org>",
        "A tiny test package.\nSecond line.",
    ):
        assert expected in info

    listing = rpmq("-qlp", p).split()
    assert listing == [
        "/etc/hello.conf",
        "/usr/bin/hello",
        "/usr/bin/hi",
        "/usr/share/doc/hello",
        "/usr/share/doc/hello/README",
    ]  # /usr, /usr/bin, /etc ... stay with the filesystem package
    qf = "[%{FILENAMES} %{FILEMODES:perms} %{FILEUSERNAME} %{FILEGROUPNAME} %{FILEFLAGS}\n]"
    rows = {r.split()[0]: r.split()[1:] for r in rpmq("-qp", "--qf", qf, p).splitlines()}
    assert rows["/etc/hello.conf"] == ["-rw-r--r--", "root", "root", "17"]  # config|noreplace
    assert rows["/usr/bin/hello"] == ["-rwxr-xr-x", "root", "root", "0"]
    assert rows["/usr/bin/hi"][0].startswith("l")
    assert rows["/usr/share/doc/hello"][0] == "drwxr-xr-x"
    assert rpmq("-qp", "--configfiles", p).split() == ["/etc/hello.conf"]

    scripts = rpmq("-qp", "--scripts", p)
    assert "postinstall scriptlet (using /bin/sh):\necho installed" in scripts
    requires = rpmq("-qp", "--requires", p).splitlines()
    assert "glibc >= 2.31" in requires
    assert "(bash or dash)" in requires
    assert "greeter" in rpmq("-qp", "--provides", p).splitlines()
    assert rpmq("-qp", "--qf", "%{RPMFORMAT}", p) in ("4", "(none)")
    assert rpmq("-qp", "--qf", "%{PAYLOADCOMPRESSOR}", p) == "xz"


@needs_rpmbuild
def test_round_trip_sample(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "out"))
    back = READER.read(out, tmp_path / "back")
    assert (back.name, back.version, back.release, back.arch) == ("hello", "1.2.3", "1", "x86_64")
    assert back.summary == "Say hello"
    assert back.description == "A tiny test package.\nSecond line."
    deps = [str(d) for d in back.relations[Relation.DEPENDS]]
    assert "glibc >= 2.31" in deps and "bash | dash" in deps
    assert [str(d) for d in back.relations[Relation.PROVIDES]] == ["greeter"]
    assert back.scripts.post_install.strip() == "echo installed"
    f = by_path(back)
    assert f["/etc/hello.conf"].is_config
    assert f["/usr/bin/hi"].kind is FileKind.SYMLINK and f["/usr/bin/hi"].link_target == "hello"
    assert back.payload_root is not None
    assert (back.payload_root / "usr/bin/hello").read_text() == "#!/bin/sh\necho hello\n"


@needs_rpmbuild
@pytest.mark.parametrize("compression", ["gzip", "zstd", "none"])
def test_round_trip_fixture(compression: str, tmp_path: Path) -> None:
    src = READER.read(fixture("v6"), tmp_path / "src")
    out = WRITER.write(src, WriteOptions(out_dir=tmp_path / "out", compression=compression))
    assert out.name == "fixture-2.5.1-3.fc43.x86_64.rpm"
    back = READER.read(out, tmp_path / "back")
    assert back.epoch == 1
    assert by_path(back) == by_path(src) | {}  # same manifest, modes, owners, links, mtimes
    for rel in (Relation.CONFLICTS, Relation.REPLACES, Relation.RECOMMENDS, Relation.SUGGESTS):
        assert back.relations[rel] == src.relations[rel]
    assert [d for d in back.relations[Relation.DEPENDS] if not d.name.startswith("rpmlib(")] == [
        d for d in src.relations[Relation.DEPENDS] if not d.name.startswith("rpmlib(")
    ]
    for slot in ("pre_install", "post_install", "pre_remove", "post_remove"):
        assert getattr(back.scripts, slot).strip() == getattr(src.scripts, slot).strip()


@needs_rpmbuild
def test_spec_injection_is_inert(sample_package: Package, tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    sample_package.summary = f"evil %(touch {marker}) %{{name}}"
    sample_package.description = f"line\n%post\ntouch {marker}\n%(touch {marker})"
    sample_package.scripts = Scriptlets(
        post_install=f"echo %s %{{name}} %(touch {marker})\n%files\n"
    )
    # dependency names cannot hold spaces (the model refuses them); ${IFS} stands in
    evil_dep = f"x%(touch${{IFS}}{marker})"
    sample_package.relations[Relation.DEPENDS].append(Dependency(evil_dep))
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "out"))
    assert not marker.exists()
    back = READER.read(out, tmp_path / "back")
    assert back.summary == f"evil %(touch {marker}) %{{name}}"
    assert back.description == f"line\n %post\ntouch {marker}\n %(touch {marker})"
    assert back.scripts.post_install.strip() == f"echo %s %{{name}} %(touch {marker})\n%files"
    assert back.scripts.pre_install == ""
    assert any("indented" in n for n in sample_package.notes)
    assert evil_dep in [d.name for d in back.relations[Relation.DEPENDS]]  # literal, not run


@needs_rpmbuild
def test_bytes_are_untouched(sample_package: Package, tmp_path: Path) -> None:
    """No strip, no debuginfo, no shebang mangling: the payload is copied as is."""
    elf = next((p for p in (Path("/usr/bin/true"), Path("/bin/true")) if p.is_file()), None)
    if elf is None:
        pytest.skip("no ELF binary to copy")
    root = sample_package.payload_root
    assert root is not None
    blob = elf.read_bytes()
    (root / "usr/bin/tool").write_bytes(blob)
    (root / "usr/bin/py").write_text("#!/usr/bin/env python\nprint(1)\n")
    sample_package.files += [
        FileEntry("/usr/bin/tool", FileKind.FILE, 0o755, size=len(blob)),
        FileEntry("/usr/bin/py", FileKind.FILE, 0o755, size=31),
    ]
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "out"))
    assert [p.name for p in (tmp_path / "out").iterdir()] == [out.name]  # no -debuginfo
    back = READER.read(out, tmp_path / "back")
    assert back.payload_root is not None
    assert (back.payload_root / "usr/bin/tool").read_bytes() == blob
    assert (back.payload_root / "usr/bin/py").read_text().startswith("#!/usr/bin/env python\n")


@needs_rpmbuild
@needs_rpm
def test_noarch_and_foreign_arch(sample_package: Package, tmp_path: Path) -> None:
    sample_package.arch = "noarch"
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "a"))
    assert out.name == "hello-1.2.3-1.noarch.rpm"
    assert rpmq("-qp", "--qf", "%{ARCH}", str(out)) == "noarch"
    sample_package.arch = "aarch64"
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "b"))
    assert out.name == "hello-1.2.3-1.aarch64.rpm"
    assert rpmq("-qp", "--qf", "%{ARCH}", str(out)) == "aarch64"


@needs_rpmbuild
@needs_rpm
def test_arch_lifecycle_scripts_are_split(sample_package: Package, tmp_path: Path) -> None:
    sample_package.source_format = Format.ARCH
    sample_package.scripts = Scriptlets(
        post_install="echo fresh\n", post_upgrade="echo upgraded\n", pre_remove="echo bye\n"
    )
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "out"))
    scripts = rpmq("-qp", "--scripts", str(out))
    assert 'if [ "$1" -gt 1 ]; then\n(\necho upgraded\n)\nfi' in scripts
    assert 'if [ "$1" -eq 1 ]; then\n(\necho fresh\n)\nfi' in scripts
    assert 'if [ "$1" -eq 0 ]; then\n(\necho bye\n)\nfi' in scripts


@needs_rpmbuild
@needs_rpm
def test_script_with_other_interpreter_gets_its_own_p(
    sample_package: Package, tmp_path: Path
) -> None:
    sample_package.source_format = Format.RPM
    sample_package.scripts = Scriptlets(
        interpreter="/bin/sh",
        pre_install="#!/usr/bin/perl\nprint 1;\n",
        post_install="echo hi\n",
    )
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "out"))
    scripts = rpmq("-qp", "--scripts", str(out))
    assert "preinstall scriptlet (using /usr/bin/perl):\nprint 1;" in scripts
    assert "postinstall scriptlet (using /bin/sh):\necho hi" in scripts


def test_relation_rpm_cannot_express_is_dropped_with_a_note(sample_package: Package) -> None:
    from transpose.formats.rpm import _relation_lines

    sample_package.relations[Relation.DEPENDS] = [Dependency("a,b"), Dependency("ok")]
    notes: list[str] = []
    lines = _relation_lines(sample_package, notes)
    assert "Requires: ok" in lines and not any("a,b" in line for line in lines)
    assert any("cannot express" in n and "a,b" in n for n in notes)


@needs_rpmbuild
@needs_rpm
def test_deb_relations(sample_package: Package, tmp_path: Path) -> None:
    sample_package.source_format = Format.DEB
    sample_package.relations[Relation.REPLACES] = [Dependency("oldhello"), Dependency("takeover")]
    sample_package.relations[Relation.BREAKS] = [Dependency("oldhello", "<", "1.0")]
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "out"))
    assert rpmq("-qp", "--obsoletes", str(out)).split() == ["oldhello"]
    assert rpmq("-qp", "--conflicts", str(out)).strip() == "oldhello < 1.0"
    assert any("takeover" in n for n in sample_package.notes)


@needs_rpmbuild
@needs_rpm
def test_odd_paths_owners_and_keep_scripts(sample_package: Package, tmp_path: Path) -> None:
    root = sample_package.payload_root
    assert root is not None
    odd = '/opt/x/a b[1]*%x"q\\.txt'
    (root / odd.lstrip("/")).parent.mkdir(parents=True)
    (root / odd.lstrip("/")).write_text("x")
    sample_package.files += [
        FileEntry("/opt/x", FileKind.DIR, 0o750, owner="nobody", group="bad name"),
        FileEntry(odd, FileKind.FILE, 0o2755, size=1),
    ]
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "out", keep_scripts=False))
    qf = "[%{FILENAMES}\t%{FILEMODES:perms}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\n]"
    rows = dict(
        (r.split("\t")[0], r.split("\t")[1:])
        for r in rpmq("-qp", "--qf", qf, str(out)).splitlines()
    )
    assert rows[odd] == ["-rwxr-sr-x", "root", "root"]
    assert rows["/opt/x"] == ["drwxr-x---", "nobody", "root"]
    assert rpmq("-qp", "--scripts", str(out)) == ""
    assert any("keep_scripts" in n for n in sample_package.notes)
    assert any("bad name" in n for n in sample_package.notes)
