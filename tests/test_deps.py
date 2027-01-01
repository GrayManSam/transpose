from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_deps_elfgen import build_elf
from transpose import distros
from transpose.deps import (
    MappingResult,
    Overrides,
    map_relations,
    scan_payload,
    table_key,
    upper_bound,
    upstream_version,
)
from transpose.deps.tables import tables
from transpose.model import (
    Dependency,
    FileEntry,
    FileKind,
    Format,
    Package,
    Relation,
    TransposeError,
)

D = Dependency
FAMILIES = ("debian", "fedora", "suse", "arch", "alpine")


def _map(
    fmt: Format | None,
    deps: list[Dependency],
    to: str,
    overrides: Overrides | None = None,
    provides: list[Dependency] | None = None,
) -> tuple[Package, dict[str, MappingResult]]:
    rel: dict[Relation, list[Dependency]] = {Relation.DEPENDS: deps}
    if provides:
        rel[Relation.PROVIDES] = provides
    pkg = Package(name="x", version="1", source_format=fmt, relations=rel)
    rows = map_relations(pkg, distros.get(to), overrides)
    return pkg, {str(r.source): r for r in rows}


def _shell(to: str) -> str:
    t = tables()
    return t.candidates(t.commands["cmd:sh"], distros.get(to))[0]


# --- the tables ---------------------------------------------------------------


def test_tables_cover_150_libraries_in_every_family() -> None:
    sonames = tables().sonames
    assert len(sonames) >= 150
    for fam in FAMILIES:
        assert sum(1 for row in sonames.values() if row.get(fam)) >= 150, fam


def test_every_column_is_a_known_release_or_family_and_has_a_source() -> None:
    import json
    from importlib import resources

    data = json.loads(
        resources.files("transpose.deps").joinpath("data/sonames.json").read_text("utf-8")
    )
    assert data["_source"]
    keys = {d.key for d in distros.all_distros()}
    assert set(data["sources"]) <= keys
    for section in ("sonames", "commands"):
        for row in data[section].values():
            for column in row:
                assert column in FAMILIES or column in data["sources"], column
    for name in ("rules.json", "compat.json", "elf.json"):
        doc = json.loads(resources.files("transpose.deps").joinpath(f"data/{name}").read_text())
        assert doc["_source"], name


def test_release_keyed_names_t64_transition() -> None:
    t = tables()
    row = t.sonames["libssl.so.3"]
    assert t.candidates(row, distros.get("debian:12")) == ["libssl3"]
    assert t.candidates(row, distros.get("debian:13")) == ["libssl3t64"]
    assert t.candidates(row, distros.get("ubuntu:24.04")) == ["libssl3t64"]
    assert t.candidates(row, distros.get("mint:22")) == ["libssl3t64"]  # alias of 24.04
    assert t.candidates(row, distros.get("debian:11")) == []  # bullseye has OpenSSL 1.1


def test_openssl_1_1_keyed_by_release() -> None:
    _pkg, rows = _map(Format.RPM, [D("libssl.so.1.1()(64bit)")], "debian:11")
    assert rows["libssl.so.1.1()(64bit)"].target == D("libssl1.1")
    _pkg, rows = _map(Format.RPM, [D("libssl.so.1.1()(64bit)")], "debian:12")
    assert rows["libssl.so.1.1()(64bit)"].how == "unmapped"  # bookworm has only OpenSSL 3
    pkg, _rows = _map(Format.RPM, [D("openssl-libs", ">=", "1:1.1.1k")], "debian:11")
    assert pkg.relations[Relation.DEPENDS] == [D("libssl1.1", ">=", "1.1.1")]
    pkg, _rows = _map(Format.DEB, [D("libssl1.1")], "rhel:9")
    assert pkg.relations[Relation.DEPENDS] == [D("compat-openssl11")]


@pytest.mark.parametrize(
    "dep,key",
    [
        (D("libz.so.1()(64bit)"), "libz.so.1"),
        (D("libc.so.6(GLIBC_2.34)(64bit)"), "libc.so.6"),
        (D("so:libz.so.1"), "libz.so.1"),
        (D("cmd:sh"), "cmd:sh"),
        (D("libz.so", "=", "1-64"), "libz.so.1"),
        (D("/bin/sh"), "cmd:sh"),
        (D("/usr/bin/python3"), "cmd:python3"),
        (D("/etc/foo"), ""),
        (D("perl(Foo::Bar)"), ""),
        (D("zlib"), ""),
    ],
)
def test_table_key(dep: Dependency, key: str) -> None:
    assert table_key(dep) == key


@pytest.mark.parametrize(
    "version,up",
    [("1:2.9.14+dfsg-1.3", "2.9.14"), ("3.0.7-1.fc43", "3.0.7"), ("2.34", "2.34"), ("abc", "")],
)
def test_upstream_version(version: str, up: str) -> None:
    assert upstream_version(version) == up


@pytest.mark.parametrize(
    "version,up",
    [("1:3.0.7-1", "3.0.7"), ("1.2+dfsg-3", "1.2"), ("3.0.7~rc1", ""), ("1:2.0~beta-1", "")],
)
def test_upper_bound_never_widens(version: str, up: str) -> None:
    assert upper_bound(version) == up


# --- map_relations order ------------------------------------------------------


def test_rpm_to_ubuntu() -> None:
    pkg, rows = _map(
        Format.RPM,
        [
            D("rpmlib(CompressedFileNames)", "<=", "3.0.4-1"),
            D("config(x)", "=", "1-1"),
            D("/bin/sh"),
            D("libssl.so.3()(64bit)"),
            D("openssl-libs", ">=", "1:3.0.7-1.fc43"),
            D("python3dist(requests)"),
            D("somethingweird"),
        ],
        "ubuntu:24.04",
        provides=[D("libx.so.1()(64bit)"), D("x-tools")],
    )
    assert rows["rpmlib(CompressedFileNames) <= 3.0.4-1"].how == "dropped"
    assert rows["config(x) = 1-1"].target is None
    # Ubuntu's /bin/sh provider (dash) is Essential: no dependency needed (Policy 3.5)
    assert _shell("ubuntu:24.04") == "dash"
    assert rows["/bin/sh"].target is None and rows["/bin/sh"].how == "dropped"
    assert rows["libssl.so.3()(64bit)"].target == D("libssl3t64")
    # same upstream (OpenSSL): lower bound carried, epoch and release removed
    assert rows["openssl-libs >= 1:3.0.7-1.fc43"].target == D("libssl3t64", ">=", "3.0.7")
    weird = rows["python3dist(requests)"]
    assert weird.target is None and weird.how == "unmapped" and weird.note
    assert rows["somethingweird"].how == "identity"
    assert rows["libx.so.1()(64bit)"].how == "dropped"
    assert rows["x-tools"].target == D("x-tools")
    assert [str(d) for d in pkg.relations[Relation.DEPENDS]] == [
        "libssl3t64 >= 3.0.7",
        "somethingweird",
    ]  # both OpenSSL rows give libssl3t64: the bound one stands for the bare one
    assert pkg.relations[Relation.PROVIDES] == [D("x-tools")]


def test_deb_to_fedora_versions_and_machinery() -> None:
    _pkg, rows = _map(
        Format.DEB,
        [
            D("libc6", ">=", "2.34"),
            D("zlib1g", ">=", "1:1.2.0"),
            D("libgtk-3-0t64", "=", "3.24.41-4"),
            D("debconf", alternatives=(D("debconf-2.0"),)),
        ],
        "fedora:43",
    )
    assert rows["libc6 >= 2.34"].target == D("glibc", ">=", "2.34")
    zlib = rows["zlib1g >= 1:1.2.0"]  # Fedora's provider is zlib-ng: another project
    assert zlib.target == D("zlib-ng-compat") and "not carried" in zlib.note
    gtk = rows["libgtk-3-0t64 = 3.24.41-4"]
    assert gtk.target == D("gtk3") and "across formats" in gtk.note
    deb = rows["debconf | debconf-2.0"]
    assert deb.target is None and deb.how == "dropped"


def test_same_format_keeps_constraints_and_renames_by_release() -> None:
    _pkg, rows = _map(
        Format.DEB,
        [D("libssl3", ">=", "3.0.2-0ubuntu1"), D("my-own-pkg", "<", "2")],
        "ubuntu:24.04",
    )
    assert rows["libssl3 >= 3.0.2-0ubuntu1"].target == D("libssl3t64", ">=", "3.0.2-0ubuntu1")
    own = rows["my-own-pkg < 2"]
    assert own.how == "identity" and own.target == D("my-own-pkg", "<", "2")


def test_unmapped_soname_is_reported_not_kept_in_foreign_syntax() -> None:
    _pkg, rows = _map(Format.RPM, [D("libssl.so.3()(64bit)")], "debian:11")
    row = rows["libssl.so.3()(64bit)"]
    assert row.how == "unmapped" and row.target is None and "Debian 11" in row.note


def test_alternatives_are_mapped_each() -> None:
    _pkg, rows = _map(
        Format.DEB, [D("libssl3t64", alternatives=(D("libgtk-3-0t64"),))], "arch:rolling"
    )
    target = rows["libssl3t64 | libgtk-3-0t64"].target
    assert target is not None
    assert [target.name, *(a.name for a in target.alternatives)] == [
        tables().sonames["libssl.so.3"]["arch"][0],
        "gtk3",
    ]


def _map_rel(
    fmt: Format, rel: Relation, deps: list[Dependency], to: str
) -> tuple[Package, dict[str, MappingResult]]:
    pkg = Package(name="x", version="1", source_format=fmt, relations={rel: deps})
    rows = map_relations(pkg, distros.get(to))
    return pkg, {str(r.source): r for r in rows}


@pytest.mark.parametrize("rel", [Relation.CONFLICTS, Relation.BREAKS, Relation.REPLACES])
def test_negative_relations_rpm_to_deb_never_widen(rel: Relation) -> None:
    pkg, rows = _map_rel(
        Format.RPM,
        rel,
        [
            D("openssl-libs", "<", "1:3.0.7-1"),  # upper bound: reduced, narrower
            D("openssl-libs", "<=", "1:3.0.1~rc1"),  # '~' sorts before the end: cannot reduce
            D("openssl-libs", ">=", "1:3.2"),  # lower bound on a negative: would widen
            D("glibc", "<", "2.30"),  # unversioned would be a conflict with libc6
            D("old-tool"),  # unversioned stays unversioned
        ],
        "debian:12",
    )
    assert rows["openssl-libs < 1:3.0.7-1"].target == D("libssl3", "<", "3.0.7")
    for left in ("openssl-libs <= 1:3.0.1~rc1", "openssl-libs >= 1:3.2"):
        row = rows[left]
        assert row.target is None and row.how == "unmapped"
        assert "left out rather than made unconditional" in row.note
    assert rows["glibc < 2.30"].target == D("libc6", "<", "2.30")
    assert rows["old-tool"].target == D("old-tool")
    assert [str(d) for d in pkg.relations[rel]] == ["libssl3 < 3.0.7", "libc6 < 2.30", "old-tool"]


def test_negative_relations_deb_to_rpm_never_widen() -> None:
    pkg = Package(
        name="x",
        version="1",
        source_format=Format.DEB,
        relations={
            Relation.CONFLICTS: [D("libfoo1", "<", "1.2"), D("zlib1g", "<", "1:1.2.11")],
            Relation.BREAKS: [D("libssl3", "<", "3.0.2-0ubuntu1")],
            Relation.REPLACES: [D("foo-data", "<", "1.0-2"), D("bar", "=", "2.0")],
        },
    )
    rows = {f"{r.relation} {r.source}": r for r in map_relations(pkg, distros.get("fedora:43"))}
    assert rows["conflicts libfoo1 < 1.2"].target == D("libfoo1", "<", "1.2")
    # Fedora's zlib is zlib-ng: zlib's version numbers mean nothing there.
    zlib = rows["conflicts zlib1g < 1:1.2.11"]
    assert zlib.target is None and "another project" in zlib.note
    assert rows["breaks libssl3 < 3.0.2-0ubuntu1"].target == D("openssl-libs", "<", "3.0.2")
    # Replaces becomes Obsoletes in an rpm: an unversioned one would remove foo-data.
    assert rows["replaces foo-data < 1.0-2"].target == D("foo-data", "<", "1.0")
    assert rows["replaces bar = 2.0"].target is None
    assert pkg.relations[Relation.REPLACES] == [D("foo-data", "<", "1.0")]
    assert pkg.relations[Relation.CONFLICTS] == [D("libfoo1", "<", "1.2")]


def test_compat_source_versions_are_not_carried() -> None:
    _pkg, rows = _map(Format.RPM, [D("zlib-ng-compat", ">=", "2.1")], "debian:12")
    row = rows["zlib-ng-compat >= 2.1"]  # zlib-ng 2.1 is not zlib 2.1
    assert row.target == D("zlib1g") and "other project" in row.note


def test_name_split_on_the_target_keeps_every_tied_package() -> None:
    # libssl3t64 ships libssl.so.3 and libcrypto.so.3; Alpine splits them.
    pkg, rows = _map(Format.DEB, [D("libssl3t64", ">=", "3.0.0")], "alpine:3.21")
    t = tables()
    alpine = distros.get("alpine:3.21")
    want = {t.candidates(t.sonames[s], alpine)[0] for s in ("libssl.so.3", "libcrypto.so.3")}
    assert len(want) == 2
    assert {d.name for d in pkg.relations[Relation.DEPENDS]} == want
    assert all(d.version == "3.0.0" for d in pkg.relations[Relation.DEPENDS])


def test_interpreters_map_to_the_package_users_depend_on() -> None:
    pkg, _rows = _map(Format.RPM, [D("python3"), D("/usr/bin/perl")], "debian:12")
    assert [d.name for d in pkg.relations[Relation.DEPENDS]] == ["python3", "perl"]
    # The file owners are still recognised coming from Debian.
    pkg, _rows = _map(Format.DEB, [D("python3-minimal"), D("perl-base")], "fedora:43")
    assert [d.name for d in pkg.relations[Relation.DEPENDS]] == ["python3", "perl-interpreter"]


def test_essential_packages_dropped_only_when_unversioned() -> None:
    pkg, rows = _map(
        Format.RPM, [D("/bin/sh"), D("bash", ">=", "5.1"), D("/usr/bin/bash")], "debian:12"
    )
    assert rows["/bin/sh"].how == "dropped" and "Essential" in rows["/bin/sh"].note
    assert rows["/usr/bin/bash"].target is None
    assert pkg.relations[Relation.DEPENDS] == [D("bash", ">=", "5.1")]
    pkg, _rows = _map(Format.DEB, [D("dash")], "fedora:43")  # not Essential on Fedora
    assert pkg.relations[Relation.DEPENDS] == [D("dash")]


def test_user_overrides_win() -> None:
    ov = Overrides.parse(["zlib1g=my-zlib>=1.3", "libfoo1 = foo-libs"], ["debconf", " "])
    assert ov.rename["libfoo1"] == D("foo-libs")
    pkg, rows = _map(Format.DEB, [D("zlib1g", ">=", "1:1.2"), D("debconf")], "fedora:43", ov)
    assert rows["zlib1g >= 1:1.2"].target == D("my-zlib", ">=", "1.3")
    assert rows["zlib1g >= 1:1.2"].how == "user"
    assert rows["debconf"].target is None and rows["debconf"].note == "--drop-dep"
    assert pkg.relations[Relation.DEPENDS] == [D("my-zlib", ">=", "1.3")]


@pytest.mark.parametrize("bad", ["noequals", "=new", "old="])
def test_bad_map_syntax(bad: str) -> None:
    with pytest.raises(TransposeError):
        Overrides.parse([bad])


# --- soname evidence from the payload -----------------------------------------


def _elf_package(tmp_path: Path, needed: tuple[str, ...], fmt: Format = Format.TARBALL) -> Package:
    root = tmp_path / "root"
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/lib").mkdir(parents=True)
    (root / "usr/bin/app").write_bytes(build_elf(needed=needed))
    (root / "usr/lib/libown.so.1").write_bytes(
        build_elf(needed=("libc.so.6",), soname="libown.so.1")
    )
    (root / "usr/bin/run").write_text("#!/bin/sh\n")
    (root / "usr/bin/link").symlink_to("/usr/bin/ls")  # must never be followed
    files = [
        FileEntry("/usr/bin/app", FileKind.FILE, 0o755),
        FileEntry("/usr/lib/libown.so.1", FileKind.FILE, 0o644),
        FileEntry("/usr/bin/run", FileKind.FILE, 0o755),
        FileEntry("/usr/bin/link", FileKind.SYMLINK, 0o777, link_target="/usr/bin/ls"),
    ]
    return Package(name="app", version="1", files=files, payload_root=root, source_format=fmt)


def test_scan_payload(tmp_path: Path) -> None:
    pkg = _elf_package(tmp_path, ("libz.so.1",))
    elves, problems = scan_payload(pkg)
    assert [e.path for e in elves] == ["/usr/bin/app", "/usr/lib/libown.so.1"]
    assert problems == []


def test_soname_evidence_adds_undeclared_libraries(tmp_path: Path) -> None:
    pkg = _elf_package(tmp_path, ("libz.so.1", "libown.so.1", "libc.so.6", "libnowhere.so.7"))
    pkg.relations = {Relation.DEPENDS: [D("libc6")]}
    pkg.source_format = Format.DEB
    rows = map_relations(pkg, distros.get("fedora:43"))
    by = {r.source.name: r for r in rows}
    assert by["libz.so.1"].how == "soname" and by["libz.so.1"].target == D("zlib-ng-compat")
    assert "/usr/bin/app" in by["libz.so.1"].note
    assert by["libnowhere.so.7"].how == "missing" and by["libnowhere.so.7"].target is None
    assert "libown.so.1" not in by  # shipped by the package itself
    assert "libc.so.6" not in by  # covered by the declared libc6 -> glibc
    assert [d.name for d in pkg.relations[Relation.DEPENDS]] == ["glibc", "zlib-ng-compat"]


def test_soname_evidence_ignores_firmware_and_foreign_code(tmp_path: Path) -> None:
    root = tmp_path / "root"
    blobs = {
        "/usr/lib/firmware/dsp.elf": build_elf(bits=32, little=False, machine=22),
        "/usr/lib/other/arm.so": build_elf(machine=183, needed=("libz.so.1",)),
        "/usr/lib/x/obj.o": build_elf(needed=("libbz2.so.1",), elf_type=1),
    }
    files: list[FileEntry] = []
    for path, data in blobs.items():
        (root / path.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
        (root / path.lstrip("/")).write_bytes(data)
        files.append(FileEntry(path, FileKind.FILE, 0o644))
    pkg = Package(
        name="fw", version="1", arch="x86_64", files=files, payload_root=root,
        source_format=Format.RPM,
    )  # fmt: skip
    rows = map_relations(pkg, distros.get("debian:12"))
    assert rows == [] and pkg.relations == {}


def test_soname_evidence_on_musl_target(tmp_path: Path) -> None:
    pkg = _elf_package(tmp_path, ("libc.so.6",))
    rows = map_relations(pkg, distros.get("alpine:3.21"))
    libc = next(r for r in rows if r.source.name == "libc.so.6")
    assert libc.how == "missing" and "Alpine" in libc.note


def _add(pkg: Package, entry: FileEntry, data: bytes | None = None) -> None:
    assert pkg.payload_root is not None
    dest = pkg.payload_root / entry.path.lstrip("/")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if data is not None:
        dest.write_bytes(data)
    pkg.files.append(entry)


def test_a_non_library_file_named_like_a_soname_provides_nothing(tmp_path: Path) -> None:
    pkg = _elf_package(tmp_path, ("libz.so.1",))
    _add(pkg, FileEntry("/usr/share/doc/app/libz.so.1", FileKind.FILE, 0o644), b"notes\n")
    rows = map_relations(pkg, distros.get("fedora:43"))
    assert any(r.source.name == "libz.so.1" and r.how == "soname" for r in rows)


def test_in_package_symlink_to_a_shipped_library_provides_its_name(tmp_path: Path) -> None:
    pkg = _elf_package(tmp_path, ("libown.so.1", "libalias.so.2", "libz.so.1"))
    _add(
        pkg, FileEntry("/usr/lib/libalias.so.2", FileKind.SYMLINK, 0o777, link_target="libown.so.1")
    )
    # a symlink named libz.so.1 that leads nowhere in the package provides nothing
    _add(
        pkg, FileEntry("/usr/lib/libz.so.1", FileKind.SYMLINK, 0o777, link_target="/lib/libz.so.1")
    )
    rows = {r.source.name: r for r in map_relations(pkg, distros.get("fedora:43"))}
    assert "libown.so.1" not in rows and "libalias.so.2" not in rows
    assert rows["libz.so.1"].how == "soname"


@pytest.mark.parametrize("rel", [Relation.SUGGESTS, Relation.CONFLICTS, Relation.RECOMMENDS])
def test_only_depends_cover_a_needed_library(tmp_path: Path, rel: Relation) -> None:
    pkg = _elf_package(tmp_path, ("libz.so.1",), Format.APK)
    pkg.relations = {rel: [D("so:libz.so.1")]}
    rows = map_relations(pkg, distros.get("alpine:3.21"))
    assert any(r.source.name == "libz.so.1" and r.how == "soname" for r in rows)
    assert D("zlib") in pkg.relations[Relation.DEPENDS]


def test_a_dropped_library_is_not_added_back(tmp_path: Path) -> None:
    pkg = _elf_package(tmp_path, ("libz.so.1",))
    rows = map_relations(pkg, distros.get("fedora:43"), Overrides.parse([], ["libz.so.1"]))
    assert not any(r.source.name == "libz.so.1" for r in rows)


def test_every_distinct_bound_survives_dedup() -> None:
    pkg, _rows = _map(Format.DEB, [D("testlib", ">=", "1"), D("testlib", "<", "3")], "debian:12")
    assert pkg.relations[Relation.DEPENDS] == [D("testlib", ">=", "1"), D("testlib", "<", "3")]


def test_bare_and_versioned_rows_for_one_name_keep_the_bound() -> None:
    pkg, _rows = _map(Format.RPM, [D("/sbin/ldconfig"), D("glibc", ">=", "2.34")], "fedora:43")
    assert pkg.relations[Relation.DEPENDS] == [D("glibc", ">=", "2.34")]
    pkg, _rows = _map(
        Format.RPM, [D("glibc"), D("glibc", ">=", "2.34"), D("glibc")], "arch:rolling"
    )
    assert pkg.relations[Relation.DEPENDS] == [D("glibc", ">=", "2.34")]


def test_tarball_source_searches_every_family() -> None:
    _pkg, rows = _map(Format.TARBALL, [D("libc6", ">=", "2.34"), D("openssl-libs")], "arch:rolling")
    assert rows["libc6 >= 2.34"].target == D("glibc", ">=", "2.34")
    assert rows["openssl-libs"].how == "table"


# `rpm -q --requires tree` on Fedora 43 (tree-2.2.1-2.fc43.x86_64), verbatim
TREE_FC43_REQUIRES = """\
libc.so.6()(64bit)
libc.so.6(GLIBC_2.14)(64bit)
libc.so.6(GLIBC_2.2.5)(64bit)
libc.so.6(GLIBC_2.28)(64bit)
libc.so.6(GLIBC_2.3)(64bit)
libc.so.6(GLIBC_2.3.4)(64bit)
libc.so.6(GLIBC_2.33)(64bit)
libc.so.6(GLIBC_2.34)(64bit)
libc.so.6(GLIBC_2.38)(64bit)
libc.so.6(GLIBC_2.4)(64bit)
libc.so.6(GLIBC_ABI_DT_RELR)(64bit)
rpmlib(CompressedFileNames) <= 3.0.4-1
rpmlib(FileDigests) <= 4.6.0-1
rpmlib(PayloadFilesHavePrefix) <= 4.0-1
rpmlib(PayloadIsZstd) <= 5.4.18-1
rtld(GNU_HASH)
"""


@pytest.mark.parametrize("to", ["ubuntu:24.04", "arch:rolling", "debian:13"])
def test_real_fedora_requires_map_without_leftovers(to: str) -> None:
    deps = []
    for line in TREE_FC43_REQUIRES.splitlines():
        name, _, rest = line.partition(" ")
        op, _, version = rest.partition(" ")
        deps.append(D(name, op, version))
    _pkg, rows = _map(Format.RPM, deps, to)
    left = [k for k, r in rows.items() if r.how in ("unmapped", "missing", "identity")]
    assert left == []
    assert rows["rtld(GNU_HASH)"].how == "dropped"


def test_an_or_group_next_to_one_of_its_choices_alone_is_dropped() -> None:
    pkg, _rows = _map(
        Format.RPM, [D("bash", alternatives=(D("dash"),)), D("/bin/sh")], "arch:rolling"
    )
    assert pkg.relations[Relation.DEPENDS] == [D("bash")]
