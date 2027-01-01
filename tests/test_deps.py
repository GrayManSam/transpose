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
    assert rows["/bin/sh"].target == D(_shell("ubuntu:24.04"))
    assert rows["libssl.so.3()(64bit)"].target == D("libssl3t64")
    # same upstream (OpenSSL): lower bound carried, epoch and release removed
    assert rows["openssl-libs >= 1:3.0.7-1.fc43"].target == D("libssl3t64", ">=", "3.0.7")
    weird = rows["python3dist(requests)"]
    assert weird.target is None and weird.how == "unmapped" and weird.note
    assert rows["somethingweird"].how == "identity"
    assert rows["libx.so.1()(64bit)"].how == "dropped"
    assert rows["x-tools"].target == D("x-tools")
    assert [str(d) for d in pkg.relations[Relation.DEPENDS]] == [
        _shell("ubuntu:24.04"),
        "libssl3t64",
        "somethingweird",
    ]  # deduplicated: both OpenSSL rows give libssl3t64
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


def test_soname_evidence_on_musl_target(tmp_path: Path) -> None:
    pkg = _elf_package(tmp_path, ("libc.so.6",))
    rows = map_relations(pkg, distros.get("alpine:3.21"))
    libc = next(r for r in rows if r.source.name == "libc.so.6")
    assert libc.how == "missing" and "Alpine" in libc.note


def test_tarball_source_searches_every_family() -> None:
    _pkg, rows = _map(Format.TARBALL, [D("libc6", ">=", "2.34"), D("openssl-libs")], "arch:rolling")
    assert rows["libc6 >= 2.34"].target == D("glibc", ">=", "2.34")
    assert rows["openssl-libs"].how == "table"
