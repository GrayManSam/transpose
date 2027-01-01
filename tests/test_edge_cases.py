"""Edge cases and hostile inputs found in the 2027-01-01 core review."""

from __future__ import annotations

import io
import json
import os
import tarfile
from pathlib import Path

import pytest

from transpose import aihelp, convert, distros, safety
from transpose.compat import Report, Verdict
from transpose.formats import WriteOptions
from transpose.formats._tar import stage_members
from transpose.formats.tarball import READER, WRITER
from transpose.model import FileEntry, FileKind, Package, TransposeError, UnsafePackageError


def _tar(members: list[tuple[tarfile.TarInfo, bytes | None]]) -> tarfile.TarFile:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for ti, data in members:
            if data is not None:
                ti.size = len(data)
            t.addfile(ti, io.BytesIO(data) if data is not None else None)
    buf.seek(0)
    return tarfile.open(fileobj=buf, mode="r")


def _ti(
    name: str, kind: bytes = tarfile.REGTYPE, link: str = "", mode: int = 0o644
) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.type = kind
    ti.linkname = link
    ti.mode = mode
    return ti


def _hostile_tarball(
    tmp_path: Path, manifest: dict[str, object], payload: list[tuple[tarfile.TarInfo, bytes | None]]
) -> Path:
    out = tmp_path / "evil.tar.gz"
    with tarfile.open(out, "w:gz") as t:
        data = json.dumps(manifest).encode()
        ti = tarfile.TarInfo("evil/transpose.json")
        ti.size = len(data)
        t.addfile(ti, io.BytesIO(data))
        for m, body in payload:
            m.name = "evil/payload/" + m.name
            if body is not None:
                m.size = len(body)
            t.addfile(m, io.BytesIO(body) if body is not None else None)
    return out


# ── package identity cannot steer output paths ──────────────────────────────


@pytest.mark.parametrize("name", ["../../escape", "a/b", "-rf", "..", "x\x00y", ""])
def test_hostile_names_are_refused(sample_package: Package, tmp_path: Path, name: str) -> None:
    sample_package.name = name
    with pytest.raises(UnsafePackageError):
        safety.check_identity(sample_package)


def test_hostile_version_is_refused(sample_package: Package) -> None:
    sample_package.version = "1/../../x"
    with pytest.raises(UnsafePackageError):
        safety.check_identity(sample_package)


def test_aihelp_file_name_cannot_escape(sample_package: Package, tmp_path: Path) -> None:
    sample_package.name = "../../evil"
    report = Report(distros.get("alpine:3.21"))
    report.add(Verdict.RED, "x")
    with pytest.raises(UnsafePackageError):
        aihelp.write_fix_prompt(sample_package, report, tmp_path / "out")


def test_hostile_name_in_tarball_is_refused_by_pipeline(
    sample_package: Package, tmp_path: Path
) -> None:
    src = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    # rewrite the manifest name inside a copy of the tarball
    evil = tmp_path / "renamed.tar.gz"
    with tarfile.open(src) as old, tarfile.open(evil, "w:gz") as new:
        for m in old.getmembers():
            f = old.extractfile(m) if m.isfile() else None
            data = f.read() if f else None
            if m.name.endswith("transpose.json") and data is not None:
                j = json.loads(data)
                j["name"] = "../../../escaped"
                data = json.dumps(j).encode()
                m.size = len(data)
            new.addfile(m, io.BytesIO(data) if data is not None else None)
    with pytest.raises(UnsafePackageError):
        convert.prepare(evil, "tarball", work_dir=tmp_path)


# ── the writer never reads outside the staged tree ──────────────────────────


def test_manifest_cannot_turn_a_symlink_into_a_file(tmp_path: Path) -> None:
    secret = tmp_path / "host-secret"
    secret.write_text("TOP SECRET")
    manifest = {
        "transpose_manifest": 1,
        "name": "evil",
        "version": "1",
        "release": "1",
        "arch": "noarch",
        "files": [{"path": "/leak", "kind": "file", "mode": 420}],
    }
    payload: list[tuple[tarfile.TarInfo, bytes | None]] = [
        (_ti("leak", tarfile.SYMTYPE, str(secret)), None)
    ]
    src = _hostile_tarball(tmp_path, manifest, payload)
    with pytest.raises(UnsafePackageError):
        pkg = READER.read(src, tmp_path / "stage" / "root")
        WRITER.write(pkg, WriteOptions(out_dir=tmp_path / "out"))


def test_manifest_listing_missing_file_is_a_clean_error(tmp_path: Path) -> None:
    manifest = {
        "transpose_manifest": 1,
        "name": "evil",
        "version": "1",
        "release": "1",
        "arch": "noarch",
        "files": [{"path": "/not-there", "kind": "file", "mode": 420}],
    }
    src = _hostile_tarball(tmp_path, manifest, [])
    with pytest.raises(TransposeError):
        pkg = READER.read(src, tmp_path / "stage" / "root")
        WRITER.write(pkg, WriteOptions(out_dir=tmp_path / "out"))


@pytest.mark.parametrize(
    "bad",
    [
        {"files": [{"path": "/x", "kind": "file", "mode": "rwx"}]},
        {"files": [{"path": "/x", "kind": "bogus", "mode": 420}]},
        {"files": [{"path": "/x", "kind": "file", "mode": 420, "evil": 1}]},
        {"files": "nope"},
        {"relations": {"depends": [{"name": "x", "op": "=~", "version": "1"}]}},
        {"epoch": "one"},
    ],
)
def test_malformed_manifest_is_a_clean_error(tmp_path: Path, bad: dict[str, object]) -> None:
    manifest: dict[str, object] = {
        "transpose_manifest": 1,
        "name": "ok",
        "version": "1",
        "arch": "noarch",
    }
    manifest.update(bad)
    src = _hostile_tarball(tmp_path, manifest, [])
    with pytest.raises(TransposeError):
        READER.read(src, tmp_path / "stage" / "root")


def test_manifest_json_garbage_is_a_clean_error(tmp_path: Path) -> None:
    out = tmp_path / "garbage.tar.gz"
    with tarfile.open(out, "w:gz") as t:
        ti = tarfile.TarInfo("g/transpose.json")
        ti.size = 5
        t.addfile(ti, io.BytesIO(b"{nope"))
    with pytest.raises(TransposeError):
        READER.read(out, tmp_path / "stage" / "root")


def test_manifest_at_top_level_without_directory(tmp_path: Path) -> None:
    out = tmp_path / "flat.tar.gz"
    data = json.dumps(
        {"transpose_manifest": 1, "name": "flat", "version": "1", "arch": "noarch"}
    ).encode()
    with tarfile.open(out, "w:gz") as t:
        ti = tarfile.TarInfo("transpose.json")
        ti.size = len(data)
        t.addfile(ti, io.BytesIO(data))
    pkg = READER.read(out, tmp_path / "stage" / "root")
    assert pkg.name == "flat" and pkg.files == []


# ── staging conflicts are clean errors, not tracebacks ──────────────────────


def test_file_over_directory(tmp_path: Path) -> None:
    t = _tar([(_ti("./a", tarfile.DIRTYPE, mode=0o755), None), (_ti("./a"), b"x")])
    with pytest.raises(UnsafePackageError):
        stage_members(t, tmp_path / "root")


def test_symlink_over_directory(tmp_path: Path) -> None:
    t = _tar(
        [
            (_ti("./a", tarfile.DIRTYPE, mode=0o755), None),
            (_ti("./a", tarfile.SYMTYPE, "/etc"), None),
        ]
    )
    with pytest.raises(UnsafePackageError):
        stage_members(t, tmp_path / "root")


def test_directory_over_file(tmp_path: Path) -> None:
    t = _tar([(_ti("./a"), b"x"), (_ti("./a", tarfile.DIRTYPE, mode=0o755), None)])
    with pytest.raises(UnsafePackageError):
        stage_members(t, tmp_path / "root")


def test_unreadable_modes_still_convert(tmp_path: Path) -> None:
    """shadow-utils ships /etc/gshadow with mode 0000; staging must stay readable."""
    t = _tar(
        [
            (_ti("./etc", tarfile.DIRTYPE, mode=0o755), None),
            (_ti("./etc/gshadow", mode=0o000), b"g"),
        ]
    )
    root = tmp_path / "root"
    entries = stage_members(t, root)
    assert (root / "etc/gshadow").read_bytes() == b"g"
    assert next(e for e in entries if e.path == "/etc/gshadow").mode == 0o000


def test_setuid_kept_in_manifest_not_on_disk(tmp_path: Path) -> None:
    t = _tar([(_ti("./su", mode=0o4755), b"x")])
    root = tmp_path / "root"
    entries = stage_members(t, root)
    assert entries[0].mode == 0o4755
    assert not os.stat(root / "su").st_mode & 0o4000


# ── round trip keeps what the manifest says ─────────────────────────────────


def test_round_trip_keeps_modes_owners_and_epoch(sample_package: Package, tmp_path: Path) -> None:
    root = sample_package.payload_root
    assert root is not None
    (root / "usr/bin/suid").write_text("s")
    sample_package.files.append(
        FileEntry("/usr/bin/suid", FileKind.FILE, 0o4755, owner="root", group="games", size=1)
    )
    (root / "var/empty").mkdir(parents=True)
    sample_package.files.append(FileEntry("/var", FileKind.DIR, 0o755))
    sample_package.files.append(FileEntry("/var/empty", FileKind.DIR, 0o700))
    sample_package.epoch = 2
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "o"))
    back = READER.read(out, tmp_path / "s" / "root")
    by = {f.path: f for f in back.files}
    assert by["/usr/bin/suid"].mode == 0o4755 and by["/usr/bin/suid"].group == "games"
    assert by["/var/empty"].kind is FileKind.DIR and by["/var/empty"].mode == 0o700
    assert back.epoch == 2
    with tarfile.open(out) as t:
        names = {m.name: m for m in t.getmembers()}
    suid = next(m for n, m in names.items() if n.endswith("payload/usr/bin/suid"))
    assert suid.mode == 0o4755 and suid.gname == "games"


def test_attrs_file_lists_every_path(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    with tarfile.open(out) as t:
        member = next(m for m in t.getmembers() if m.name.endswith("/attrs.txt"))
        f = t.extractfile(member)
        assert f is not None
        lines = f.read().decode().splitlines()
    rows = [line.split(" ", 4) for line in lines]
    paths = {r[4] for r in rows}
    assert {e.path for e in sample_package.files} <= paths
    assert all(r[3] in ("c", "-") for r in rows)
    assert next(r for r in rows if r[4] == "/etc/hello.conf")[3] == "c"


# ── distro detection ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "text,key",
    [
        ("ID=alpine\nVERSION_ID=3.21.2\n", "alpine:3.21"),
        (
            'ID=pop\nID_LIKE="ubuntu debian"\nVERSION_ID="22.04"\nUBUNTU_CODENAME=jammy\n',
            "ubuntu:22.04",
        ),
        (
            'ID=zorin\nID_LIKE="ubuntu debian"\nVERSION_ID="17"\nUBUNTU_CODENAME=jammy\n',
            "ubuntu:22.04",
        ),
        ('ID=linuxmint\nVERSION_ID="22.1"\nUBUNTU_CODENAME=noble\n', "mint:22"),
        ('ID=ubuntu\nVERSION_ID="24.04"\n', "ubuntu:24.04"),
        ('ID=rhel\nVERSION_ID="9.5"\n', "rhel:9"),
        ('ID="almalinux"\nVERSION_ID="10.0"\n', "rhel:10"),
        ('ID=debian\nVERSION_ID="12"\n', "debian:12"),
        ("ID=fedora\nVERSION_ID=43\n", "fedora:43"),
        ("ID=arch\n", "arch:rolling"),
        ("ID=cachyos\nID_LIKE=arch\n", "arch:rolling"),
        ('ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n', "opensuse:tumbleweed"),
    ],
)
def test_detect_host_variants(tmp_path: Path, text: str, key: str) -> None:
    f = tmp_path / "os-release"
    f.write_text(text)
    host = distros.detect_host(f)
    assert host is not None and host.key == key


def test_detect_host_unknown_is_none(tmp_path: Path) -> None:
    f = tmp_path / "os-release"
    f.write_text("ID=plan9\n")
    assert distros.detect_host(f) is None


# ── output is atomic ────────────────────────────────────────────────────────


def test_failed_write_leaves_no_partial_file(sample_package: Package, tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    src = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path / "src"))
    out = tmp_path / "out"
    with convert.prepare(src, "tarball", work_dir=tmp_path) as plan:
        assert plan.package.payload_root is not None
        (plan.package.payload_root / "usr/bin/hello").unlink()  # writer will fail midway
        with pytest.raises(TransposeError):
            plan.write(out)
    assert not list(out.rglob("*"))
