from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_deps_elfgen import build_elf
from transpose import aihelp, cli, convert
from transpose.formats import WriteOptions
from transpose.formats.tarball import WRITER
from transpose.model import Dependency, FileEntry, FileKind, Package, Relation


@pytest.fixture(autouse=True)
def _out_in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """-o defaults to the working directory: keep every output inside tmp_path."""
    out = tmp_path / "cwd"
    out.mkdir()
    monkeypatch.chdir(out)


@pytest.fixture
def glibc238_tarball(tmp_path: Path) -> Path:
    """A tarball package holding one binary that needs glibc 2.38."""
    root = tmp_path / "root"
    (root / "usr/bin").mkdir(parents=True)
    elf = build_elf(needed=("libc.so.6", "libz.so.1"), verneed={"libc.so.6": ("GLIBC_2.38",)})
    (root / "usr/bin/app").write_bytes(elf)
    pkg = Package(
        name="app",
        version="1.0",
        files=[
            FileEntry("/usr", FileKind.DIR, 0o755),
            FileEntry("/usr/bin", FileKind.DIR, 0o755),
            FileEntry("/usr/bin/app", FileKind.FILE, 0o755, size=len(elf)),
        ],
        payload_root=root,
        relations={Relation.DEPENDS: [Dependency("libc6", ">=", "2.34"), Dependency("debconf")]},
    )
    return WRITER.write(pkg, WriteOptions(out_dir=tmp_path))


@pytest.fixture
def fake_write(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[Package]:
    """Replace the writer step so the test does not depend on which writers exist."""
    seen: list[Package] = []

    def write(
        self: convert.Plan, out_dir: Path, *, keep_scripts: bool = True, replace: bool = True
    ) -> Path:
        seen.append(self.package)
        return out_dir / "written.pkg"

    monkeypatch.setattr(convert.Plan, "write", write)
    return seen


def test_red_report_blocks_writing(
    glibc238_tarball: Path, fake_write: list[Package], capsys: pytest.CaptureFixture[str]
) -> None:
    code = cli.main(["convert", str(glibc238_tarball), "--to", "ubuntu:20.04"])
    out = capsys.readouterr().out
    assert code == cli.EXIT_RED and fake_write == []
    assert "Target Ubuntu 20.04 LTS: RED" in out
    assert "[red] Needs glibc 2.38, Ubuntu 20.04 LTS has 2.31" in out
    assert "Not written" in out
    prompt = Path.cwd() / "app-1.0.fix-for-ubuntu-20.04.md"
    assert f"AI help prompt: {prompt}" in out
    assert aihelp.how_to_use(prompt) in out
    text = prompt.read_text()
    assert "Needs glibc 2.38, Ubuntu 20.04 LTS has 2.31" in text and "BEGIN PACKAGE DATA" in text


def test_json_report_with_overrides(
    glibc238_tarball: Path, fake_write: list[Package], capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["convert", str(glibc238_tarball), "--to", "ubuntu:20.04", "--json"]
    argv += ["--drop-dep", "debconf", "--map", "libc6=libc6>=2.31"]
    code = cli.main(argv)
    doc = json.loads(capsys.readouterr().out)
    assert code == cli.EXIT_RED
    assert doc["verdict"] == "red" and doc["blocked"] is True and doc["written"] is None
    assert doc["ai_help"] == str(Path.cwd() / "app-1.0.fix-for-ubuntu-20.04.md")
    assert Path(doc["ai_help"]).is_file()
    assert doc["target"] == "ubuntu:20.04" and doc["source_format"] == "tarball"
    rows = {m["source"]: m for m in doc["mapping"]}
    assert rows["debconf"] == {
        "relation": "depends",
        "source": "debconf",
        "target": None,
        "how": "user",
        "note": "--drop-dep",
    }
    assert rows["libc6 >= 2.34"]["target"] == "libc6 >= 2.31"
    assert rows["libz.so.1"]["how"] == "soname" and rows["libz.so.1"]["target"] == "zlib1g"
    assert any(f["verdict"] == "red" for f in doc["findings"])


def test_force_writes_mapped_package(
    glibc238_tarball: Path, fake_write: list[Package], capsys: pytest.CaptureFixture[str]
) -> None:
    code = cli.main(["convert", str(glibc238_tarball), "--to", "fedora:43", "--json", "--force"])
    doc = json.loads(capsys.readouterr().out)
    assert code == cli.EXIT_OK and doc["written"].endswith("written.pkg")
    assert doc["error"] is None
    (pkg,) = fake_write
    # A tarball is not a deb, so debconf is kept (and reported), not dropped as dpkg machinery.
    deps = [str(d) for d in pkg.relations[Relation.DEPENDS]]
    assert deps == ["glibc >= 2.34", "debconf", "zlib-ng-compat"]
    kept = next(f for f in doc["findings"] if "original names" in f["title"])
    assert kept["verdict"] == "yellow" and "debconf" in kept["detail"]


def test_json_reports_write_errors(
    glibc238_tarball: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from transpose.model import TransposeError

    def fail(
        self: convert.Plan, out_dir: Path, *, keep_scripts: bool = True, replace: bool = True
    ) -> Path:
        raise TransposeError("no writer")

    monkeypatch.setattr(convert.Plan, "write", fail)
    code = cli.main(["convert", str(glibc238_tarball), "--to", "fedora:43", "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert code == cli.EXIT_ERROR and doc["error"] == "no writer" and doc["written"] is None


def test_bad_map_is_a_clean_error(
    glibc238_tarball: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = cli.main(["convert", str(glibc238_tarball), "--to", "fedora:43", "--map", "nope"])
    assert code == cli.EXIT_ERROR
    assert "--map wants OLD=NEW" in capsys.readouterr().err


def test_forced_red_writes_package_and_ai_help(
    glibc238_tarball: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_dir = tmp_path / "out"
    argv = ["convert", str(glibc238_tarball), "--to", "ubuntu:20.04", "-o", str(out_dir)]
    code = cli.main([*argv, "--force"])
    out = capsys.readouterr().out
    prompt = out_dir / "app-1.0.fix-for-ubuntu-20.04.md"
    assert code == cli.EXIT_OK and prompt.is_file()
    assert aihelp.how_to_use(prompt) in out
    assert f"Wrote {out_dir / 'app_1.0-1_amd64.deb'}" in out


def test_json_forced_red_keeps_stdout_pure_json(
    glibc238_tarball: Path, fake_write: list[Package], capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["convert", str(glibc238_tarball), "--to", "ubuntu:20.04", "--json", "--force"]
    assert cli.main(argv) == cli.EXIT_OK
    cap = capsys.readouterr()
    doc = json.loads(cap.out)
    assert doc["ai_help"] and doc["written"]
    assert aihelp.how_to_use(Path(doc["ai_help"])) in cap.err


def test_no_ai_help_when_not_red(
    glibc238_tarball: Path, fake_write: list[Package], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["convert", str(glibc238_tarball), "--to", "fedora:43", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ai_help"] is None
    assert not list(Path.cwd().glob("*.fix-for-*"))


def test_ai_help_write_failure_is_a_warning(
    glibc238_tarball: Path,
    fake_write: list[Package],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def broken(*args: object, **kwargs: object) -> Path:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(aihelp, "write_fix_prompt", broken)
    code = cli.main(["convert", str(glibc238_tarball), "--to", "ubuntu:20.04"])
    cap = capsys.readouterr()
    assert code == cli.EXIT_RED and "Not written" in cap.out
    assert "could not write the AI help prompt" in cap.err


@pytest.fixture
def sample_tarball(sample_package: Package, tmp_path: Path) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    return WRITER.write(sample_package, WriteOptions(out_dir=src))


def test_writer_notes_and_install_command_reach_stdout(
    sample_tarball: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_dir = tmp_path / "out"
    code = cli.main(["convert", str(sample_tarball), "--to", "alpine:3.21", "-o", str(out_dir)])
    out = capsys.readouterr().out
    assert code == cli.EXIT_OK
    apk = out_dir / "hello-1.2.3-r1.apk"
    report, _, after = out.partition(f"Wrote {apk}")
    # SPEC U3.2 / 3: the report, shown before writing, says how to install it
    assert "install it with: sudo apk add --allow-untrusted ./hello-1.2.3-r1.apk" in report
    assert "OR group" in report  # a writer note, known before writing
    assert f"Install with: sudo apk add --allow-untrusted {apk.absolute()}" in after


def test_json_carries_writer_notes_and_install_command(
    sample_tarball: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["convert", str(sample_tarball), "--to", "alpine:3.21", "-o", str(tmp_path / "o")]
    code = cli.main([*argv, "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert code == cli.EXIT_OK
    titles = [f["title"] for f in doc["findings"]]
    assert any("apk add --allow-untrusted" in t for t in titles)
    assert any("OR group" in t for t in titles)
    assert isinstance(doc["notes"], list)
    assert doc["install_command"].startswith("sudo apk add --allow-untrusted /")


@pytest.mark.parametrize("to", ["alpine:3.21", "arch:rolling", "debian:12"])
def test_every_writer_note_is_shown(sample_package: Package, tmp_path: Path, to: str) -> None:
    sample_package.epoch = 1
    sample_package.release = "3.fc43"
    src = tmp_path / "src"
    src.mkdir()
    tarball = WRITER.write(sample_package, WriteOptions(out_dir=src))
    with convert.prepare(tarball, to) as plan:
        assert plan.report is not None
        plan.write(tmp_path / "out")
        shown = {f.title for f in plan.report.findings} | set(plan.write_notes)
        pkg = plan.package
        assert [n for n in [*pkg.notes, *pkg.info] if n not in shown] == []
        if to.startswith("alpine"):
            assert any("epoch 1 dropped" in t for t in shown)


def test_existing_output_is_not_replaced_without_overwrite(
    sample_tarball: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    existing = out_dir / "hello-1.2.3-1.x86_64.rpm"
    existing.write_text("precious\n")
    argv = ["convert", str(sample_tarball), "--to", "tarball", "-o", str(out_dir)]
    # a tarball output name, so no rpmbuild is needed; the rule is the same for every format
    target = out_dir / "hello-1.2.3-1.x86_64.tar.gz"
    target.write_text("precious\n")
    assert cli.main(argv) == cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "already exists; use --overwrite or -o DIR" in err
    assert target.read_text() == "precious\n"
    assert cli.main([*argv, "--overwrite"]) == cli.EXIT_OK
    assert f"Replaced {target}" in capsys.readouterr().out
    assert target.read_bytes() != b"precious\n"
    assert existing.read_text() == "precious\n"
