from __future__ import annotations

from pathlib import Path

from transpose import convert
from transpose.formats import WriteOptions, detect
from transpose.formats.tarball import READER, WRITER
from transpose.model import Format, Package, Relation


def test_round_trip(sample_package: Package, tmp_path: Path) -> None:
    out = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    assert out.name == "hello-1.2.3-1.x86_64.tar.gz"
    assert detect(out) is Format.TARBALL
    back = READER.read(out, tmp_path / "stage" / "root")
    assert (back.name, back.version, back.arch) == ("hello", "1.2.3", "x86_64")
    assert [str(d) for d in back.relations[Relation.DEPENDS]] == ["glibc >= 2.31", "bash | dash"]
    assert back.scripts.post_install == "echo installed\n"
    assert back.payload_root is not None
    assert (back.payload_root / "usr/bin/hello").read_text().endswith("echo hello\n")
    assert (back.payload_root / "usr/bin/hi").is_symlink()
    assert any(f.is_config and f.path == "/etc/hello.conf" for f in back.files)


def test_pipeline_tarball_to_tarball(sample_package: Package, tmp_path: Path) -> None:
    src = WRITER.write(sample_package, WriteOptions(out_dir=tmp_path))
    with convert.prepare(src, "tarball") as plan:
        out = plan.write(tmp_path / "out")
    assert out.exists()
