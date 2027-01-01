"""SPEC 7: real packages from real archives, converted to every other format.

Marked ``network`` and skipped by default (see pyproject). Run with:

    pytest -m network tests/test_real_packages.py -s

``scripts/real-packages.sh`` fetches one small .rpm (dnf download, from this
host's repositories) and one small .deb (Debian archive pool); its settings
(package names, suite, mirror, DNF_REPOS) come from the environment. Set
TRANSPOSE_REAL_PACKAGES to a folder already filled by that script to skip the
download. Nothing is installed; each result is read back by transpose and
checked with the target format's native tool when it is present.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_matrix import NATIVE_TOOL, native_check
from transpose import convert
from transpose.formats import detect, reader_for, writable
from transpose.model import FileKind, Format, MissingToolError

pytestmark = pytest.mark.network

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "real-packages.sh"


@pytest.fixture(scope="module")
def real_packages(tmp_path_factory: pytest.TempPathFactory) -> list[Path]:
    given = os.environ.get("TRANSPOSE_REAL_PACKAGES")
    if given:
        found = sorted(p for p in Path(given).rglob("*") if p.suffix in (".rpm", ".deb"))
    else:
        dest = tmp_path_factory.mktemp("real")
        done = subprocess.run(
            ["sh", str(SCRIPT), str(dest)],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        if done.returncode != 0:
            pytest.fail(f"real-packages.sh failed:\n{done.stderr}")
        found = [Path(line) for line in done.stdout.splitlines() if line.strip()]
    if not found:
        pytest.skip("no real packages fetched")
    return found


def test_real_packages_convert_to_every_other_format(
    real_packages: list[Path], tmp_path: Path
) -> None:
    results: list[str] = []
    for source in real_packages:
        src_fmt = detect(source)
        assert src_fmt in (Format.RPM, Format.DEB)
        original = reader_for(src_fmt).read(source, tmp_path / f"orig-{source.name}" / "root")
        payload = {f.path for f in original.files if f.kind is FileKind.FILE}
        assert payload, f"{source.name}: no files read"
        for dst in writable():
            if dst is src_fmt:
                continue
            out_dir = tmp_path / f"{source.name}-to-{dst.value}"
            with convert.prepare(source, dst.value, work_dir=tmp_path) as plan:
                try:
                    out = plan.write(out_dir)
                except MissingToolError as e:
                    results.append(f"{source.name} -> {dst.value}: skipped ({e})")
                    continue
                verdict = plan.report.verdict.value if plan.report else "no check"
                target = plan.target.key if plan.target else "plain"
            back = reader_for(dst).read(out, out_dir / "back" / "root")
            assert back.name == original.name
            assert {f.path for f in back.files if f.kind is FileKind.FILE} == payload
            checked = "native tool: not installed"
            if shutil.which(NATIVE_TOOL[dst]):
                native_check(out, dst, original.name, original.version)
                checked = f"{NATIVE_TOOL[dst]} ok"
            results.append(f"{source.name} -> {out.name} ({target}: {verdict}; {checked})")
    print("\n".join(["", *results]))
