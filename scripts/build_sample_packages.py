"""Build the test suite's sample package for each target distro, with the real CLI.

    python scripts/build_sample_packages.py OUT_DIR debian:12 alpine:3.21 ...

The sample (tests/sample.py: hello 1.2.3-1) is first written as a portable
tarball, then ``transpose convert --to KEY -o OUT_DIR/<KEY with : as ->`` runs
for every key given. The CI install matrix (.github/workflows/install-matrix.yml)
installs each result inside the distro's official container. Exits non-zero
if any conversion fails or its report is RED.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # tests.sample, when run from a checkout

from tests.sample import make_sample_package  # noqa: E402
from transpose import cli  # noqa: E402
from transpose.formats import WriteOptions, writer_for  # noqa: E402
from transpose.model import Format  # noqa: E402


def folder_for(key: str) -> str:
    """Artifact-safe folder name for a distro key (GitHub refuses ':')."""
    return key.replace(":", "-")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    out, keys = Path(argv[0]), argv[1:]
    with tempfile.TemporaryDirectory(prefix="transpose-sample-") as tmp:
        pkg = make_sample_package(Path(tmp))
        source = writer_for(Format.TARBALL).write(pkg, WriteOptions(out_dir=Path(tmp) / "src"))
        failed = [
            key
            for key in keys
            if cli.main(["convert", str(source), "--to", key, "-o", str(out / folder_for(key))])
            != cli.EXIT_OK
        ]
    if failed:
        print(f"conversion failed for: {', '.join(failed)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
