"""Emit the GitHub Actions matrix for verify-distros.yml: one row per distro
with an official image, carrying the glibc version distros.json claims."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    distros = json.loads((ROOT / "src/transpose/data/distros.json").read_text())["distros"]
    images = json.loads((ROOT / "scripts/distro-images.json").read_text())
    missing = sorted(set(distros) - set(images))
    if missing:
        print(f"no image entry for: {', '.join(missing)}", file=sys.stderr)
        return 1
    rows = [
        {"key": key, "image": images[key], "glibc": entry["glibc"] or ""}
        for key, entry in distros.items()
        if images[key]
    ]
    print(json.dumps({"include": rows}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
