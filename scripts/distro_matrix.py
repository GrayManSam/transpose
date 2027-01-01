"""Emit the GitHub Actions matrix for verify-distros.yml: one row per distro
with an official image, carrying the glibc version distros.json claims."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    data = json.loads((ROOT / "src/transpose/data/distros.json").read_text())
    distros, families = data["distros"], data["families"]
    images = json.loads((ROOT / "scripts/distro-images.json").read_text())
    missing = sorted(set(distros) - set(images))
    if missing:
        print(f"no image entry for: {', '.join(missing)}", file=sys.stderr)
        return 1
    missing_image = sorted(k for k in distros if not images[k])
    if missing_image:
        print(f"no image to verify: {', '.join(missing_image)}", file=sys.stderr)
        return 1
    rows = [
        {
            "key": key,
            "image": images[key],
            "libc": families[entry["family"]]["libc"],
            "glibc": entry["glibc"] or "",
        }
        for key, entry in distros.items()
    ]
    print(json.dumps({"include": rows}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
