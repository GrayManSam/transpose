# Contributing

1. `python3 -m venv .venv && .venv/bin/pip install -e '.[tui,dev]'`
2. Make a branch, change code, add tests.
3. `scripts/check.sh` must pass.
4. Open a pull request describing what changed and how you tested it (which real tools, which distros).

New format? Add `src/transpose/formats/<name>.py` exposing `READER` and/or `WRITER`
(see `formats/tarball.py` as the reference) and a `Format` member. New distro? Edit
`src/transpose/data/distros.json` and cite where the glibc version came from.
