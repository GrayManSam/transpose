# transpose

**Move a Linux package to any distro.** Feed it an `.rpm`, `.deb`, Arch `.pkg.tar.zst`, Alpine
`.apk` or a portable tarball; pick where it has to run; get a native package back plus an honest
report of whether it will actually work there.

Like transposing a piece of music into another key: same song, new key.

```
transpose                                   # calm step-by-step wizard (TUI)
transpose convert tree-2.1.1-6.fc43.x86_64.rpm --to ubuntu:24.04
transpose convert foo_1.0-1_amd64.deb --to arch
transpose inspect foo.pkg.tar.zst --json
transpose targets                           # what this machine is, and every target
```

> **Status: v0.0.2a, pre-release.** The core pipeline, safety layer and portable tarball format
> work today, hardened by three independent reviews. deb, rpm, Arch, Alpine, dependency mapping and the wizard are being built in the
> open; see [TODO.md](TODO.md) and [docs/SPEC.md](docs/SPEC.md).

## Why not alien?

| | alien | transpose |
|---|---|---|
| Formats | deb, rpm, tgz, slp | deb, rpm, Arch, Alpine apk, portable tarball |
| Runs maintainer scripts while converting | yes (needs root) | **never**; no root needed |
| Dependency names | mostly dropped | mapped per distro from sonames + curated tables, unmappable ones reported |
| "Will it run?" | not checked | glibc version, musl vs glibc, CPU arch, scriptlet tools → GREEN / YELLOW / RED |
| Hostile packages | trusted | path escapes, device nodes and decompression bombs refused |
| UI | CLI | wizard + CLI + JSON |

## What it honestly cannot do

Repackaging changes the wrapper, not the machine code. A program built against a newer glibc
will not start on an older distro, and glibc programs do not run on Alpine's musl. transpose
tells you this up front (RED) and suggests what will work instead (a newer target, `gcompat`,
distrobox, Flatpak), rather than producing a package that fails at runtime.

## Install

```
pipx install 'transpose-pkg[tui]'      # once released to PyPI
# from source:
git clone https://github.com/GrayManSam/transpose && cd transpose
python3 -m venv .venv && .venv/bin/pip install -e '.[tui,dev]'
```

Python 3.12+. zstd packages need Python 3.14, or the `[zstd]` extra. Writing `.rpm` uses
`rpmbuild` (package `rpm-build` on Fedora, `rpm` on Debian/Ubuntu, `rpm-tools` on Arch).

## Safety

Packages are untrusted input. transpose never executes anything from a package, never installs,
and never needs root. Every archive member passes through one safety layer (`safety.py`). Found a
way around it? See [SECURITY.md](SECURITY.md).

## Family

Part of a small set of calm terminal tools: [First Chair](https://github.com/GrayManSam/firstchair),
[Boxseat](https://github.com/GrayManSam/boxseat), [baton](https://github.com/GrayManSam/baton).

MIT licensed.
