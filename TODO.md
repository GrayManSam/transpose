# TODO

Legend: [x] done · [~] in progress · [ ] open. Units are defined in docs/SPEC.md §6.

## Core (v0.0.1a)
- [x] Neutral package model, errors (`model.py`)
- [x] Reader/Writer protocols + auto-discovering registry (`formats/`)
- [x] Safety layer: path escape, symlink-then-write, device nodes, bomb budget (`safety.py`)
- [x] Shared tar staging/building (`formats/_tar.py`), stdlib zstd on 3.14
- [x] Distro profiles as data + host detection (`data/distros.json`, `distros.py`)
- [x] prepare → report → write pipeline (`convert.py`), CLI (`cli.py`)
- [x] Portable tarball reader/writer (reference format)
- [x] Gates: ruff, mypy strict, pytest (`scripts/check.sh`), CI
- [x] Verify every glibc version in distros.json against the official container image (`ldd --version`) — CI `verify-distros`, all 16 images match (2027-01-01), reruns weekly
- [ ] Add openSUSE Leap, Fedora rawhide, Ubuntu interim releases once verified

## AI help for RED results
- [x] `aihelp`: prompt file with package, target, findings and safe-work rules (+ tests)
- [ ] CLI: write the prompt file on RED and print how to use it
- [ ] Wizard: "Get AI help" on the Report and Done screens for RED

## Releases
- [x] Tag-triggered GitHub release with wheel + sdist (`.github/workflows/release.yml`)
- [x] v0.0.1a — core
- [x] v0.0.2a — core hardening after three cross-vendor reviews (Codex, Copilot, Codex+Copilot verify)
- [ ] v0.0.3a — formats, dependency mapping, wizard (agent build run 2027-01-01-transpose-v002)
- [ ] PyPI: owner sets up a trusted publisher for `transpose-pkg` on pypi.org (no API tokens)

## U1 deb
- [ ] Reader (gz/xz/zst members, relations, conffiles, scripts)
- [ ] Writer (control, md5sums, conffiles, dpkg-deb accepts it)
- [ ] Round-trip + hostile-input tests

## U2 rpm
- [ ] Pure-Python header + cpio reader
- [ ] rpmbuild-based writer with private _topdir
- [ ] Round-trip + hostile-input tests, `rpm -qip` checks

## U3 arch + apk
- [ ] Arch .PKGINFO/.INSTALL/.MTREE read+write
- [ ] Alpine apk v2 read+write (datahash, checksums)
- [ ] Tests

## U4 deps + compat
- [ ] Pure-Python ELF reader (DT_NEEDED, interp, GLIBC version needs)
- [ ] Curated soname/name tables (150+ libs, 5 families, sourced)
- [ ] map_relations + --map/--drop-dep/--json
- [ ] glibc/musl/arch/scriptlet compat checks

## U5 wizard
- [ ] Five-step Textual wizard, F1 help, 80x24
- [ ] Pilot tests for every step and error path

## Integration / QA
- [ ] Format matrix test
- [ ] Real-package conversions (real .rpm, real .deb)
- [ ] CI install matrix in official containers (debian, ubuntu, fedora, rocky, opensuse, arch, alpine)
- [ ] Cross-vendor review (First Chair critique pattern)

## Later (not yet, and what makes it possible)
- [ ] Pure-Python RPM writer (no rpmbuild) — needs header/signature writer + digest tests
- [ ] AppImage / Flatpak output — needs a runtime-bundling story for shared libs
- [ ] Alpine apk v3 (ADB) — when apk-tools 3 is default in a stable Alpine
- [ ] Snap, Slackware .txz, Gentoo binpkg (gpkg) — contributors welcome
- [ ] Publish to PyPI as transpose-pkg — after v0.1.0a QA passes
