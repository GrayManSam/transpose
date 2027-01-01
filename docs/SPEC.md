# transpose — specification

Status: v0.0.1a (pre-release). Owner: GrayManSam. This file is the contract every work unit builds against.

## 1. Problem

Linux software ships in one distro family's package format. A user on Ubuntu who is handed an
`.rpm`, a Fedora user handed a `.deb`, an Arch user with either, or an Alpine box with any of them
has no calm, safe, honest way to use it. `alien` exists but is Debian-centric, runs maintainer
scripts as root during conversion, knows nothing about Arch or Alpine, and says nothing about
whether the result will actually *run*.

## 2. Goal

Feed any package file into a wizard (or one CLI command) and get a native package for the target
distro, plus an honest traffic-light report of whether it will install and run.

    transpose                                  # wizard
    transpose convert foo.rpm --to ubuntu:24.04
    transpose convert foo.deb --to arch        # format name -> default distro of that format
    transpose inspect foo.pkg.tar.zst --json
    transpose targets

## 3. Non-goals (stated so nobody promises them)

- Rebuilding from source. We repackage binaries; we cannot change which glibc they need.
- Making a glibc binary run on musl (Alpine) — reported RED with alternatives (gcompat, Flatpak,
  distrobox), never faked.
- Running maintainer scripts during conversion. Ever.
- Signing packages with distro keys. Output is unsigned; the report says how to install unsigned
  packages on each target.

## 4. Formats

| Format  | Read | Write | Notes |
|---------|------|-------|-------|
| deb     | U1   | U1    | pure Python: ar + control.tar.{gz,xz,zst} + data.tar.{gz,xz,zst}; conffiles; md5sums |
| rpm     | U2   | U2    | read: pure Python header + cpio (gzip/xz/zstd); write: `rpmbuild` from a generated spec (MissingToolError with hint if absent) |
| arch    | U3   | U3    | .pkg.tar.zst/.xz: .PKGINFO, .MTREE, .INSTALL |
| apk     | U3   | U3    | Alpine v2: concatenated gzip streams (control: .PKGINFO + scripts, data); unsigned |
| tarball | core | core  | portable fallback with install.sh/uninstall.sh (done, reference module) |

## 5. Architecture (done in core; units must not change these contracts without saying so)

- `model.py` — `Package`, `Dependency`, `FileEntry`, `Scriptlets`, `Format`, `Relation`, errors.
- `formats/base.py` — `Reader.sniff/read`, `Writer.file_name/preview/write`, `WriteOptions`.
  `preview` returns the notes `write` will add (names, versions, relations, scripts it must
  change or drop) without building, so `convert.prepare` can put them in the report.
- `formats/__init__.py` — registry; a module `formats/<name>.py` exposing `READER`/`WRITER` is found automatically.
- `formats/_tar.py` — the only place tar members are staged (`stage_members`) and where payload
  tars are built from the manifest (`add_payload`, or `arch.payload_members` over the same
  layout). Exception, by design: the Arch, apk and deb writers add their own members around
  that payload with their own `tarfile.open` (`.MTREE` order, apk's per-file
  `APK-TOOLS.checksum.SHA1` PAX headers, deb's GNU-format control tar), each opening staged
  files only through `open_regular`. Untrusted extended headers are bounded by
  `BoundedTarInfo` (1 MiB per header, 4096-byte names) before tarfile reads them.
  Untrusted tars are opened with `open_tar_limited()` (any compression, streamed, hard cap on
  decompressed bytes including PAX headers); staged files are read back with `open_staged()`
  (no symlink following). Package identity is checked with `safety.check_identity()` before any
  name reaches a path, and readers must never rename or delete through an archive-controlled path.
  Free text that writers embed in control files or spec files must be escaped for that format
  (deb: continuation lines; rpm: `%` → `%%`, never raw into `%(...)`), even though the model
  already refuses line breaks and control characters in dependency names and one-line fields.
- `safety.py` — path normalisation, escape checks, device-node refusal, extraction budget.
- `distros.py` + `data/distros.json` — target profiles, arch naming, host detection.
- `deps/__init__.py` — `map_relations(pkg, target) -> list[MappingResult]` (U4 implements).
- `compat.py` — `assess(pkg, target, mapping) -> Report` with GREEN/YELLOW/RED (U4 extends).
- `convert.py` — `prepare()` (read, map, assess; nothing written) then `Plan.write()`.
- `cli.py` — argparse front end; no args opens the wizard.

## 6. Work units (disjoint file ownership)

### U1 deb — owner files: `formats/deb.py`, `data/deb_sections.json`, `tests/test_deb.py`, `tests/fixtures/deb/*`
Acceptance:
1. Reads `.deb` with gz, xz and zst members (data and control); metadata → Package, including
   Depends/Pre-Depends (→ depends) /Recommends/Suggests/Provides/Conflicts/Replaces/Breaks with
   version ops (`>>` → `>`, `<<` → `<`) and `|` alternatives; conffiles → `is_config`;
   preinst/postinst/prerm/postrm → Scriptlets; arch canonicalised.
2. Writes a `.deb` that `dpkg-deb --info` and `dpkg-deb --contents` accept, with control,
   md5sums, conffiles, scripts (mode 0755), root:root ownership, `Installed-Size` in KiB, and the
   name `name_version-release_arch.deb`. Package names are lowercased and made Debian-policy valid.
3. Round trip sample_package → deb → Package keeps name, version, release, arch, relations,
   config files, symlinks and scripts.
4. Hostile archives (path escape, device nodes) raise UnsafePackageError.

### U2 rpm — owner files: `formats/rpm.py`, `tests/test_rpm.py`, `tests/fixtures/rpm/*`
Acceptance:
1. Pure-Python reader: lead, signature header (aligned to 8), main header; tags for name,
   version, release, epoch, arch, summary, description, license, url, vendor, packager, group,
   requires/provides/conflicts/obsoletes(→replaces)/recommends/suggests with flags → ops,
   scriptlets and their interpreters, file list with modes, users, groups, links, %config flags;
   payload cpio (newc) with gzip/xz/zstd/none compression extracted through transpose.safety.
   `rpmlib(...)` and `config(...)` requirements are kept but flagged for dropping by U4.
2. Writer builds with `rpmbuild -bb` from a generated spec in a private `_topdir` (never touches
   `~/rpmbuild`), using the staged tree as buildroot: `%files` with `%attr`, `%config(noreplace)`,
   `%dir`, symlinks; scriptlets; relations; `AutoReqProv: no`; no debuginfo; output
   `name-version-release.arch.rpm`. Missing rpmbuild → MissingToolError with the host's install hint.
3. `rpm -qip`, `rpm -qlp`, `rpm -qp --scripts --requires` show the expected data.
4. Round trip and hostile-input tests as U1.

### U3 arch + apk — owner files: `formats/arch.py`, `formats/apk.py`, `tests/test_arch.py`, `tests/test_apk.py`, fixtures
Acceptance:
1. Arch read/write of `.pkg.tar.zst` (and read `.xz`): `.PKGINFO` (pkgname, pkgbase, pkgver =
   `version-release` with optional `epoch:`, pkgdesc, url, builddate, packager, size, arch,
   license, depend, optdepend, provides, conflict, replaces, backup → config files),
   `.INSTALL` with pre_install/post_install/pre_upgrade/post_upgrade/pre_remove/post_remove
   functions, `.MTREE` (gzip mtree with type, mode, uid/gid, size, sha256digest). `bsdtar -tvf`
   lists it; `pacman -Qip` accepts it when pacman is installed.
2. Alpine apk v2 read/write: control stream `.PKGINFO` (pkgname, pkgver `version-rREL`,
   pkgdesc, url, builddate, size, arch, license, depend, provides, replaces, datahash = sha256
   of the data gzip stream) and `.pre-install` etc.; data stream tar with `APK-TOOLS.checksum.SHA1`
   PAX headers for regular files. Unsigned; report says `apk add --allow-untrusted`.
3. Round trips and hostile-input tests.

### U4 deps + compat — owner files: `deps/**`, `compat.py`, `convert.py`, `cli.py`, `scripts/gen_deps_tables.py`, `scripts/deps_wanted.txt`, `tests/test_deps*.py`, `tests/test_compat.py`, `tests/test_cli.py`
Acceptance:
1. `deps/elf.py`: pure-Python ELF reader (32/64-bit, LE/BE) returning DT_NEEDED sonames,
   PT_INTERP, DT_SONAME, and the highest `GLIBC_x.y` / `GLIBCXX_` version needed (from
   `.gnu.version_r`), machine → canonical arch. Never executes anything.
2. `deps/data/*.json`: curated tables (soname → package per family: debian, fedora, suse, arch,
   alpine) for at least the 150 most common shared libraries, plus name-level equivalences
   (e.g. openssl-libs ↔ libssl3 ↔ openssl ↔ libssl3). Each entry or file carries a `source`
   note. Names that differ by release (libssl1.1 vs libssl3, t64 transition) are keyed by distro.
3. `map_relations` order: drop format-internal deps (`rpmlib(...)`, `config(...)`; `/bin/sh`
   file deps mapped to the target's shell package, or dropped where the shell is Essential, as on
   Debian/Ubuntu), table, soname evidence from the payload's
   ELF files, identity (kept + reported). Version constraints carried over only when the mapped
   package is the same upstream project.
4. `compat.assess` adds: glibc needed vs target glibc (RED if target older), glibc binary on musl
   target (RED with alternatives), arch mismatch (RED), noarch/script-only (GREEN), interpreter
   deps (python3/perl) present, scriptlets that call source-distro tools (`dnf`, `yum`, `rpm`,
   `apt`, `dpkg`, `pacman`, `apk`, `update-alternatives` flavours, `systemctl preset`) → YELLOW
   with the line numbers.
5. CLI gains `--map OLD=NEW` (repeatable), `--drop-dep NAME`, `--json` report output for convert.

### U5 TUI wizard — owner files: `tui/**`, `tests/test_tui.py`
Acceptance:
1. `transpose` opens a Textual wizard with five steps shown in a step bar: File → Package →
   Target → Report → Done. One decision per screen, keyboard only works everywhere, F1 help,
   Esc back, q quit (with confirm only when a file would be lost), 80x24 readable.
2. File: a path input with tab completion plus a directory browser filtered to package files;
   drag-and-drop paste of a path works.
3. Package: card with format, name, version, arch, summary, deps count, scripts, files, size.
4. Target: this machine's distro preselected (`detect_host`), list of all targets + plain formats.
5. Report: GREEN/YELLOW/RED with text labels, findings, and the dependency mapping table.
6. Done: output path plus the exact install command for the target
   (`sudo apt install ./x.deb`, `sudo dnf install ./x.rpm`,
   `sudo zypper install --allow-unsigned-rpm ./x.rpm`, `sudo pacman -U x.pkg.tar.zst`,
   `sudo apk add --allow-untrusted x.apk` (doas works in place of sudo on Alpine),
   `tar xf … && sudo ./install.sh`). The templates are data (`install_local` per family in
   `data/distros.json`); the report states the command before writing and the CLI prints it
   after `Wrote` (`install_command` in `--json`). Nothing is ever installed by the wizard.
   The tarball's install.sh records what it installed in `PREFIX/var/lib/transpose/<id>.files`
   (owned by the installing user; config files with a SHA-256 so edits survive); uninstall.sh
   trusts only that record, never files in the unpacked bundle, and both scripts refuse paths
   whose folders resolve outside PREFIX. Shell scripts cannot rule out a race with someone who
   can write inside PREFIX during the install; extract and install as the same trusted user.
7. Matches the First Chair / Boxseat family look (calm dark theme, same key hints).
8. Pilot tests drive the whole flow with the tarball format and the error paths.

## 6b. When transpose cannot fix it (AI help) — owner decision 2027-01-01

A RED report means repackaging alone cannot make the software run (glibc too new, glibc vs musl,
wrong CPU, ...). For every RED result transpose writes `<name>-<version>.fix-for-<target>.md`
next to the output (`transpose.aihelp`): a self-contained prompt with the package facts, the
target, every RED and YELLOW finding and safe-work rules, and tells the user they can paste it
into an AI coding assistant or run `claude "$(cat FILE)"`. transpose never calls an AI service
itself. Wiring: CLI `convert` writes it on RED, both when refusing and with `--force`, and prints
`aihelp.how_to_use()` (with `--json`: `ai_help` in the document, the how-to on stderr); the
wizard's Report and Done screens offer "Get AI help" (`a`) on RED, which writes the same file.

## 7. Integration and QA (after all units merge)

- `tests/test_matrix.py`: every readable × writable pair round-trips `sample_package`
  (`tests/sample.py`) through `convert.prepare` + `Plan.write`.
- Real-tool checks when installed (skip cleanly otherwise): dpkg-deb, rpm, bsdtar (Arch and apk
  listings), pacman; `apk` itself runs only in the CI install matrix. Status 2027-01-01: the
  matrix has not yet run for this branch (it triggers on pull requests and pushes to main), so
  installation by apt, dnf, zypper and apk is not yet shown.
- Real packages: `scripts/real-packages.sh` fetches one small real `.rpm` (`dnf download tree`)
  and one real `.deb` (Debian pool); `tests/test_real_packages.py` (marker `network`, deselected
  by default; `pytest -m network`) converts each to every other format.
- CI (`.github/workflows/install-matrix.yml`) converts the sample with the CLI
  (`scripts/build_sample_packages.py`) and installs, runs and removes it inside official
  containers: debian:12, ubuntu:24.04, fedora:43, rockylinux:9, opensuse/tumbleweed, archlinux,
  alpine:3.21 (the heavy matrix runs in CI, not on the laptop).
- Gates: `scripts/check.sh` (ruff, ruff format --check, mypy strict, pytest) green.
