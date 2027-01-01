# Changelog

Versions follow 0.0.Na while transpose is pre-release; every version is tagged vX and published
as a GitHub pre-release with the wheel and source archive.

## Unreleased

## 0.0.2a
- Third review (Codex verifying both earlier rounds, Copilot critiquing): the portable tarball's
  install record now lives in `PREFIX/var/lib/transpose/<package>.files`. It must be a plain
  file owned by whoever runs the script, and names exactly one prefix. The unpacked bundle can
  no longer tell uninstall.sh what to delete. Both scripts refuse paths whose folders lead
  outside the prefix through a symlink. Config files are recorded with a SHA-256 checksum, so
  a config you edited survives reinstall and uninstall. A file that exists and was not installed
  by this package is a conflict (`OVERWRITE=1` replaces it). Directory modes are applied last,
  deepest first, so read-only folders install. Tested under sh, bash, dash and BusyBox (CI now
  requires all four).
- Archive reading: format detection no longer runs an unbounded tar parse. A second
  `transpose.json` is refused before it is read. Broken headers after the last member,
  truncated gzip streams and data after the end of a tar are refused, not silently ignored.
  Bad bzip2/zstd data, 5000-digit JSON numbers and thousands of nested PAX headers all give
  clean errors.
- Validation: Unicode line separators, C1 controls and bidi overrides are refused in
  one-line metadata. Dependency names and versions are printable ASCII. Manifest containers must
  have the right types (`files: false` is an error, not "no files"). The same path listed
  twice is refused, and so is an unlisted payload path with a line break.
- AI help: finding text that quotes package data is flattened, so it cannot add headings or
  close the data fence. Prompt files are written to a temp file and renamed into place, never
  through a symlink and never over the source package.
- Setuid, non-root owner and unknown-architecture notes are shown by `convert --to tarball`
  and `inspect`, not only in distro reports.
- Output names write an epoch as `%3a`, as apt does, so epoch 1 of "1" and version "1_1"
  no longer share a file name. Host detection prefers an explicit UBUNTU_CODENAME over a
  version match through ID_LIKE. The distro CI check fails if it cannot read a glibc version.
- Security hardening after an independent review (Codex via First Chair) and an edge-case pass:
  hostile package names/versions can no longer steer output paths; a manifest can no longer pass
  a symlink to a host file off as a regular file; a symlinked folder in a tarball can no longer
  make transpose move or delete host files; decompression, hard-link copies, metadata and entry
  counts are all bounded; staging conflicts are refused cleanly.
- Tarball installs are safe under sudo: install.sh applies the package's owners and modes from
  attrs.txt, records an absolute prefix, and uninstall.sh removes only recorded, plain paths.
- Outputs are written atomically and never replace the input file.
- AI-help prompts quote the file path and fence package text as data (prompt-injection guard).
- Host detection handles single quotes, Alpine point releases and Ubuntu-based distros.
- CI verifies glibc/musl for every distro image, including Mint via its Ubuntu base.
- Second independent review (Copilot via First Chair): install.sh now uses umask 022, refuses to
  put a file where a directory is, keeps an edited config file (the package's copy is installed as
  `.transpose-new`), records the parent folders it creates, survives re-runs, and drops
  setuid/setgid when it has to fall back to root for an unknown owner. Dependency names,
  versions and one-line metadata can no longer carry line breaks or control characters into
  control files or spec files; script interpreters must be absolute paths. Symlink loops,
  truncated or corrupt archives and deeply nested JSON give clean errors, and the CLI never
  prints a traceback. RPM caret versions are accepted; i386/i586/armv7l/loong64 are recognised;
  unknown architectures, setuid files and non-root owners are reported. Host detection knows
  Raspberry Pi OS and RHEL rebuilds such as Oracle Linux, and falls back to /usr/lib/os-release.
  Distro defaults moved into the data file. Release jobs run with least privilege and every
  GitHub Action is pinned to a commit.

## 0.0.1a
- Core: neutral package model, one safety layer for untrusted packages (path escapes,
  symlink-then-write, device nodes, decompression bombs), auto-discovering format registry,
  distro profiles as data (18 targets) with host detection, prepare → report → write pipeline, CLI.
- Portable tarball format (read + write) with install.sh / uninstall.sh.
- RED verdicts come with a ready-made prompt file (`aihelp`) so an AI coding assistant such as
  Claude Code can help rebuild or patch the software for the target, since repackaging alone
  cannot fix those cases.
- Works today: tarball ↔ tarball. deb, rpm, Arch, Alpine, dependency mapping and the wizard are
  being built (see TODO.md).
