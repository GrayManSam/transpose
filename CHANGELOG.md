# Changelog

Versions follow 0.0.Na while transpose is pre-release; every version is tagged vX and published
as a GitHub pre-release with the wheel and source archive.

## Unreleased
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
