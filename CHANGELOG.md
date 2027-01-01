# Changelog

Versions follow 0.0.Na while transpose is pre-release; every version is tagged vX and published
as a GitHub pre-release with the wheel and source archive.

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
