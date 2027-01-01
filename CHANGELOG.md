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
