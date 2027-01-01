# Agent guide for transpose

Read docs/SPEC.md first: it defines the contracts and which files each work unit owns.

- Python 3.12+, four-space indent, full type annotations, mypy strict, ruff (100 cols).
- Run `scripts/check.sh` before reporting work; it must be green. Heavy checks: `nice -n 10`.
- Packages are untrusted input: every archive member goes through `transpose.safety` (tar members
  through `formats/_tar.stage_members`). Never execute anything from a package; never need root.
- Facts in data files (`src/transpose/data/`, `src/transpose/deps/data/`), not in code, each with a source.
- Never fabricate test output, version numbers or dependency mappings; unknown stays unknown.
- No AI or tool attribution in commits, comments or docs.
- Small commits with plain subjects. Work on unit branches; main moves only by reviewed merge.
