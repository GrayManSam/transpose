# Build workbook

How transpose is built: a spec-driven, multi-agent pass with independent review at every step.
The orchestration script is run with [baton](https://github.com/GrayManSam/baton) so it survives
account switches and resumes from checkpoints; persona steps are shared across vendors (Codex,
Grok, Claude) and a cross-vendor critique runs through [First Chair](https://github.com/GrayManSam/firstchair).

## Phases

| Phase | Who | Output |
|---|---|---|
| Baseline | test engineer | core gate green on `main`, starting commit recorded |
| Build (per unit, pipelined) | builder persona → domain reviewer → fix → re-review | one branch per unit, in its own worktree |
| Integrate | systems programmer | `--no-ff` merges in order deps → deb → rpm → arch/apk → wizard; format matrix test; real-package test; CI install matrix |
| QA loop (≤ 3 rounds) | 5-lens scored panel + First Chair critique (Codex lead, Grok/Gemini/Copilot critics) → fixer | every score ≥ 8, no failing check, no blocker/serious finding |
| Release | release steward | version bump, changelog, TODO ticks; tag-first commands |

## Work units

See [docs/SPEC.md §6](../docs/SPEC.md). File ownership is disjoint so units build in parallel.

| Unit | Builder | Reviewer |
|---|---|---|
| U4 deps + compat | systems programmer (Dennis Ritchie tradition) | distro packaging engineer |
| U1 deb | distro packaging engineer (Ian Murdock tradition) | distro packaging engineer (fresh seat) |
| U2 rpm | distro packaging engineer | distro packaging engineer (fresh seat) |
| U3 arch + apk | distro packaging engineer | distro packaging engineer (fresh seat) |
| U5 wizard | terminal UX engineer (Douglas Engelbart tradition) | adversarial reviewer (Richard Feynman tradition) |

## QA rubric (1–10, pass ≥ 8)

| Criterion | Lens | Question |
|---|---|---|
| correctness | adversarial reviewer | Does every acceptance item work when driven for real? |
| packaging_fidelity | distro packaging engineer | Would each output install, upgrade and remove cleanly on its target? |
| safety | security engineer (Ross Anderson tradition) | Can a hostile package escape, bomb, or execute? |
| test_coverage, type_safety | type steward (Niklaus Wirth tradition) | Is every criterion tested; is the code strictly typed and data-driven? |
| ux | terminal UX engineer | Can a tired person finish the wizard by keyboard at 80x24? |

## Rules every step follows

- Evidence before claims; tool output is quoted, never invented.
- Untrusted packages: never executed, never installed, never root.
- Heavy work runs in CI (container install matrix), not on the developer laptop.
- Agents never push, tag or touch `main`; the maintainer merges after QA passes.

## Runs

| Run | Date | Result |
|---|---|---|
| core review 1 (Codex via First Chair) | 2027-01-01 | 4 blockers + serious findings fixed in f1ac807 |
| core review 2 (Copilot via First Chair) | 2027-01-01 | 28 findings triaged, real ones fixed in 9459c7b |
| core verify (Codex lead, Copilot critic) | 2027-01-01 | 17 findings fixed in d70700e, 0d2ae81; released v0.0.2a |
| transpose-v002 (agent build: deb, rpm, arch/apk, deps, wizard) | 2027-01-01 | units built and reviewed; integration and QA running; target v0.0.3a |
