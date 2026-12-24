## Why

Several small guards block on something that is not one of the costly harms ADR-0046 allows a block for, or block on input they did not read exactly. The owner ruled on each (cameronsjo/cadence-hooks#1638, 2026-12-24).

## What Changes

- **BREAKING (loosens a guard)**: `guard-dotfiles`, `guard-held-close`, `memory-guard`, `lint-plan-shape` and `validate-frontmatter` nudge instead of blocking. The write, close or plan goes ahead.
- **BREAKING (loosens a guard)**: `guard-critical-grade` blocks only a literal Critical label. A label the shell computes or a body it cannot read is allowed.
- `guard-held-close` leaves the confirm tier: there is no block to confirm. Its nudge names the `gh issue reopen` that undoes the close.
- `guard-dotfiles` no longer blocks a payload it cannot parse.
- `lint-plan-shape` says everything in one nudge: the `Panel:` fix, the other missing stanzas and the reminders.

## Capabilities

### Modified Capabilities
- `issue-guards`, `tool-nudges`, `content-checks`, `plan-lifecycle`.

## Impact

`crates/guardrails`, `crates/cadence`, `crates/session`, `crates/rules`, `src/registry.rs` and `scripts/confirm-tier-compare.py`. `guard-browser-device`, `guard-op-vault-scan` and `guard-read-model` keep their blocks; their lines in ADR-0046 live in another repo. `guard-dotfiles` stays protected from `CADENCE_DISABLE`; it is off unless `CADENCE_GUARD_DOTFILES=1`.
