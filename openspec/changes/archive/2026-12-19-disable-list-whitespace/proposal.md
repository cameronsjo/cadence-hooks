## Why

`CADENCE_DISABLE` splits on commas only, while every other `CADENCE_*` list accepts commas or whitespace because models write either. `CADENCE_DISABLE="warn-main-branch enforce-worktree"` names no hook, so the guard the operator tried to switch off keeps running with no warning (cameronsjo/cadence-hooks#1932).

## What Changes

- `CADENCE_DISABLE` entries are separated by commas or whitespace. Protected guards are still refused; names are still exact and case-sensitive.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `hook-protocol`: "Selective disable" reads the list split on commas or whitespace.

## Impact

`crates/core/src/bypass.rs`, `src/bypass_report.rs` (tests now see each word of a space-separated value as its own entry), `docs/configuration.md`, `CHANGELOG.md`.
