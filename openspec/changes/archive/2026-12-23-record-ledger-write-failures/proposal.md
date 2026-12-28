## Why

A metrics ledger that cannot be written loses its rows with no record (cameronsjo/cadence-hooks#1697). Every writer discarded the error, so a ledger that is a symlink, a directory or read-only looks the same as a quiet week.

## What Changes

- Every ledger writer appends through one shared helper. A failed append adds a `ledger_write_failed` row to `failopen.jsonl`, once per ledger per UTC day.
- `doctor` warns about those rows, and about a metrics directory or `failopen.jsonl` that cannot be written, which no hook can record.
- A `Skill` or `AskUserQuestion` call whose `tool_input` is not an object writes a `schema_drift` row, so a `skills.jsonl` row with a null `skill` has an explanation.

A failed write still changes no verdict, output or exit code.

## Capabilities

### Modified Capabilities
- `metrics`: failed appends are recorded.
- `doctor`: lost rows and an unwritable metrics directory are warnings.
- `hook-protocol`: the drift row and the list of fail-open reasons.

## Impact

`crates/metrics` (every `log_*` writer, `common.rs`, `ledger_canary.rs`), `crates/session` (`timer.rs`, `persist_plan.rs`), `crates/core/src/lib.rs` and `src/doctor.rs`. Row formats of the existing ledgers do not change.
