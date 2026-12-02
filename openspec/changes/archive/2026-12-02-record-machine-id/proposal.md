## Why

Ledgers are per machine, while GitHub counts span every machine. With no machine tag, rows from two laptops cannot be merged and told apart, and single-machine spend cannot be set against cross-machine output (cameronsjo/cadence-hooks#1738, part 2 of 3).

## What Changes

- `sessions.jsonl` and `commits.jsonl` rows gain `machineId`, beside `harness`.
- `CADENCE_MACHINE_ID` sets it when it is a short safe label. Otherwise it is the salted machine digest committed plans and `plan-links.jsonl` already carry, so rows join across them and the name itself never reaches a ledger.

## Impact

- `crates/core/src/provenance.rs` (moved from the session crate, re-exported there), `crates/metrics/src/common.rs` (`machine_id`), `log_session.rs`, `log_commit.rs`.
- Additive field: no schema version bump.
