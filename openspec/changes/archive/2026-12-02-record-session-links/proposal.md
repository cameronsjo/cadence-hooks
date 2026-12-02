## Why

Raw transcripts expire after `cleanupPeriodDays`, taking the PR links and interrupt counts with them (cameronsjo/cadence-hooks#1738). Reports that join a session to its PR lose that history after a month.

## What Changes

- Each `sessions.jsonl` row gains `prLinks`, the distinct PR URLs from the transcript's `pr-link` rows, and `interrupts`, the number of times the operator stopped a turn.
- The `machineId` stamp and the model-versus-operator time split in the same issue are left for their own changes.

## Impact

- `crates/metrics/src/session_outcomes.rs`, `crates/metrics/src/log_session.rs`.
- Additive fields: `schemaVersion` does not change.
