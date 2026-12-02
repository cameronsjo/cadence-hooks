## Why

`log-session` records what a session cost but not what it produced, so "what did the money buy" has to be rebuilt from transcripts, which expire after `cleanupPeriodDays` (cameronsjo/cadence-hooks#1736).

## What Changes

- Each `sessions.jsonl` row gains an `outcomes` object: `pushes`, `prsOpened`, `prsMerged`, `issuesFiled` and `filesWritten`, counted from the transcript `log-session` already scans.
- Counts only, never a name or path.

## Impact

- `crates/metrics/src/session_outcomes.rs` (new), `crates/metrics/src/log_session.rs`.
- Additive field: `schemaVersion` does not change.
