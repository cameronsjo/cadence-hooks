## Why

Two ledger facts mislead anyone reading them (cameronsjo/cadence#2315):

- `failopen.jsonl` held about 14.6k rows, 11,028 of them `version_mismatch`. One unknown subcommand wired into a plugin writes a row on every hook call, which buries the rows that matter.
- `hooks.jsonl` reads like a run log but holds only runs over 1000 ms, so its counts say nothing about how often a hook ran.

About 178 of 3030 `hooks.jsonl` rows carry a synthetic `sessionId` (`null`, `"x"`, `"bench"`). They all predate 2026-10-18. The isolation work in #1586 (2026-10-31) already fixed the two test paths that leaked and told hand probes to set `CADENCE_METRICS_DIR`, so there is no live leak to fix here.

## What Changes

- `log_failopen` writes a `version_mismatch` row once per (binary version, namespace, subcommand) per UTC day. A marker in `state/` (via `claim_daily_alarm`) holds each pair. Other reasons are untouched. An unwritable marker writes the row.
- The `metrics` spec and the `log_timing.rs` module doc say `hooks.jsonl` is a slow-run list and name where per-run data lives.

## Impact

- `crates/metrics/src/log_failopen.rs`, `crates/metrics/src/log_timing.rs`, `openspec/specs/metrics/spec.md`, `tests/failopen_telemetry.rs`.
- `doctor` reads the same (namespace, subcommand) pairs, so its wired and ad hoc split and its exit codes do not change. The `version_mismatch: N` count in its message now counts pair-days.
- No writer filters on session id format.
