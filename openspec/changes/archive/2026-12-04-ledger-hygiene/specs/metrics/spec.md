## ADDED Requirements

### Requirement: Version-mismatch rows are limited to one per version pair per day
`failopen.jsonl` SHALL gain at most one `version_mismatch` row per (binary version, namespace, subcommand) per UTC day. A repeat the same day MUST write no row and MUST NOT change the exit code or the stderr notice. A marker under `state/` records each pair, and a marker that cannot be written MUST NOT suppress the row. Other `reason` values are not limited.

#### Scenario: Same unknown subcommand called repeatedly
- **WHEN** `cadence-hooks future-plugin some-hook` runs three times in one UTC day
- **THEN** `failopen.jsonl` holds one `version_mismatch` row for it, and each run exits 1 with the same stderr notice

#### Scenario: A second pair
- **WHEN** `cadence-hooks future-plugin other-hook` runs the same day
- **THEN** it writes its own row

#### Scenario: A later day
- **WHEN** the pair's marker names an earlier UTC day
- **THEN** the pair writes a row again

### Requirement: hooks.jsonl is a slow-run list
`hooks.jsonl` SHALL hold only hook runs whose wall-clock time exceeds `CADENCE_HOOK_TIMING_THRESHOLD_MS` (default 1000), so its row count MUST NOT be read as a count of runs. Every run with a session ID is counted in the `hookTime` block of the `sessions.jsonl` row, and `rollups/hook-calls-daily.jsonl` holds completed-day allow counts, not counts of every run.

#### Scenario: A fast hook
- **WHEN** a hook finishes under the threshold
- **THEN** it writes no `hooks.jsonl` row, and its run is still in the session's `hookTime`
