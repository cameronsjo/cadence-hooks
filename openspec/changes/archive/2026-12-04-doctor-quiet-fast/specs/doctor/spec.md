## ADDED Requirements

### Requirement: Quiet preflight skips advisory checks
`doctor --quiet` SHALL skip every check that cannot produce a blocker, and MUST still run every check that can, so its stdout, its exit status and the blockers it counts are the same as when every check runs. It SHALL read the health ledgers only when the daily `health.jsonl` snapshot is due, so the snapshot is written exactly as it would be otherwise.

#### Scenario: Advisory checks under --quiet
- **WHEN** `doctor --quiet` runs on a machine with stale telemetry, cloud-synced directories and a drifted marketplace remote
- **THEN** none of those checks runs, no `git` subprocess starts, and stdout and the exit status are those of the blocker checks alone

#### Scenario: Snapshot still due
- **WHEN** `doctor --quiet` runs and no `health.jsonl` snapshot was written in the last 24 hours
- **THEN** the health ledgers are read and the snapshot is written

### Requirement: Per-check timing profile
With `CADENCE_DOCTOR_TIMINGS=1`, `doctor` SHALL print one line per check to stderr, `cadence-hooks doctor: timing <check> <N>us`, holding only the check name and its wall-clock microseconds. Any other value, or the variable unset, MUST print nothing extra. Stdout and the exit status MUST NOT change.

#### Scenario: Profiling a quiet run
- **WHEN** `CADENCE_DOCTOR_TIMINGS=1 cadence-hooks doctor --quiet` runs with no blockers
- **THEN** stdout is empty, the exit status is 0, and stderr has one timing line per check that ran
