## Why

`doctor --quiet` runs at every SessionStart, and on a machine with a few hundred plugin installs and multi-megabyte ledgers it took about 0.8 s (p50) to print nothing. Most of that time went to checks whose findings `--quiet` never prints. Part of the cadence-ecosystem plugins-and-mods latency plan (Task 4), which has no tracker issue of its own.

## What Changes

- `CADENCE_DOCTOR_TIMINGS=1` prints one stderr line per check with its wall-clock time, for profiling. Names and numbers only.
- `--quiet` skips every check that cannot produce a blocker: telemetry staleness, ledger canary, hook latency and time budgets, ledger size, rotation, cloud sync, guardrails identity, inert permissions, rules drift, the marketplace remote check (one `git remote get-url` subprocess per marketplace), and repo config. The health ledgers are read only when the daily `health.jsonl` snapshot is due, so that snapshot is still written exactly as before. A source test fails when a skipped region calls a function that can build a blocker.
- `--quiet` reads only `version_mismatch` rows of `failopen.jsonl`, the one fail-open reason whose finding can block.
- Shared work is done once per run, in every mode: `failopen.jsonl` is parsed once (not once per reason) and out-of-window lines are skipped before parsing; each `marketplace.json` is parsed once (not twice per install); `PATH` lookups, command parsing and per-install-dir emptiness checks are remembered; a hook command's line number is computed only when it has a finding.
- No finding, blocker, bypass line or exit code changes. `scripts/doctor-quiet-diff.py` runs two builds over a staged configuration for each blocker kind and both enforcement switches and fails on any stdout, exit code or metrics side-effect difference.

## Impact

- `src/doctor.rs`, `crates/metrics/src/log_failopen.rs`, `crates/metrics/src/health.rs`, `crates/metrics/src/failopen_disclose.rs`, `scripts/doctor-quiet-diff.py` (new).
- The full `doctor` report is unchanged apart from being faster.
