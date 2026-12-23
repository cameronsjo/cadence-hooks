## Why

An unattended worker is sent back up to three times when `scripts/check.sh` fails only because the machine lacks a tool. A cloud image without `lychee` or `actionlint` would do this on every stop, and the worker cannot fix it.

## What Changes

- `session stop-check` reads exit 69 (`EX_UNAVAILABLE`) from the check as "a tool it needs is missing": the worker stops, the result is reported as unknown, and the record file gains an `unavailable` line.
- This repo's `scripts/check.sh` runs every step whose tools are present, and exits 69 when none of those failed but a missing tool kept some from running. A real failure still exits 1.

## Impact

- Specs: `session-coordination`
- Code: `crates/session/src/stop_check.rs`, `scripts/check.sh`
- Follows cameronsjo/cadence#2982, where the review raised the missing tools.
