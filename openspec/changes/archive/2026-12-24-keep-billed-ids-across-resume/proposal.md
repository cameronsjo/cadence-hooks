## Why

`log-commit` remembers the messages its rows billed only while the session has a commit counter, and `log-session` deletes that memory at `SessionEnd`. A resumed session has neither, so a message with lines on both sides of a commit is still billed twice there (cameronsjo/cadence-hooks#1786).

## What Changes

- `log-commit` records billed message ids and the last transcript offset with or without a counter.
- `log-session` keeps both at `SessionEnd` and clears the rest of the session's commit state. The existing 7-day sweep removes them, and runs from `log-session` where `metrics rotate` does not run.

## Capabilities

### Modified Capabilities
- `metrics`: which sessions remember billed messages, and for how long.

## Impact

`crates/metrics/src/session_commits.rs`, `crates/metrics/src/log_session.rs`, comments in `crates/metrics/src/rotate.rs`, `docs/configuration.md`. No row format changes.
