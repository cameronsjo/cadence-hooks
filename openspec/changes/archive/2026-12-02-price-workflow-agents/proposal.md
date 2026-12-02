## Why

A workflow's agents write their transcripts under the run (`subagents/workflows/<run>/agent-<id>.jsonl`), not beside the session's other agents. `log-subagent` looked only at the plain path, so their `SubagentStop` rows logged `model`, `byModel` and `costUsd` as null (cameronsjo/cadence#2423).

## What Changes

- When the plain agent transcript is not a file, `log-subagent` prices the first `subagents/workflows/<run>/agent-<id>.jsonl` that is.

## Impact

- `crates/metrics/src/log_subagent.rs`. No row shape change.
