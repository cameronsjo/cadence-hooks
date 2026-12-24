## Why

Several hooks run at once for one tool call, and each can settle a waiting guard fire. Each took the fire's marker by deleting it, and a successful delete was read as proof that no other process had it. On Windows CI, `racing_hooks_of_the_next_call_write_one_row` found two and then three rows, which needs several deletes of one file to succeed. There is no filed issue.

## What Changes

- A hook takes a fire's marker under a lock it tries and never waits for, and empties the file before deleting it. SessionEnd takes leftover markers the same way.

## Capabilities

### Modified Capabilities
- `metrics`: how one process takes the marker of a guard fire.

## Impact

`crates/metrics/src/common.rs`, `crates/metrics/src/guard_outcome.rs`. The row, the marker format and the exit codes do not change.
