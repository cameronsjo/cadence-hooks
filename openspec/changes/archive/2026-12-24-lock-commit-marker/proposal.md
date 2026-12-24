## Why

Two `log-commit` processes can run for one commit. Each took the `.before` marker by deleting it, and a successful delete was read as proof that no other process had it. On a macOS CI run, `concurrent_log_commits_write_one_row` found two rows, which needs both deletes to succeed. There is no filed issue.

## What Changes

- `log-commit` takes the marker under a lock it tries and never waits for, and empties the file before deleting it.

## Capabilities

### Modified Capabilities
- `metrics`: how one `log-commit` process takes the marker.

## Impact

`crates/metrics/src/common.rs`, `crates/metrics/src/log_commit.rs`. The row, the marker format and the exit code do not change.
