## Why

`snapshot` and `log-commit` each read HEAD from their own hook payload's `cwd`. A `cd <dir> && git commit` moves the commit into another repo, and PostToolUse `cwd` follows that `cd` only when it persists. So the row gets the old repo's SHA as `commitHashBefore`, a commit that landed nothing still writes a row, or a real commit writes none (cameronsjo/cadence-hooks#1734).

## What Changes

- `snapshot` resolves the repo an unconditional leading `cd` chain lands in, when that repo is inside the session's tree, reads HEAD there, and records the repo directory on a second line of the `.before` marker.
- `log-commit` reads the after-SHA, `branch` and `repo` from the recorded directory, falling back to its own `cwd` for a SHA-only marker.
- A `cd` the resolver cannot name (conditional, or outside the session's tree) keeps today's behavior.

## Impact

- `crates/metrics/src/common.rs`, `crates/metrics/src/snapshot.rs`, `crates/metrics/src/log_commit.rs`, `tests/log_commit_repo.rs` (new).
- The `.before` marker gains an optional second line; a SHA-only marker from an older binary still parses.
