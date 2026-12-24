## Why

A `denials.jsonl` row names the hook but not which of its rules fired (cameronsjo/cadence-hooks#1754). Finding out what drove the nudge volume in cameronsjo/cadence-hooks#1593 meant joining rows against transcripts, and transcripts expire.

## What Changes

- A check result can carry an optional rule name, a fixed string in the hook's source.
- Every `denials.jsonl` row has a `rule` field: that name, or null for a hook that names none.
- `git-safety` and `warn-overshare` name their rules. Other hooks adopt it one at a time.

No verdict, message or exit code changes. The `rule_id` in `BlockMetadata` is a separate field and is not copied into the row.

## Capabilities

### Modified Capabilities
- `hook-protocol`: denial rows name their rule.

## Impact

`crates/core/src/lib.rs`, `crates/metrics/src/log_denial.rs`, `src/dispatch.rs`, `git_safety.rs`, `warn_overshare.rs` and docs.
