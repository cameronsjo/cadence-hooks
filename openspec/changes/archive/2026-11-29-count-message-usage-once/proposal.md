## Why

Claude Code writes one transcript line per content block and repeats the message's usage on each. The token scan added every line, so over 30 days on one machine session cost was 2.26x and subagent cost 1.93x too high. There is no tracking issue; the pull request is cameronsjo/cadence-hooks#1709.

## What Changes

- The scan counts each usage field once per message id, at its largest value.
- Later lines of a commit's marker message are billed to no later commit, on the resume path included.
- `TOKEN_RECORD_SCHEMA_VERSION` goes to 3, because the meaning of `tokens` and `costUsd` changes. `SubagentStop` rows gain it. `diagnostics.jsonl` keeps 2.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `metrics`: "A message's usage counts once" and "Token rows state how tokens were counted" are added.

## Impact

- `crates/metrics/src/scan_tokens.rs`, `common.rs`, `log_subagent.rs`.
- Rows already written keep their inflated values. A reader that compares periods must split on `schemaVersion`.
