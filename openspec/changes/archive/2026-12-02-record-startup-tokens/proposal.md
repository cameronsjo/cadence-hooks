## Why

Every session pays a fixed context tax on turn 1: system instructions, SessionStart hook output, skill metadata and MCP tool schemas. Nothing in `sessions.jsonl` isolates it, so a hook, skill or MCP server that grows it goes unseen (cameronsjo/cadence-hooks#1743).

## What Changes

- `sessions.jsonl` rows gain `startupTokens` (`input`, `cacheCreate`, `cacheRead`, `total`): the usage on the first main-thread assistant turn. The key is absent when the session has no such turn.
- `subagents.jsonl` is left for a follow-up.

## Impact

- `crates/metrics/src/session_grade.rs` (`StartupTokens`, kept out of the grading JSON), `log_session.rs`.
- Additive field: no schema version bump.
