## Why

Every dispatched agent pays its own turn-1 context (system prompt, tools, brief) again. `sessions.jsonl` now records the session's startup tax; `subagents.jsonl` should too, so a fat agent definition shows up per dispatch (cameronsjo/cadence-hooks#1743, subagents part).

## What Changes

- `SubagentStop` rows in `subagents.jsonl` gain `startupTokens` (`input`, `cacheCreate`, `cacheRead`, `total`) from the agent transcript's earliest timestamped assistant turn. The key is absent when there is none.
- The agent transcript is read once for both cost and startup tokens.

## Impact

- `crates/metrics/src/session_grade.rs` (`startup_tokens`, which keeps sidechain rows), `log_subagent.rs`.
- Additive field: no schema version bump.
