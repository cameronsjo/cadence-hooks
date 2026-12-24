## Why

`denials.jsonl` records that a guard denied or nudged, not what the session did next (cameronsjo/cadence-hooks#1602). A nudge that changes behavior cannot be told from one that is ignored. `block-verdicts.jsonl` follows blocks only, and only to the same hook's next allowed run.

## What Changes

- A deny, ask or nudge on a tool call leaves a marker in local state. The session's next tool call settles it, whichever cadence hook sees that call first.
- Settling appends one row to `guard-outcomes.jsonl`: `retried-same`, `changed`, `different-tool` or `none`, keyed to the denial row by session, hook, event and timestamp.
- Calls sent in one assistant message do not settle each other, and a subagent's calls do not settle its parent's fires.
- `log-session` closes what is left at SessionEnd, and `metrics rotate` sweeps markers of sessions that never ended.

No verdict, message or exit code changes. No new nudge is added.

## Capabilities

### Modified Capabilities
- `metrics`: a ledger of what followed each guard fire.

## Impact

`crates/metrics/src/guard_outcome.rs` (new), `log_denial.rs`, `log_session.rs`, `rotate.rs`, `crates/core/src/transcript.rs`, `src/dispatch.rs` and docs. An allowed run with nothing pending tries to read one absent directory.
