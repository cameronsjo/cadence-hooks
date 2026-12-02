## Why

Four ledger keys never hold a value, because the hook payloads they copy never carry them. Over the real ledgers on one machine, 0 of 2440 `sessions.jsonl` rows had a non-null `agentId`, `parentSessionId` or `durationApproxMs`, and 0 of 4744 `askuserquestion.jsonl` rows had a non-null `model` (cameronsjo/cadence-hooks#1591). `SessionEnd` fires only for main sessions and carries no timer, and Pre/PostToolUse payloads carry no model. A reader sees a key that looks like data and is always null.

## What Changes

- `log-session` stops writing `agentId`, `parentSessionId` and `durationApproxMs`. `durationMs`, worked out from the start marker, stays the row's duration.
- `log-ask-user-question` stops writing `model` on `asked` and `answered` rows. The session's model is on its `sessions.jsonl` row, joined on `sessionId`.
- `ASKUSERQUESTION_SCHEMA_VERSION` goes from 1 to 2, since a key is removed. `TOKEN_RECORD_SCHEMA_VERSION` stays 3: it is shared with the `commits` and `subagents` rows and means tokens are counted once.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `metrics`: "AskUserQuestion stance and answers" no longer lists `model` on the `asked` row.

## Impact

- `crates/metrics/src/log_session.rs`, `crates/metrics/src/log_askuserquestion.rs`, `crates/metrics/src/common.rs`. No wiring change. Rows already written keep their null keys.
