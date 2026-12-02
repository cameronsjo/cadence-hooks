## Why

A PreToolUse block stops only the call it blocks. Other tool calls sent in the same assistant message still run: a scan of local transcripts found 61 of 73 calls placed after a blocked call in the same message succeeded, and none was cancelled. The identity block message says nothing about this, so a model can read the block as "nothing ran" and miss that a dependent deploy, commit or push in the same batch already went through (cameronsjo/cadence-hooks#1673).

## What Changes

- The identity tier's block message gains one closing line on the blocking arm only: this call did not run, other tool calls in the same message were not stopped and may already have run, so check any that depended on it before retrying.
- Warn mode and the `CADENCE_ALLOW_SENSITIVE_TERMS` bypass keep their current message: the call runs there, so "did not run" would be false.
- No verdict, exit code or switch changes.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `external-content`: adds "Identity block names the rest of the batch".

## Impact

- `crates/cadence/src/redact_external_content.rs` (`build_identity_message`). Its one caller, `combine`, serves Bash posts, Write/Edit and MCP, so every identity block carries the line.
- The `redact-scan` CLI header is unchanged; a scan blocks no batch.
