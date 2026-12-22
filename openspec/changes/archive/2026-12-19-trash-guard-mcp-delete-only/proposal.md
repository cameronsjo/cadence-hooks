## Why

`trash-guard` judged any payload carrying `operation: "delete"` as a harness delete. Two shapes carry it: an `mcp__*delete*`/`*remove*` tool call, and a Codex `apply_patch` `*** Delete File:` normalized into an `Edit`. On 2026-12-02 the operator ruled (cameronsjo/cadence#2449) that the PreToolUse matcher stays `^Bash$|^mcp__…` plus `Write`, with no `Edit`. No trash-guard matcher fires on `apply_patch` or `Edit` under Claude Code, so the patch leg had no caller, and the spec promised a block that the wiring never delivers (cameronsjo/cadence-hooks#1802).

## What Changes

- The delete branch of `judge()` runs only for a tool whose name starts with `mcp__`. A Codex `apply_patch` delete or an `Edit` payload carrying `operation: "delete"` is no longer judged as a harness delete.
- The MCP delete route keeps blocking. It had no test of its own; it gets unit tests, a binary test, and the liveness probe now drives it instead of an `Edit` payload.
- The registration audit's `MULTI_MATCHER_HOOKS` row for `obsidian trash-guard` already names Bash, Write and `mcp__obsidian__delete_note`, not Edit, so it stays as it is.

Surfaces: `trash-guard` (PreToolUse) exit code, 2 to 0, for a non-MCP payload with `operation: "delete"` only. No message text changes. No hooks.json change in cameronsjo/cadence.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `obsidian-vault`: "Empty writes and harness deletes" names the MCP delete tool as the harness delete it blocks, in place of `apply_patch`.

## Impact

`crates/obsidian/src/trash_guard.rs`, `crates/obsidian/src/trash_guard_liveness.rs`, `tests/patch_normalization.rs`, `docs/hooks.md`, `CHANGELOG.md`.
