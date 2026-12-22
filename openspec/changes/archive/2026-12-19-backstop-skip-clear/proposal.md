## Why

`/clear` fires SessionEnd with reason `clear`, and the session that follows runs `backstop-warn` with source `clear`. The backstop treated that as the last session leaving the repo, so after `/clear` (or plan mode's approve-and-clear) in a dirty tree the next session was told the last session left loose ends, about work it is continuing.

Tracking: #1928.

## What Changes

- `session backstop-record` writes no marker when the SessionEnd `reason` is `clear`.
- `session backstop-warn` neither shows nor deletes the marker when the SessionStart `source` is `clear` or `compact`; a later fresh start still sees it.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `session-coordination`: adds "Backstop skips a clear", beside "Loose-ends backstop".

## Impact

`crates/session/src/backstop.rs`; `crates/core/src/lib.rs` and `src/dispatch.rs` so a `group` member receives the SessionEnd `reason`; `CHANGELOG.md`. No wiring change.
