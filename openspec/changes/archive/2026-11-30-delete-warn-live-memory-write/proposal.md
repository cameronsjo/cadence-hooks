## Why

`cadence warn-live-memory-write` shipped but no plugin ever wired it, so it has never fired. Part of the cadence-hooks size cut (cameronsjo/cadence-hooks#1699).

## What Changes

- Delete the `cadence warn-live-memory-write` subcommand, its source and tests, and its pending-wiring row in the registration audit. Its shared `anchor_to_cwd` helper moves to `crates/cadence/src/anchor.rs` for `audit-runner-pool` and `warn-plugin-root-cruft`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `content-checks`: "Direct writes to live auto-memory" is removed, and "Advisory nudges can be silenced per repo" no longer names the hook.

## Impact

None. Direct writes to live auto-memory get no nudge, as today.
