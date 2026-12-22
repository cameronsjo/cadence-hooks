## Why

`memory-guard` blocked any call that left `MEMORY.md` over 200 lines, without comparing it to the file as it stands. Once the file was over the limit, every Edit that moved lines out was blocked until one edit got it under 200, though that is what the block message asks for. A call with no new text (an MCP move, rename or delete) fell back to the on-disk file and was blocked too (#1922).

## What Changes

- An over-limit result blocks only when it is longer than the current file. A result no longer than the current file nudges instead.
- A call with no new text to measure is allowed.
- The change only removes blocks.

## Capabilities

### Modified Capabilities

- `content-checks`: "Auto-memory line limits" blocks only growth past the limit; adds "An over-limit MEMORY.md can shrink or move".

## Impact

`crates/cadence/src/memory_guard.rs`, `CHANGELOG.md`. Closes cameronsjo/cadence-hooks#1922.
