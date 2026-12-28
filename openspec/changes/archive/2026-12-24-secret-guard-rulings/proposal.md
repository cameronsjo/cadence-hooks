## Why

`prevent-secret-push` blocked a push when one `diff --git` header could not be read, though its own rule is that only a found secret blocks. `prevent-secret-writes` blocked `cp .env.example .env` in a fresh checkout, where nothing can be overwritten and no value is typed. The owner ruled on both, and on scratch paths, in cameronsjo/cadence-hooks#1761.

## What Changes

- **Loosened:** an unreadable `diff --git` header warns and lets the push through. That file's name goes unchecked. Its added content is now scanned, and a secret found there still blocks.
- **Loosened:** a plain `cp` from a safe template to a `.env` or `.env.<name>` file that does not exist is allowed. Overwrites, other verbs, and values typed into a command still block.
- The content scan on Write and Edit keeps covering every path, scratch folders included. No change there.

## Capabilities

### Modified Capabilities
- `secret-push`: an unreadable diff header warns.
- `secret-writes`: a template copy onto a missing `.env` is allowed.

## Impact

`crates/cadence/src/prevent_secret_push.rs`, `crates/cadence/src/prevent_secret_writes.rs`. No wiring change.
