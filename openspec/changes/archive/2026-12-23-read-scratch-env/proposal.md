## Why

A review skill keeps a PR number, branch and folder in a scratch `context.env`, and `prevent-secret-leaks` blocks every read of it by name (cameronsjo/cadence-hooks#1849).

## What Changes

- Read, Grep and Bash readers may read a `<name>.env` in a system temp folder, outside any repo, when its content on disk holds only plain settings.
- `.env`, `.env.<x>` and any file with something secret-shaped in it keep the block.

## Capabilities

### Modified Capabilities
- `secret-reads`: adds the scratch settings carve-out.

## Impact

`crates/cadence/src/scratch_env.rs` (new), `prevent_secret_leaks.rs` and `docs/hooks.md`. A short secret under a harmless name, such as `NAME=hunter2`, would be read.
