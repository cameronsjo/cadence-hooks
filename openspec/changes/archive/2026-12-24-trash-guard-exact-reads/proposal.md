## Why

From a cwd inside the vault, `trash-guard` blocked a deletion unless it could prove the whole command left the vault alone. `npm test && rm -rf /tmp/out`, `rm -rf /tmp/build-*` and most `mktemp` scripts were blocked, though none deletes a vault file. The owner ruled that it blocks only what it read exactly (cameronsjo/cadence-hooks#1638, 2026-12-24).

## What Changes

- **BREAKING (loosens a guard)**: a variable, `xargs` input, the output of a substitution, a relative path after a directory change the guard cannot follow, and a nest too deep to read no longer block.
- **BREAKING (loosens a guard)**: what runs beside a deletion is no longer judged, so `ln -s <vault> /tmp/l; rm -rf /tmp/l/` is allowed, from inside or outside the vault.
- `find`, `git rm` and `eval` are judged by the paths they name, like `rm`.
- A literal path in the vault or a parent of it, a relative glob, and a `find` start path in the vault still block.
- The `mktemp` rules are removed: such an operand is a substitution, which never blocks.

## Capabilities

### Modified Capabilities
- `obsidian-vault`: which deletions `trash-guard` blocks.

## Impact

`crates/obsidian/src/trash_guard.rs`. Clobbering redirects, empty Writes, MCP deletes and `trash-guard-liveness` are unchanged.
