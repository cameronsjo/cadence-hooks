## Why

A submodule's git-dir has no `commondir` file, so it reads as its own common dir and classifies as a primary checkout. Inside a linked worktree the session made as the guard asks, a commit or edit in a submodule therefore blocked, and the suggested fix (`git worktree add` for the submodule) is not how submodule changes are made (cameronsjo/cadence-hooks#1937).

## What Changes

- A submodule whose git-dir sits under a linked worktree's admin dir (`<common>/worktrees/<wt>/modules/<name>`, nested levels included) is not a primary checkout. `enforce-worktree` allows commits and edits there.
- A submodule of a primary checkout (`<common>/modules/<name>`) is judged as today: its own primary checkout.

This only removes false blocks; no new case blocks.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `worktree-enforcement`: "Primary-checkout commits and edits block" says how submodules are judged.

## Impact

`crates/core/src/worktree.rs`, `crates/core/src/gitstate.rs`, `CHANGELOG.md`.
