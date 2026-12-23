## Why

`git fetch && cd <worktree>; git commit -m x` moves into a linked worktree and commits there, but `enforce-worktree` blocks it. The `;` (or a new line) runs the commit even when `git fetch` fails, so the guard also judges the start directory, a primary checkout, and treats that possibility as a reading. The same happens when the command makes the directory first (`git worktree add <dir>`, `git clone`, `mkdir`, then `cd <dir>` on its own line), because the directory is not on disk when the guard looks. ADR-0046 rule 2 lets a guard block only on what it read. Follows cameronsjo/cadence-hooks#1383, which did the same for a `cd` the guard cannot follow.

## What Changes

- A commit that lands in a primary only if an earlier step fails warns instead of blocking. The warning says to join the steps with `&&`.
- `git -C <repo> worktree add <dir>` counts as making `<dir>`, like the form without `-C`.
- A primary the commit does reach still blocks: a `cd` to a missing directory nothing in the command makes, a step that is the literal `false`, and a commit with no `cd` in front of it.

This only turns blocks into warnings; no new case blocks.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `worktree-enforcement`: adds "A primary reached only by a failed step warns".

## Impact

`crates/guardrails/src/enforce_worktree.rs`, `crates/guardrails/src/enforce_worktree/commit_gaps.rs`, `CHANGELOG.md`.
