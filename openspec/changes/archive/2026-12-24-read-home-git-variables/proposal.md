## Why

`enforce-worktree` reads `git --git-dir=$HOME/<repo>/.git commit` and blocks it when `<repo>` is a primary checkout, but calls the same path in `GIT_DIR=$HOME/<repo>/.git git commit`, or in an `export`, a guess and only warns (cameronsjo/cadence-hooks#1841). It gave up on `$HOME` because an assignment came first, though assigning `GIT_DIR` cannot change `HOME`.

## What Changes

- `$HOME` is expanded in a command that assigns or exports only `GIT_DIR`, or `GIT_DIR` and `GIT_WORK_TREE` together, besides the commands already known to leave `HOME` alone. This covers `cd $HOME/…` in such a command too.
- Such a commit into a primary blocks, and one into a linked worktree passes without the warning.

## Capabilities

### Modified Capabilities
- `worktree-enforcement`: which directory values the guard reads.

## Impact

`crates/guardrails/src/enforce_worktree.rs`. A command that assigns or exports any other variable keeps the warning.
