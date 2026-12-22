## Why

#1531: `git-safety` blocks `git reset --hard` and `git checkout -- .`, but allows `git checkout -f <branch>`, `git switch -f <branch>` and `git switch --discard-changes <branch>`, which throw away uncommitted edits to tracked files the same way.

## What Changes

- A forced branch switch nudges: `git checkout` with `-f`/`--force` (or a short cluster carrying `f`), and `git switch` with `-f`, `--force` or `--discard-changes`. Only flags before `--` count.
- The nudge names the action (ADR-0046 rule 3): run `git stash` first to keep the edits.
- A nudge, not a block. Blocking would add ALLOW→BLOCK rows, which ADR-0046 rule 4 needs the operator to accept, and #1443 is narrowing the command-text guards. A forced switch is usually deliberate, and `git stash` is one step away.
- ADD "Forced branch switch nudges" to `git-safety`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `git-safety`: one requirement added.

## Impact

- `crates/cadence/src/git_safety.rs`. No block changes, so no new ALLOW→BLOCK row in the everyday corpus.
- No `hooks.json` change in cameronsjo/cadence: git-safety's wiring already covers `git checkout` and `git switch`.
