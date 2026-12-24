## Why

Three ordinary spellings let a `gh` write to someone else's repository pass `guard-gh-write` (cameronsjo/cadence-hooks#1642):

- `(gh issue create -R evil/x)`: the paren sticks to `gh`, so no write is seen. `( gh … )` with a space already blocks.
- `bash -c 'export GH_REPO=evil/x; gh pr merge 5'`: the export was read only when the command's own shell ran it.
- An untargeted write in a checkout with an owned `origin` and an unowned remote named `github`: gh takes `github` before `origin`, and the guard never read it.

## What Changes

- A write directly after a subshell's `(` is judged like any other.
- A literal `export GH_REPO=` in a child shell's script applies to the `gh` writes in that script.
- With no `upstream` remote, a remote named `github` is judged beside `origin`, unless `gh repo set-default` picked another repository.

## Capabilities

### Modified Capabilities
- `repo-ownership`: which targets `guard-gh-write` reads.

## Impact

`crates/guardrails/src/guard_gh_write.rs`. Its shared argv reader also serves `inject-gh-write-context`, which now nudges on `(gh pr create)`. One more `git remote` probe runs for an untargeted write in a checkout with no `upstream`, and a `git config` probe when it has a `github` remote.
