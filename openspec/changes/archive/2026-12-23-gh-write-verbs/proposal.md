## Why

`guard-gh-write` allows six writes on a repo the operator does not own, because their verbs are not in its write set (cameronsjo/cadence-hooks#1527). The owner chose which verbs to add and accepted the new blocks, as ADR-0046 rule 4 asks.

## What Changes

- `gh run delete`, `gh run cancel`, `gh run rerun`, `gh cache delete`, `gh pr revert` and `gh repo unarchive` are judged on their target like every other gh write.
- The fix for `gh repo unarchive` names its argument, because the verb has no `-R` flag.
- `gh issue pin`, `gh pr update-branch` and `gh repo sync` stay outside the write set, by the owner's decision on the issue.

## Capabilities

### Modified Capabilities
- `repo-ownership`: what counts as a gh write, and which gh writes are not judged.

## Impact

`crates/guardrails/src/guard_gh_write.rs`, gh's flag tables in `crates/core/src/shell.rs` and `docs/configuration.md`. `inject-gh-write-context` reads the same write set, so it now nudges on these commands when they name no target.
