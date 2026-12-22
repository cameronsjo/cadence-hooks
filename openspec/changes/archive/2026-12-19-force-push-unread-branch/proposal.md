## Why

`git-safety` blocks `git push --force origin HEAD` when git cannot name the current branch (not a repository, a detached `HEAD`). The guard did not read a protected branch there, so the block breaks cadence-ecosystem ADR-0046 rule 2: a guard blocks only what it read exactly. The guard review under cameronsjo/cadence-hooks#1443 listed it (cameronsjo/cadence-hooks#1638).

## What Changes

- A bare-`HEAD` force push blocks only when the current branch reads as `main` or `master`.
- When git cannot name the branch, the push falls through to the routine force-push nudge, as a feature branch does.
- A timed-out branch probe still records a suppressed block, and now outranks an unresolvable reading so the record is kept.

## Impact

- `crates/cadence/src/git_safety.rs`
- Spec `git-safety`, requirement "Protected branches"
