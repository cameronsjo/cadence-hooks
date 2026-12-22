## Why

GitHub applies closing keywords only when a PR merges into the repository's default branch. `verify-pr-autoclose-wait` never read the PR's base, so merging a stacked PR into another feature branch left its `Closes #N` issues open, as GitHub intends, and the hook then closed them as stragglers before the work reached the default branch (cameronsjo/cadence-hooks#1923).

## What Changes

- The merge flow reads the PR's `baseRefName` and the repository's default branch. When they differ, or either cannot be read, it waits on nothing, closes nothing and exits 0 silently.
- ADD "No straggler close off the default branch".

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `pr-workflow`: one requirement added.

## Impact

- `cadence-hooks guardrails verify-pr-autoclose-wait`: one more `gh repo view` call on a merge whose body has closing refs.
- No `hooks.json` change in cameronsjo/cadence.
