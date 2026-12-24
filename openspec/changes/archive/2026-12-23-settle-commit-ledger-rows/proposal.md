## Why

Four open choices about the commit ledger were settled (cameronsjo/cadence-hooks#1752, #1767, #1768, #1786). Until now:

- `commits`, `subagents`, `skills` and `polish_nudges` rows carried parent and source agent ids that no hook payload fills, so they were always null.
- `git -C <dir> commit` was never logged, because only a leading `cd` was followed.
- A `cd` out of the session's tree paired one repo's before-SHA with another's after-SHA, or logged a commit that never happened.
- A message with transcript lines on both sides of a commit was billed in both rows, so commit rows could exceed the session row.

## What Changes

- The three null fields are dropped from `MetricsInput` and every row. `SKILL_SCHEMA_VERSION` goes to 2; `TOKEN_RECORD_SCHEMA_VERSION` stays 3, as in #1591.
- `snapshot` follows `git -C` with the same limit as `cd`. Commits made inside a script stay unlogged, and the flatline notice says so.
- The `.before` marker always names the directory HEAD was read from, and says when it could not name the commit's repo. `log-commit` then drops a row whose own `cwd` is in another repo.
- The session row is authoritative. `log-commit` remembers which messages it billed.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `metrics`

## Impact

- `crates/metrics`, and a new `commit_repo_dir` in `crates/core/src/target_repo.rs`. No guard reads it, so no verdict changes.
- cameronsjo/cadence needs a separate `if:` entry for `git -C` on `snapshot` and `log-commit`, and its schema doc drops the removed keys.
