## Why

`warn-pr-issue-link` took the first `-F` anywhere in the command as the PR body file, so `git commit -F msg.txt && gh pr create --body-file body.md` read the commit message and nudged even when `body.md` said `Closes #5`. It also read a relative path against the hook process's own directory, not the session's (cameronsjo/cadence-hooks#1931).

## What Changes

- The hook reads the `--body-file`/`-F` of the `gh pr create` segment only, and resolves a relative path against the payload `cwd` and any `cd` before that segment.
- A closing keyword in a `git commit` no longer counts as the PR body's, unless the body may come from the commit (`--fill`, `git log`, `git show`). One anywhere else in the command still counts, since the body is often built in a variable or file first.
- ADD "Closing keyword reminder reads the PR's own body file".

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `pr-workflow`: one requirement added.

## Impact

- `cadence-hooks guardrails warn-pr-issue-link`: same file reader as the other body scanners; no new process.
- No `hooks.json` change in cameronsjo/cadence.
