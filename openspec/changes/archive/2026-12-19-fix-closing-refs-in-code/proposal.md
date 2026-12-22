## Why

`extract_refs` matched closing keywords on the raw PR body, so a PR template comment (`<!-- e.g. Closes #123 -->`) or a code example (`` `Closes #12` ``, a fenced `Fixes #12`) counted as a closing reference. GitHub ignores those, so the issue stayed open and `verify-pr-autoclose-wait` closed it as a straggler; the create flow also warned about such refs (cameronsjo/cadence-hooks#1924).

## What Changes

- `extract_refs` drops HTML comments, fenced code blocks and inline code spans before it matches closing keywords. Both the create and merge flows use it.
- MODIFY "Auto-close verification and straggler close".

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `pr-workflow`: one requirement modified.

## Impact

- `cadence-hooks guardrails verify-pr-autoclose` and `verify-pr-autoclose-wait`: fewer refs read; no new `gh` call.
- `warn-pr-issue-link` is unchanged.
- No `hooks.json` change in cameronsjo/cadence.
