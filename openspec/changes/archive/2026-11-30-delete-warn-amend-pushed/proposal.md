## Why

`guardrails warn-amend-pushed` shipped (cameronsjo/cadence-hooks#916) but no plugin ever wired it, so it has never fired. Part of the cadence-hooks size cut (cameronsjo/cadence-hooks#1699).

## What Changes

- Delete the `guardrails warn-amend-pushed` subcommand, its registry row, source and tests, and its pending-wiring row in the registration audit.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `git-safety`: "Amend of a published commit", "Amend check follows only provable directories" are removed.

## Impact

None. `cadence git-safety` still nudges on every `git commit --amend` ("Milder history edits nudge").
