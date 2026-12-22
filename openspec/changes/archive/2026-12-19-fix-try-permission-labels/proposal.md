## Why

cameronsjo/cadence-hooks#1927: `try` decoded only a re-prompt block and a nudge from a hook's stdout. A PreToolUse `permissionDecision: "ask"` envelope was labelled `ALLOW`, and a PostToolUse `updatedToolOutput` rewrite showed as `ALLOW` or `NUDGE`. `try` exists to show what Claude Code will do with a hook's answer, so it misreported every guard that gates on the user.

## What Changes

- `try` decodes `permissionDecision` and labels it `ASK (permission prompt)`, `DENY` or `ALLOW (permission granted)`, printing the reason as text.
- `try` decodes `updatedToolOutput` and labels it `REWRITE (tool output replaced)`, printing the replacement as text.
- MODIFY "Try runs a hook on a sample" in `cli` to point at a new requirement, and ADD "Try outcome labels".

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cli`: one requirement modified, one added.

## Impact

- `cadence-hooks try`: report wording only. Exit codes are unchanged.
- No `hooks.json` change in cameronsjo/cadence.
