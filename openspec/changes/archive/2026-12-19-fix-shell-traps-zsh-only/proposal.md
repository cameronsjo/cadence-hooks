## Why

`warn-shell-gate-traps` told every session "The Bash tool is zsh; `${PIPESTATUS[0]}` is empty there". On Linux and in cloud sessions the Bash tool runs bash, where `${PIPESTATUS[0]}` is the right way to capture a piped gate's status, so the nudge told the agent to drop a working idiom. The unbraced-modifier, leading-`=` and `$VAR`-command rows are zsh-only too (cameronsjo/cadence-hooks#1936).

## What Changes

- The four zsh rows fire only when the Bash tool runs zsh: `$SHELL` names `zsh`, or `$SHELL` is unset on macOS. The gate-piped row and the macOS `timeout` row are unchanged.
- ADD "Shell gate traps: zsh rows only under zsh".

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `tool-nudges`: one requirement added.

## Impact

- `cadence-hooks guardrails warn-shell-gate-traps`: reads `SHELL` from its environment; still no subprocess or file read.
- No `hooks.json` change in cameronsjo/cadence.
