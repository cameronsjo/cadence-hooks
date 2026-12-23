## Why

herdr's `hc send` pastes text into a terminal and presses Enter. Sessions have used it to stage a step for a person, which ran the step; with an empty text, which ran what the person had typed; and to send a slash command, which arrived as chat. The rule against it is one line in the user-level instructions.

The 2026-12-22 audit of the cadence rules found that nothing checks it, and the operator chose to add a nudge.

## What Changes

- **New hook `guardrails warn-hc-send`** (PreToolUse Bash). It nudges every time on an empty text and on a slash command, and once a session on any other text. The nudges name `hc read` and `hc keys`.
- It enters `PENDING_WIRING_HOOKS` until the cadence-guardrails `hooks.json` entry lands in the cadence monorepo.

Sending to an agent is normal, and `hc` refuses a terminal that waits on an answer, so it is never a block (ADR-0046 rule 2).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `tool-nudges`: adds the hook.

## Impact

`crates/guardrails/src/warn_hc_send.rs`, registration in `src/`, `docs/hooks.md`, `README.md`, `CHANGELOG.md`. One new session marker, `hc-send`. No new spawns or variables.
