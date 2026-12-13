## Why

When a session queues a desk item with `forgectl desk add` (or `desk ask`) and never starts `forgectl desk watch`, it does not learn the item finished, and the operator has to tell it. The rule lives only in auto-memory today. Tracking: Linear CAM-2555.

## What Changes

- **New hook `session nudge-desk-watch`** (UserPromptSubmit, advisory). It reads the transcript tail and lists every main-thread `forgectl desk add|ask <name>` that no later `forgectl desk watch <name>` covers. Each such name is named once per session in a nudge asking the agent to start a background watch, then recorded in `<metrics_dir>/state/<sid>.desk-watch`.
- It runs on the next prompt rather than on PostToolUse: the rule is "no watch by the end of the turn", and a PostToolUse check on the add cannot see a watch started by a later call in the same turn. The binary has no Stop check.
- The hook enters `PENDING_WIRING_HOOKS` until the cadence plugin `hooks.json` entry lands.

## Capabilities

### Modified Capabilities

- `session-coordination`: adds `session nudge-desk-watch`.

## Impact

- No subprocess and no network: one bounded transcript read and one small state file per prompt in a session whose tail mentions forgectl.
- No new environment switch; `CADENCE_DISABLE=nudge-desk-watch` and the repo `nudges` map turn it off.
