## Why

A running session loads its hooks and skills from the plugin version folder it picked at start. On 2026-07-12 a prune deleted 95 of those folders and every later hook of the live session failed with `Plugin directory does not exist` until `/reload-plugins`. The warning lives in one skill, and two reference files recommend the delete.

The 2026-12-22 audit of the cadence rules found that nothing checks it, and the operator chose to add a nudge.

## What Changes

- **New hook `guardrails warn-plugin-cache-delete`** (PreToolUse Bash). It nudges on a recursive `rm` whose operand is `plugins/cache`, or inside it, in a Claude config folder. The nudge names `/reload-plugins` as the repair and `claude plugin update` as the safer way.
- It enters `PENDING_WIRING_HOOKS` until the cadence-guardrails `hooks.json` entry lands in the cadence monorepo.

It cannot tell a folder in use from one nothing uses, and the repair is one command, so it is a nudge (ADR-0046 rule 2). A relative path after a `cd`, a script and any delete other than `rm` are not seen.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `tool-nudges`: adds the hook.

## Impact

`crates/guardrails/src/warn_plugin_cache_delete.rs`, registration in `src/`, `docs/hooks.md`, `README.md`, `CHANGELOG.md`. No new spawns, files or variables.
