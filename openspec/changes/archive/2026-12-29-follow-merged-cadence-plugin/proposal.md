## Why

cameronsjo/cadence#3095 merges the guardrails, metrics, rules, obsidian, forge and groundwork plugins into `cadence`, and the PRs before it fold skills into fewer ones. This binary still names the old plugins and skills in its messages, and `doctor` looks for the workbench rules in the `cadence-rules` plugin, which no longer exists.

## What Changes

- Messages name the skills and agents that exist now, such as `/cadence:file-issue feedback` and `cadence:security-reviewer`.
- `doctor` compares deployed workbench rules with the `cadence` install, and still reads an old `cadence-rules` install.
- `doctor` attributes its metrics and guardrail findings to `cadence`.
- Editing a skill's page (`pages/**.md`) counts as a code change for the polish nudge.
- No verdict changes.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `configuration`: the footer on a hard block.
- `metrics`: the stale-telemetry message.
- `pr-workflow`: the reviewer the security nudge names.

## Impact

- The registration audit covers one plugin. The fixture holds the merged `hooks.json`.
- Needs cameronsjo/cadence#3095 first.
