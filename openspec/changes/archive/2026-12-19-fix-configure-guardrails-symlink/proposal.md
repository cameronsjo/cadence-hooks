## Why

cameronsjo/cadence-hooks#1926: `configure guardrails` saved the settings file by writing a temp file and renaming it over the path. A settings.json symlinked into a dotfiles repo became a plain file, so the tracked file never changed. The temp file also took the umask mode, so a `0600` settings.json became `0644`.

## What Changes

- The save goes through the atomic writer `migrate-config` already uses, which keeps an existing file's mode.
- A symlinked settings.json is written through: the link stays, and the file it points at is replaced. A dangling link is refused.
- ADD "Allowlist write keeps the settings file" to `cli`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cli`: one requirement added.

## Impact

- `cadence-hooks configure guardrails`: how the file is written. What it writes is unchanged.
- No `hooks.json` change in cameronsjo/cadence.
