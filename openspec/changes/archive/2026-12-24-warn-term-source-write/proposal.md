## Why

An agent Write, Edit or MCP write to the redaction term source blocks, but a shell write to it passes with nothing said: `sed -i` can set `mode = "warn"`, `>>` can add an allow entry, and `rm` turns the tier off (cameronsjo/cadence-hooks#1778). The owner ruled that the shell route gets a nudge only.

## What Changes

- **New hook `cadence warn-term-source-write`** (PreToolUse Bash, advisory, stateless). It nudges when a command writes, moves or deletes `~/.config/cadence/redaction.toml` by its exact path, and asks for the operator to make the edit.
- It never blocks, and no other hook's verdict changes.
- The hook enters `PENDING_WIRING_HOOKS` until the cadence plugin's `hooks.json` entry lands.

## Capabilities

### Modified Capabilities
- `external-content`: adds `warn-term-source-write`.

## Impact

`crates/cadence/src/warn_term_source_write.rs`, plus registration. No subprocess and no file read.
