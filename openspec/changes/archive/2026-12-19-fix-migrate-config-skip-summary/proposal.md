## Why

cameronsjo/cadence-hooks#1934: `migrate-config` printed "nothing to migrate — no legacy config found" whenever nothing was written, even when a legacy file was there and skipped. Only `cadence.json` is read, so an unreadable `.claude/redaction.json` means that config is not in effect, yet the command said there was no legacy config and exited 0.

## What Changes

- The `nothing to migrate` line prints only when no legacy file was found at all.
- The summary counts legacy files skipped and left in place.
- An unreadable or invalid legacy file makes the command exit 1. A section already present in `cadence.json` is still exit 0.
- MODIFY "Migrate-config command surface" in `cli` to point at a new requirement, and ADD "Migrate-config summary names skipped files".

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cli`: one requirement modified, one added.

## Impact

- `cadence-hooks migrate-config`: summary wording, and exit 1 on an unreadable legacy file.
- No `hooks.json` change in cameronsjo/cadence.
