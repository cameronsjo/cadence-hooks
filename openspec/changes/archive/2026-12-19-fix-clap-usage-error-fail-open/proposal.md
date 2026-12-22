## Why

cameronsjo/cadence-hooks#1925: only an unknown subcommand or flag, and a missing subcommand, failed open on a clap parse error. Every other kind (a missing or invalid option value, a non-UTF-8 argument, `group` with no members) went to clap's own exit 2, which a PreToolUse hook reads as a block. That breaks ADR-0001.

## What Changes

- On a hook invocation, every clap parse error except `--help` and `--version` exits 1, says the hook will not block, and writes a `version_mismatch` row naming the clap error kind.
- ADD "Argument parse errors fail open" to `hook-protocol`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `hook-protocol`: one requirement added.

## Impact

- `cadence-hooks` argument parsing: exit 1 instead of 2 on these errors for hook invocations. CLI actions such as `doctor` keep exit 2 for a usage error.
- No `hooks.json` change in cameronsjo/cadence.
