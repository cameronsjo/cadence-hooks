## Why

The hooks cannot run in Google Antigravity (cameronsjo/cadence-hooks#1691). Its payload is camelCase with the tool call under `toolCall`, and it reads a verdict from a `decision` field on stdout, not from the exit code.

## What Changes

- **New subcommand `cadence-hooks antigravity [--event E] <namespace>/<hook>...`.** It rewrites the payload into the Claude Code shape, runs the named hooks as a child of the same binary, and rewrites the answer.
- It always exits 0 with one JSON object, because some Antigravity releases deny a call whose hook exits non-zero or prints nothing.

## Capabilities

### New Capabilities

- `antigravity-adapter`: the payload and answer translation, and how the adapter fails.

## Impact

`src/antigravity.rs`, a clap variant, and an entry in the `CADENCE_BYPASS` exemption (each hook it runs applies the bypass itself). No guard changes, and nothing changes for Claude Code. Antigravity wiring for the plugins lives in the plugin repository.
