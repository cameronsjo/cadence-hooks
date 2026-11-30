## Why

`warn-curl-alias` and `warn-alias-parsing` were retired to silent stubs (cameronsjo/cadence-hooks#1443) so that plugin wiring still naming them would print nothing. cameronsjo/cadence removed that wiring on 2026-11-22 (`b9ee4fd`), so no current plugin calls them. Part of the cadence-hooks size cut (cameronsjo/cadence-hooks#1634, cameronsjo/cadence-hooks#1699).

## What Changes

- Delete both subcommands, their registry rows, the shared `Retired` stub and its tests.
- Delete the empty `crates/lab` workspace crate.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `tool-nudges`: "Retired alias hooks exit silently" is removed.

## Impact

- A plugin pin from before 2026-11-22 that still calls either subcommand gets the unknown-subcommand path: a version notice and exit 1 on each matching `ls`/`cat`/`curl` call. It never blocks (ADR-0001). Updating the plugin clears it.
