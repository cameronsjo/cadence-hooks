## Why

When a plugin's `hooks.json` is newer than the installed binary, every matching tool call exits 1, and Claude Code shows "hook failed" each time. The notice is cut off before the useful part, and it repeats until someone upgrades by hand (cameronsjo/cadence-hooks#1848).

## What Changes

- A standalone unknown subcommand or flag shows its notice once per UTC day per (binary version, namespace, subcommand). Later calls that day exit 0 silently.
- A group's unknown member does the same, per member. Its notice now says the member did not run and names `cadence-hooks doctor` for the update command.
- The `version_mismatch` row is unchanged: still one per pair per day.
- The notice marker is named like the row marker, so `metrics rotate` prunes it.

## Impact

- `src/main.rs`, `src/group.rs`, `crates/metrics/src/log_failopen.rs`
- Spec `hook-protocol`: new requirement "Version-mismatch notice once a day"
