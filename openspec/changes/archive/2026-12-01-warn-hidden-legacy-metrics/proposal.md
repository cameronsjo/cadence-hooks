## Why

Once `<config dir>/cadence/metrics` exists, the metrics directory resolves to it alone, so every row still under the legacy `<config dir>/metrics` root drops out of `metrics cat` and every report built on it. Nothing warns. On one machine a 30-day story read 638 nudges instead of 5,229 and $480 of session cost instead of $2,070 (cameronsjo/cadence-hooks#1735).

## What Changes

- `metrics warn-stale` gains a second, independent alarm: when both roots exist, the legacy root is not the migration's symlink to the new one, the new root has no `.legacy-merge.json` marker, and the legacy root holds a non-empty top-level `*.jsonl`, it nudges once per UTC day. The nudge says how many ledger files are hidden and names `python3 scripts/migrate-config-dir.py --merge --apply` (cameronsjo/cadence#2426), which copies them in without moving or deleting anything.
- The alarm keeps its own daily marker (`state/legacy_root_warn.date`), so it and the staleness alarm never silence each other. When both fire, one nudge carries both messages.
- Readers are unchanged. Reading both roots would double-count rows after a merge.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `metrics`: "Hidden legacy root alarm" is added.

## Impact

- `crates/metrics/src/warn_stale.rs`. No wiring change: `warn-stale` already runs at SessionStart.
