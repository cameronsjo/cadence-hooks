## Why

`session heartbeat` has been unwired since 2026-09-08 (cameronsjo/cadence `912e81d0`). Its liveness job moved into `session persist-plan-approval`, which beats on a throttle (cameronsjo/cadence-hooks#902, #1041). The subcommand stayed only so the trial could be reversed. It has not been, so it is dead code. Part of the cadence-hooks size cut (cameronsjo/cadence-hooks#1699).

## What Changes

- Delete the `session heartbeat` subcommand, its registry row, and the audit's pending-wiring and cross-plugin rows.
- Keep `beat_if_due` and `run_heartbeat`, which `persist-plan-approval` calls. Drop `run_heartbeat`'s `command` argument: the only caller passes none, so the self-switch re-baseline branch and `guard::redirects_to_other_tree` were reachable only from the deleted subcommand.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `session-coordination`: "Heartbeat subcommand" is removed. The purpose line drops `session heartbeat`.
- `hook-protocol`: the machine-local self-disable scenario drops `session heartbeat`.

## Impact

- No runtime change: no plugin wiring has called `session heartbeat` since 2026-09-08.
- Known gap, unchanged by this change: since the heartbeat was unwired, nothing re-baselines `declared_branch` on this session's own `git switch`, so `session warn-branch-drift` can nudge after one. Tracked separately.
