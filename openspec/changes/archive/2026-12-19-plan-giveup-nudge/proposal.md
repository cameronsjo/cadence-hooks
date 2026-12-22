## Why

`persist-plan-approval` gives up when every name on its ladder (the base name, `-2` to `-9`, the session's short id) holds another plan, or when a write fails. The give-up returned a bare allow, so the approved plan was lost and nobody was told. Titles with no ASCII letter or digit all slugged to `approved-plan`, so 11 such plans in one session and day were enough to reach it.

Tracking: #1929.

## What Changes

- A give-up nudges that the plan was NOT persisted and names the plans directory to save it in by hand.
- A heading with no ASCII letter or digit slugs to `approved-plan-<first 8 hex digits of the heading's SHA-256>`. A plan with no heading, or an empty one, keeps `approved-plan`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `plan-lifecycle`: "Persist a same-session approval" gains the non-ASCII heading scenario; "Idempotent writes that never overwrite" nudges on give-up instead of staying silent.

## Impact

`crates/session/src/persist_plan.rs`, `CHANGELOG.md`. No wiring change.
