## Why

On 0.136.1, `session persist-plan-approval` wrote `schema_drift` fail-open rows on `ExitPlanMode` payloads several times, and those approvals were never persisted (Linear CAM-2687, cadence-hooks#1859). The cause is still on `main`: `tool_input` has had per-field salvage since #1087, but `tool_response` did not, so one mistyped response field (a non-string `filePath`, a non-bool `hasTaskTool`, an object `plan`) turned the whole response into `None`. The hook then saw no `isAgent: false`, took the fail-closed subagent exit, and allowed silently. The only trace was the `schema_drift` row, which on 0.136.1 did not even name the field (that arrived in 0.137.0).

## What Changes

- The payload parser salvages `tool_response` per field, the same way it already salvages `tool_input`: a field that fails its typed shape on its own is dropped and named in `HookInput::mistyped_tool_response`, and the rest of the response is kept. The `schema_drift` fail-open row is unchanged.
- `persist-plan-approval` persists from whatever fields still read, and when the `ExitPlanMode` payload drifted it adds one sentence to its nudge naming each missing or mistyped field (`tool_response.filePath`, `tool_input.planFilePath`, `tool_response.isAgent`, `tool_response`, `plan`). Field names are static; no payload text is echoed.
- An approval it cannot persist because of drift (no readable `isAgent`, no plan source at all, no object `tool_response`) is a nudge that says the plan was NOT persisted and names the field, instead of a silent allow.
- Attribution stays fail-closed: an absent or unreadable `isAgent` still persists nothing, because it may be a subagent's plan (cadence-hooks#396 review). A payload with `agent_id` stays silent.
- The hook still never blocks.

## Capabilities

### Modified Capabilities

- `plan-lifecycle`: approval persist keeps readable fields and names drift in a nudge.
- `hook-protocol`: `tool_response` fields are salvaged like `tool_input` fields.

## Impact

- `crates/core/src/lib.rs`: `salvage_tool_response`, `HookInput::mistyped_tool_response`.
- `crates/session/src/persist_plan.rs`: drift detection and nudge on the approval arm.
- Other `tool_response` readers (`redact-secret-output`, `rules askuserquestion`, stdout readers) now see the well-typed fields of a drifted response instead of `None`. That only widens what they read.
