## Why

`failopen.jsonl` collected `schema_drift` rows for tool `Workflow`, field `args` (15 on one machine, 13 of them on 0.142.0), and `doctor` turned them into a warning, though the payloads were valid (cadence-hooks#1895). `ToolInput.args` is typed `Option<String>` for the Skill tool's argument string, and the Workflow tool also has an input named `args` whose type is any JSON value, usually an object. That object failed the `String` type on every Workflow call. The false rows can hide a real drift, and `doctor`'s advice (upgrade, then file an issue) chases a problem that does not exist.

## What Changes

- The payload parser expects a string `tool_input.args` only when `tool_name` is `Skill`. For any other tool, a non-string `args` is removed before the drift check and the per-field salvage, on both the hook and the logger parse paths, so it writes no `schema_drift` row and is not a mistyped field.
- The removed value is dropped, not kept in `ToolInput.extra`, so raw `args` still reach no row or log.
- A Skill payload with a non-string `args` is still drift, as before.

## Capabilities

### Modified Capabilities

- `hook-protocol`: a non-Skill tool's non-string `args` is not schema drift (new requirement).

## Impact

- `crates/core/src/lib.rs`: `drop_foreign_args`, called from `HookInput::from_json` and `MetricsInput::from_json`.
- Nothing reads another tool's `args`; `log-skill` reads `args` only for Skill calls.
