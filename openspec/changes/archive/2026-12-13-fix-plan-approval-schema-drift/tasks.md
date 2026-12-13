## 1. Parser

- [x] 1.1 `salvage_tool_response` in `crates/core/src/lib.rs`, recorded in `HookInput::mistyped_tool_response`.
- [x] 1.2 Unit tests: a mistyped `filePath` and `hasTaskTool` are dropped and named while `isAgent` and `plan` survive; a well-typed response reports nothing.

## 2. persist-plan-approval

- [x] 2.1 Name drifted fields (`approval_drift`) and append them to the persist nudge; a drift-caused skip becomes a nudge.
- [x] 2.2 Keep the fail-closed `isAgent` gate and the silent `agent_id` exit.
- [x] 2.3 Tests per drift shape, from raw JSON through the real parser: response `filePath` object, `hasTaskTool` string, `plan` object, `isAgent` string, non-object `tool_response`, no plan source, `tool_input.planFilePath` array; subagent drift stays silent; a clean payload has no drift sentence.

## 3. Docs

- [x] 3.1 CHANGELOG bullet under `[Unreleased]`.
