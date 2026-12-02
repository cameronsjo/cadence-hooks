## Why

Grading flags large context and grind only at `SessionEnd`, after the spend. Almost every compaction is automatic at the ceiling, not a chosen checkpoint (cameronsjo/cadence-hooks#1739).

## What Changes

- New `session nudge-context` on UserPromptSubmit. It reads the transcript tail and says once per session when the last main-thread turn carried `CADENCE_CONTEXT_NUDGE_TOKENS` (default 450,000) tokens of context, and once when the previous prompt ran `CADENCE_GRIND_NUDGE_TURNS` (default 30) assistant turns.
- Advisory only. `CADENCE_NO_CONTEXT_NUDGE` turns it off with no file read.
- Wiring on the cadence plugin follows in a cadence PR; until then it is listed as pending wiring.

## Impact

- `crates/session/src/context_nudge.rs` (new), `src/main.rs`, `src/registry.rs`, docs.
- One 512 KiB tail read per prompt, skipped once both nudges have been said.
