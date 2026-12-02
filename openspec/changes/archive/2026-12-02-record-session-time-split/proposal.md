## Why

A session's wall clock mixes the assistant working and the operator reading and deciding. Without the split, a long session cannot be told apart from a slow operator, and the story's time section has to re-read transcripts that cleanup deletes (cameronsjo/cadence-hooks#1738, part 3 of 3).

## What Changes

- `sessions.jsonl` rows gain `assistantExecMs` and `humanSteeringMs`, beside `grading`.
- Each prompt opens a turn that runs to the record before the next prompt; that is exec time. The wait from there to the next prompt is steering, each wait capped at 30 minutes. It matches the cadence story's `TimeSplit`.
- The `grading` object keeps its shape.

## Impact

- `crates/metrics/src/session_grade.rs` (`time_split`, two fields on `SessionGrade` left out of `to_json`), `log_session.rs`.
- Additive fields: no schema version bump.
