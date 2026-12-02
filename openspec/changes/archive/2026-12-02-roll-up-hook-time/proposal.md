## Why

`hooks.jsonl` keeps only hooks slower than 1 s, so routine drag (a 300 ms hook run 200 times, a slow SessionStart chain) is never measured (cameronsjo/cadence-hooks#1742).

## What Changes

- The dispatch seam appends every hook run (`hook<TAB>event<TAB>ms`) to `<state>/hooktime/<session>/times` when the payload names a safe session id. `CADENCE_HOOK_TIMING_ROLLUP=0` turns this off.
- At `SessionEnd`, `log-session` folds the file into a `hookTime` block on the `sessions.jsonl` row (`calls`, `totalMs`, and per hook `event`, `calls`, `totalMs`, `p50Ms`, `p95Ms`, `maxMs`), then removes it with the session's other state.
- `log-session`'s own run is not recorded, since it ends after the fold. Hook-time directories untouched for 3 days are pruned at each `SessionEnd`.
- A `doctor` latency budget check is a follow-up.

## Impact

- `crates/metrics/src/hook_time.rs` (new), `log_timing.rs`, `log_session.rs`.
- One small append per hook run on the hot path, fail-open. Additive field: no schema version bump.
