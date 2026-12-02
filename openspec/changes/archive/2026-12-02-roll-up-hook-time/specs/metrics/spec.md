## ADDED Requirements

### Requirement: Sessions roll up hook time
Every hook run whose payload names a safe session id SHALL append its canonical hook name, event and wall-clock milliseconds to that session's hook-time state, unless `CADENCE_HOOK_TIMING_ROLLUP` is `0`. At `SessionEnd`, `log-session` SHALL write a `hookTime` block on the `sessions.jsonl` row with `calls`, `totalMs` and `byHook`, where each hook has `event`, `calls`, `totalMs`, `p50Ms`, `p95Ms` and `maxMs`, and SHALL then remove that state. No command text or path MAY be recorded. With no recorded run the key MUST be absent. A failure to record MUST NOT change the hook's verdict or exit code.

#### Scenario: Two logger runs
- **WHEN** `log-subagent` runs twice in session `s` and the session then ends
- **THEN** its row has `hookTime.byHook["log-subagent"].calls` 2 with event `logger`, and the session's hook-time state is gone

#### Scenario: Opted out
- **WHEN** `CADENCE_HOOK_TIMING_ROLLUP` is `0`
- **THEN** no hook-time state is written and the row has no `hookTime`
