## ADDED Requirements

### Requirement: Sessions roll up hook time
Every hook run with a safe session id SHALL record its hook name, event and milliseconds in that session's state, unless `CADENCE_HOOK_TIMING_ROLLUP` is `0`. At `SessionEnd`, `log-session` SHALL write them to the row as `hookTime` (`calls`, `totalMs`, and per hook `event`, `calls`, `totalMs`, `p50Ms`, `p95Ms`, `maxMs`) and remove the state. No command or path MAY be recorded, and a failed write MUST NOT change a verdict.

#### Scenario: No recorded run
- **WHEN** a session ends with no hook-time state
- **THEN** its row has no `hookTime`

#### Scenario: Two logger runs
- **WHEN** `log-subagent` runs twice in session `s` and the session then ends
- **THEN** its row has `hookTime.byHook["log-subagent"].calls` 2 with event `logger`, and the session's hook-time state is gone

#### Scenario: Opted out
- **WHEN** `CADENCE_HOOK_TIMING_ROLLUP` is `0`
- **THEN** no hook-time state is written and the row has no `hookTime`
