## MODIFIED Requirements

### Requirement: Telemetry staleness verdicts
`warn-stale` SHALL, at SessionStart, check the top-level `*.jsonl` files in the metrics directory plus `<config_dir>/cadence/insights.jsonl` against `CADENCE_METRICS_STALE_DAYS` days (default 4; zero or junk means 4). If all are older, it SHALL nudge that telemetry is stale. If one is fresh but `commits.jsonl`, `sessions.jsonl`, `skills.jsonl`, or `subagents.jsonl` is older, it SHALL nudge that telemetry has partially flatlined, naming them. Each nudge MUST name `cadence-hooks doctor`.

#### Scenario: Whole subsystem quiet
- **WHEN** the newest watched file was written 6 days ago and the threshold is 4
- **THEN** the hook nudges `cadence metrics telemetry is stale` and names that file and `6d`

#### Scenario: One collector died
- **WHEN** `sessions.jsonl` was written today and `commits.jsonl` 10 days ago
- **THEN** the hook nudges that `commits.jsonl (10d)` stopped writing while `sessions.jsonl` wrote

#### Scenario: Event-sparse ledger is quiet
- **WHEN** only `denials.jsonl` is older than the threshold and every continuous stream is fresh
- **THEN** the hook is silent

### Requirement: Telemetry health snapshot and notice
`warn-stale` SHALL append at most one health snapshot row per 24h to `health.jsonl` (gated by `state/health.last`) once a token ledger or `failopen.jsonl` exists. It SHALL judge health at most once per 24h (gated by `state/health_warn.last`, written on every judgment) and on `warn` add one nudge line that names `cadence-hooks doctor` and no upgrade command. With both gates closed it MUST read no ledger. `health.jsonl` MUST NOT count toward the staleness verdicts, and errors MUST be silent.

#### Scenario: Notice names doctor
- **WHEN** the status is `warn` and no health line fired in the last 24h
- **THEN** the nudge carries one line naming `cadence-hooks doctor` and no `brew` command

#### Scenario: The health snapshot is not liveness
- **WHEN** every collector was written 6 days ago and `health.jsonl` was written today
- **THEN** the hook nudges `cadence metrics telemetry is stale` and does not name `health.jsonl`
