## REMOVED Requirements

### Requirement: Heartbeat subcommand
**Reason**: No plugin wiring has called `session heartbeat` since 2026-09-08. The liveness refresh rides `session persist-plan-approval` (see "Liveness by file age").
**Migration**: None. An older plugin pin that still calls it prints the version notice and never blocks.

## MODIFIED Requirements

### Requirement: Cloud session behavior
Under `CLAUDE_CODE_REMOTE=true`, `start`, `guard`, `end`, `backstop-record`, `backstop-warn`, and `nudge-afk-gap` SHALL exit 0 with no output before doing any work, because the registry and activity stamps are machine-local. `warn-branch-drift`, `warn-branch-intent`, and `warn-commit-provenance` MUST run as they do locally.

#### Scenario: Cloud session start
- **WHEN** `session start` runs with `CLAUDE_CODE_REMOTE=true`
- **THEN** it exits 0 with no output and writes no registry file

#### Scenario: Cloud commit
- **WHEN** `session warn-commit-provenance` fires with `CLAUDE_CODE_REMOTE=true`
- **THEN** its block carries `Machine: cloud`
