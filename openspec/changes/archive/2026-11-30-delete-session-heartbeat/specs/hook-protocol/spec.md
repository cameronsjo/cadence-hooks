## MODIFIED Requirements

### Requirement: Cloud session policy
Every registered hook SHALL declare a remote policy of `run`, `self-disable` or `block-with-reason`. When `CLAUDE_CODE_REMOTE` is exactly `true`, a `self-disable` hook MUST exit 0 with no output before reading stdin, a `block-with-reason` hook MUST exit 2 with `is blocked in cloud sessions` and its reason, and a `run` hook SHALL behave as locally. Any other value, including `1` or `TRUE`, MUST NOT count as a cloud session.

#### Scenario: Worktree guard in the cloud
- **WHEN** `CLAUDE_CODE_REMOTE=true` and `guardrails enforce-worktree` receives any payload
- **THEN** it exits 0 with no output and does not read stdin

#### Scenario: Security guard in the cloud
- **WHEN** `CLAUDE_CODE_REMOTE=true` and `cadence git-safety` receives `git reset --hard`
- **THEN** it blocks exactly as it does locally

#### Scenario: Not the exact value
- **WHEN** `CLAUDE_CODE_REMOTE=1` and `guardrails enforce-worktree` runs
- **THEN** it runs its normal checks

#### Scenario: Machine-local hooks self-disable
- **WHEN** `CLAUDE_CODE_REMOTE=true` and a metrics logger, `guardrails warn-subagent-worktree` or `session persist-plan-approval` runs
- **THEN** it exits 0 with no output
