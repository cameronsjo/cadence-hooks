## MODIFIED Requirements

### Requirement: Payload in, verdict out
A hook subcommand SHALL read one JSON payload on stdin and answer with one verdict. Allow MUST exit 0 with no output, or only a `systemMessage`. A nudge MUST exit 0 with a stdout `hookSpecificOutput` envelope carrying `hookEventName` and `additionalContext`. An ask MUST exit 0 with `permissionDecision: "ask"` and a `permissionDecisionReason`. A block MUST exit 2 with its reason on stderr and nothing on stdout. Messages SHALL be clamped to the per-hook output budget without changing the verdict.

#### Scenario: Block goes to stderr only
- **WHEN** `cadence-hooks cadence git-safety` receives a Bash payload for `git reset --hard`
- **THEN** it exits 2, stdout is empty, and stderr starts with `BLOCKED: git-safety`

#### Scenario: Fix hint rides the block
- **WHEN** a block carries a structured fix hint and its message has no `Fix:` line
- **THEN** the hint is appended to stderr as a `Fix:` line

#### Scenario: Nudge is an envelope on stdout
- **WHEN** a SessionStart payload reaches `cadence-hooks guardrails enforcement-status` with `CADENCE_BYPASS=1` set
- **THEN** it exits 0 and stdout is one JSON object whose `hookSpecificOutput.additionalContext` carries the report

#### Scenario: Ordinary command is silent
- **WHEN** `cadence-hooks cadence git-safety` receives a Bash payload for `git status`
- **THEN** it exits 0 with no stdout and no stderr

#### Scenario: Allow with a message for the person watching
- **WHEN** `cadence-hooks session stop-check` lets a worker stop on a check it gave up on
- **THEN** it exits 0 and stdout is one JSON object whose only key is `systemMessage`
