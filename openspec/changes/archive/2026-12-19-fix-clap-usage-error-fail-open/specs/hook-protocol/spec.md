## ADDED Requirements

### Requirement: Argument parse errors fail open
On a hook invocation, every argument parse error except `--help` and `--version` display MUST exit 1, never 2. This covers a missing or invalid option value, a non-UTF-8 argument and a missing required argument, as well as an unknown subcommand or flag. Stderr SHALL name the parse error, and a `version_mismatch` row naming the error kind SHALL be recorded in `failopen.jsonl`. A CLI action (`doctor`, `try`, `metrics cat`, `cadence redact-scan`, the `dismiss-*` commands and the other CLI commands) keeps exit 2 for a usage error.

#### Scenario: Option value missing
- **WHEN** a plugin runs `cadence-hooks cadence platform-drift --baseline` with no value
- **THEN** the exit status is 1, stderr says the hook will not block, and `failopen.jsonl` gains a `version_mismatch` row with error `InvalidValue`

#### Scenario: Group with no members
- **WHEN** a plugin runs `cadence-hooks group` with no member
- **THEN** the exit status is 1 and `failopen.jsonl` gains a `version_mismatch` row with error `MissingRequiredArgument`
