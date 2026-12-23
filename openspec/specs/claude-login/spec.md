# claude-login Specification

## Purpose
Commands that can cost the operator a Claude login. `guardrails guard-oauth-token` stops one of them.

## Requirements

### Requirement: Setting the OAuth token variable blocks on macOS
On macOS, `cadence-hooks guardrails guard-oauth-token` SHALL block a Bash command that sets `CLAUDE_CODE_OAUTH_TOKEN` to a non-empty value for a `claude` or `claunch` run, or that publishes it with `export`, `declare -x`, `typeset -x` or `launchctl setenv`. The message SHALL name the fix and SHALL NOT repeat the value.

#### Scenario: Token set for one run
- **WHEN** the command on macOS is `CLAUDE_CODE_OAUTH_TOKEN=abc claude -p hi`
- **THEN** the hook exits 2 and the message says to run `claude` without the variable

#### Scenario: Exported token
- **WHEN** the command on macOS is `export CLAUDE_CODE_OAUTH_TOKEN="$T"`
- **THEN** the hook exits 2

### Requirement: Other uses of the OAuth token variable are allowed
The hook SHALL exit 0 with no output when the command clears the variable (`unset`, `env -u`, `export -n`, an empty value), only names it, or sets it for a program other than `claude` and `claunch`; when it cannot read the shape; and on any system other than macOS.

#### Scenario: Clearing the variable
- **WHEN** the command is `env -u CLAUDE_CODE_OAUTH_TOKEN claude -p hi`
- **THEN** the hook exits 0 with no output

#### Scenario: Linux
- **WHEN** the command on Linux is `export CLAUDE_CODE_OAUTH_TOKEN=abc`
- **THEN** the hook exits 0 with no output
