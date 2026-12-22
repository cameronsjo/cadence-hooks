## MODIFIED Requirements

### Requirement: Try runs a hook on a sample
`cadence-hooks try <namespace> <hook>` SHALL run the named hook as a child of the same binary with a sample payload on its stdin, print `Hook:`, `Event:`, `Payload:` and `Outcome:` lines and then the hook's decoded stdout and its stderr, and SHALL exit with the hook's own code. The outcome label SHALL follow "Try outcome labels". The child SHALL write metrics to a scratch directory, never the operator's.

#### Scenario: Default sample
- **WHEN** `cadence-hooks try cadence git-safety` runs
- **THEN** the payload is a Bash `git status` call, the outcome is `ALLOW (exit 0)`, and the exit status is 0

#### Scenario: Nudge shown as text
- **WHEN** `try` runs a hook that nudges
- **THEN** the outcome is `NUDGE` and the injected context is printed as readable text, not as the JSON envelope

## ADDED Requirements

### Requirement: Try outcome labels
The `try` outcome label MUST be `ALLOW`, `NUDGE`, `LOOP-BLOCK (re-prompt)`, `ASK (permission prompt)`, `DENY`, `ALLOW (permission granted)`, `REWRITE (tool output replaced)`, `BLOCK` or `ERROR (non-blocking)`. A `permissionDecision` or an `updatedToolOutput` in the hook's stdout MUST set the label ahead of any context beside it, and its reason or replacement output SHALL be printed as text.

#### Scenario: Ask shown as ASK
- **WHEN** `try cadence guard-secret-dump` runs on a Bash `op read op://v/i/token | gh auth login --with-token` payload
- **THEN** the outcome is `ASK (permission prompt) (exit 0)` and the permission reason is printed as text, not as the JSON envelope

#### Scenario: Rewrite shown as REWRITE
- **WHEN** a hook's stdout carries `hookSpecificOutput.updatedToolOutput` and `additionalContext`
- **THEN** the outcome is `REWRITE (tool output replaced)` and the replacement output is printed
