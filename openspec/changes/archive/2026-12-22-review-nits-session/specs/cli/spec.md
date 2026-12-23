## MODIFIED Requirements

### Requirement: Allowlist write keeps the settings file
`configure guardrails` SHALL replace the settings file atomically and MUST keep an existing file's permissions. When the settings path is a symlink it SHALL write the file the link resolves to and MUST leave the link in place. It MUST refuse to write through a link that does not resolve.

#### Scenario: Settings file symlinked into dotfiles
- **WHEN** `settings.json` is a link to a `0600` file in a dotfiles repo and `configure guardrails --yes --owners me` runs
- **THEN** the link is still a link, the dotfiles file holds the new allowlist, and its mode is still `0600`

#### Scenario: Dangling link
- **WHEN** `settings.json` is a link to a missing file
- **THEN** it reports the link and writes nothing

#### Scenario: Link into a read-only store
- **WHEN** `settings.json` is a link to a file in a read-only directory, such as a nix or home-manager store
- **THEN** it replaces nothing, leaves the link in place, and its error says to edit the file at its source

### Requirement: Try outcome labels
The `try` outcome label MUST be `ALLOW`, `NUDGE`, `LOOP-BLOCK (re-prompt)`, `ASK (permission prompt)`, `DENY`, `ALLOW (permission granted)`, `REWRITE (tool output replaced)`, `BLOCK`, `ERROR (non-blocking)` or `DECISION: <value>` for any other `permissionDecision`. A `permissionDecision` or an `updatedToolOutput` in the hook's stdout MUST set the label ahead of any context beside it, and its reason or replacement output SHALL be printed as text.

#### Scenario: Ask shown as ASK
- **WHEN** `try cadence guard-secret-dump` runs on a Bash `op read op://v/i/token | gh auth login --with-token` payload
- **THEN** the outcome is `ASK (permission prompt) (exit 0)` and the permission reason is printed as text, not as the JSON envelope

#### Scenario: Rewrite shown as REWRITE
- **WHEN** a hook's stdout carries `hookSpecificOutput.updatedToolOutput` and `additionalContext`
- **THEN** the outcome is `REWRITE (tool output replaced)` and the replacement output is printed

#### Scenario: Unknown decision shown by its own text
- **WHEN** `try` runs a hook whose stdout carries `permissionDecision` `defer`
- **THEN** the outcome is `DECISION: defer`, not `ALLOW`
