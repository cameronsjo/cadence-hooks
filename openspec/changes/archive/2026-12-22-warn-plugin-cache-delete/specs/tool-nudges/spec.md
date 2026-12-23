## ADDED Requirements

### Requirement: Deleting the plugin cache nudges
`cadence-hooks guardrails warn-plugin-cache-delete` SHALL nudge, and never block, when a Bash command runs a recursive `rm` on `plugins/cache`, or a path inside it, in a folder named `.claude…` or under `$CLAUDE_CONFIG_DIR`. The nudge SHALL name `/reload-plugins` and `claude plugin update`.

#### Scenario: One plugin's cached versions
- **WHEN** the command is `rm -rf ~/.claude/plugins/cache/workbench/cadence`
- **THEN** the hook exits 0 with a nudge naming `/reload-plugins`

#### Scenario: A scratch folder
- **WHEN** the command is `rm -rf /tmp/x/plugins/cache/workbench`
- **THEN** the hook exits 0 with no output
