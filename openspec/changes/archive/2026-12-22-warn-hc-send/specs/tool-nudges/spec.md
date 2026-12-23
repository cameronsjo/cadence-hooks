## ADDED Requirements

### Requirement: hc send traps nudge every time
`cadence-hooks guardrails warn-hc-send` SHALL nudge, and never block, on each `hc send` whose text is empty or blank, and on each whose text starts with a slash command. It SHALL NOT read a path such as `/Users/me/plan.md` as a slash command.

#### Scenario: Empty text
- **WHEN** the command is `hc send t7 ''`
- **THEN** the hook exits 0 with a nudge saying it still presses Enter

#### Scenario: Slash command
- **WHEN** the command is `hc send t7 /compact`
- **THEN** the hook exits 0 with a nudge saying it arrives as chat

### Requirement: Other hc send text nudges once a session
For any other `hc send` the hook SHALL nudge once per session that the text is submitted at once, naming `hc keys`. Other `hc` verbs and `--help` SHALL exit 0 with no output.

#### Scenario: Second message
- **WHEN** a session runs `hc send t7 'hello'` twice
- **THEN** only the first exits 0 with a nudge
