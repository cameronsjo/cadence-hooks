## ADDED Requirements

### Requirement: A PreToolUse block names the rest of its batch
Every PreToolUse block (exit 2) SHALL end its stderr, before the feedback footer, with one line saying that this call did not run and that other tool calls sent in the same message were not stopped and may already have run. A message that already carries the line MUST NOT get a second one, and a `group` with several blockers SHALL say it once. A PostToolUse block, a nudge and an ask MUST NOT carry it.

#### Scenario: Any guard blocks a call
- **WHEN** a guard blocks a PreToolUse call
- **THEN** stderr says other tool calls sent in the same message were not stopped by this block

#### Scenario: Two blockers in one group
- **WHEN** two members of a group block the same PreToolUse call
- **THEN** stderr carries that line once

#### Scenario: PostToolUse block
- **WHEN** a hook blocks on PostToolUse
- **THEN** stderr carries no line about other tool calls
