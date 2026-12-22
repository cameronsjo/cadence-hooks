## ADDED Requirements

### Requirement: A PreToolUse block names the rest of its batch
Every PreToolUse block (exit 2) SHALL say once in its stderr that this call did not run and that other tool calls sent in the same message were not stopped and may already have run. A standalone block puts the line before the feedback footer. A `group` puts it last, reserving only the line's own length from the members' output budget. A PostToolUse block, a nudge and an ask MUST NOT carry it.

#### Scenario: Any guard blocks a call
- **WHEN** a guard blocks a PreToolUse call
- **THEN** stderr says other tool calls sent in the same message were not stopped by this block

#### Scenario: Two blockers in one group
- **WHEN** two members of a group block the same PreToolUse call
- **THEN** stderr carries that line once

#### Scenario: Payload no guard could read
- **WHEN** a security-critical guard blocks a PreToolUse payload it could not judge (unreadable patch targets, JSON nested too deep, a mistyped operation field)
- **THEN** stderr carries that line once

#### Scenario: One long block in a group
- **WHEN** one member of a group blocks a PreToolUse call with 8,000 UTF-16 units of text
- **THEN** stderr carries the whole text and that line

#### Scenario: PostToolUse block
- **WHEN** a hook blocks on PostToolUse
- **THEN** stderr carries no line about other tool calls
