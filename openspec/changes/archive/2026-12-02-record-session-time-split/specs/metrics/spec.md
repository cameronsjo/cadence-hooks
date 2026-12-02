## ADDED Requirements

### Requirement: Sessions split their time
A `sessions.jsonl` row SHALL carry `assistantExecMs` and `humanSteeringMs`. A prompt is a main-thread user row with string content that is not `isMeta`. Each prompt's turn MUST run to the last timestamped record before the next prompt, and `assistantExecMs` is the sum of those spans. `humanSteeringMs` MUST be the sum of the waits from each turn's last record to the next prompt, each wait capped at 30 minutes. Records before the first prompt MUST count toward neither.

#### Scenario: Two turns and a long break
- **WHEN** a prompt's turn lasts 3 minutes, the next prompt comes 5 minutes later, its turn lasts 2 minutes, and the third prompt comes 109 minutes after that
- **THEN** `humanSteeringMs` is 35 minutes, and `assistantExecMs` counts only the turns

#### Scenario: Tool results are not prompts
- **WHEN** a user row carries a `tool_result` block or `isMeta` true
- **THEN** it opens no turn
