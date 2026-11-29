## ADDED Requirements

### Requirement: A message's usage counts once
The transcript token scan SHALL count each usage field of an assistant message once per message id, at the largest value any of its lines in the scanned range carries, however many lines repeat it. Later lines of a commit's marker message MUST add no tokens, whether the scan starts at byte 0 or resumes at the marker line, and MUST still count as scanned and MAY be `lastMessageId`.

#### Scenario: Message written as several lines
- **WHEN** a transcript holds three lines of one message with output counts 1, 1 and 7
- **THEN** the row's `tokens.output` is 7 and its other fields hold one line's values

#### Scenario: Commit made in the middle of a message
- **WHEN** a commit's marker is a message whose later lines follow the marker line, and the scan resumes at the marker's byte offset
- **THEN** the next `commits.jsonl` row holds none of that message's tokens, and is written with zero tokens when only those lines follow

### Requirement: Token rows state how tokens were counted
`commits`, `sessions` and `SubagentStop` rows SHALL carry `schemaVersion` `3`. A row with a lower version, or a `SubagentStop` row with none, counted a message once per transcript line, and its tokens and cost MUST NOT be added to those of a version 3 row.

#### Scenario: Subagent stop
- **WHEN** a dispatched subagent stops
- **THEN** its `subagents.jsonl` row has `schemaVersion` `3`, with or without a transcript
