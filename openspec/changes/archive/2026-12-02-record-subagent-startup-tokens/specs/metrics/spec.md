## ADDED Requirements

### Requirement: Subagent rows record their startup tokens
A `SubagentStop` row in `subagents.jsonl` SHALL carry `startupTokens` with `input`, `cacheCreate`, `cacheRead` and `total`, read from the earliest timestamped assistant turn in the agent's own transcript, sidechain rows included. `total` MUST be the sum of the other three. With no such turn, or no readable transcript, the key MUST be absent.

#### Scenario: An agent's first turn
- **WHEN** an agent transcript's first assistant turn used 3 input, 12000 cache-create and 20000 cache-read tokens
- **THEN** its `SubagentStop` row has `startupTokens` `{"input":3,"cacheCreate":12000,"cacheRead":20000,"total":32003}`
