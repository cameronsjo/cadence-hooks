## ADDED Requirements

### Requirement: Sessions record their startup tokens
A `sessions.jsonl` row SHALL carry `startupTokens` with `input`, `cacheCreate`, `cacheRead` and `total`, read from the earliest timestamped main-thread assistant turn. `total` MUST be the sum of the other three. A sidechain turn MUST NOT count. With no such turn the key MUST be absent.

#### Scenario: A cold start
- **WHEN** turn 1 used 3 input, 40000 cache-create and 0 cache-read tokens
- **THEN** the row has `startupTokens` `{"input":3,"cacheCreate":40000,"cacheRead":0,"total":40003}`

#### Scenario: No assistant turn
- **WHEN** the transcript has no timestamped assistant turn
- **THEN** the row has no `startupTokens`
