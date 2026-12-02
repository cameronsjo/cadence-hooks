## ADDED Requirements

### Requirement: Plan rows carry the plan's estimate
When an approved plan has a visible `Estimate: <number> <unit>` line, its `plan-links.jsonl` row SHALL carry `estimate_minutes`. Units MUST be minutes (`m`, `min`, `minutes`), hours (`h`, `hr`, `hours`) or days (`d`, `day`, `days`, 1440 minutes each). A line inside a code fence or comment MUST NOT count. With no such line, or a zero or over-a-year value, the field MUST be omitted.

#### Scenario: An estimate in hours
- **WHEN** an approved plan says `**Estimate:** 3 hours`
- **THEN** its `plan-links.jsonl` row has `estimate_minutes` 180

#### Scenario: No estimate
- **WHEN** an approved plan has no `Estimate:` line
- **THEN** its row has no `estimate_minutes`
