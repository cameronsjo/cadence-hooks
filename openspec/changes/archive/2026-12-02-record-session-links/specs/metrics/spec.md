## ADDED Requirements

### Requirement: Sessions keep their PR links
A `sessions.jsonl` row SHALL carry `prLinks`: the distinct `prUrl` values of the transcript's `pr-link` rows, sorted. A value that is not a plain `https://<host>/<owner>/<repo>/pull/<number>` URL MUST be left out.

#### Scenario: A session that linked a PR twice
- **WHEN** a transcript holds two `pr-link` rows for `https://github.com/o/r/pull/7`
- **THEN** its row has `prLinks` `["https://github.com/o/r/pull/7"]`

#### Scenario: A link that is not a PR
- **WHEN** a `pr-link` row's `prUrl` names an issue
- **THEN** `prLinks` leaves it out

### Requirement: Sessions count interrupts
A `sessions.jsonl` row SHALL carry `interrupts`: the number of user rows whose content, or one of whose text blocks, starts with `[Request interrupted by user`. Text that only contains the phrase MUST NOT count.

#### Scenario: Two interrupts
- **WHEN** a transcript has one interrupt notice as plain content and one as a text block
- **THEN** its row has `interrupts` 2
