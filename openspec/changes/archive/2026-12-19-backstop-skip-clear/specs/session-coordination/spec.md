## ADDED Requirements

### Requirement: Backstop skips a clear
`session backstop-record` MUST NOT write the loose-ends marker when the SessionEnd `reason` is `clear`, since the next session continues the same work. `session backstop-warn` MUST neither nudge nor delete the marker when the SessionStart `source` is `clear` or `compact`, so a later fresh start still sees it.

#### Scenario: Clear continues the work
- **WHEN** the only live session ends with reason `clear` in a tree with 1 uncommitted file, and the next session starts with source `clear`
- **THEN** no marker is written and the start is silent

#### Scenario: A clear or compact start leaves an existing marker
- **WHEN** a marker exists and a session starts with source `clear` or `compact`
- **THEN** the start is silent and the marker remains for the next fresh start
