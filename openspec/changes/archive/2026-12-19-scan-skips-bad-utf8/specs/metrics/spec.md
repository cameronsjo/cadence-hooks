## ADDED Requirements

### Requirement: A transcript line that is not UTF-8 is skipped
Every transcript scan that prices tokens or grades a session (commit, session, subagent, grade and price paths) SHALL skip a line that is not valid UTF-8, as it skips any other malformed line, and keep scanning. Such a line MUST NOT fail the scan or drop the row. Byte offsets the scan reports SHALL still count the skipped line's bytes.

#### Scenario: One bad line in a transcript
- **WHEN** a transcript holds two assistant messages with a line of invalid UTF-8 between them
- **THEN** the scan counts both messages and the row is written
