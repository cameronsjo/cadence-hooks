## ADDED Requirements

### Requirement: The scratch settings carve-out
An absolute `<name>.env` that resolves into a system temp dir outside any repo SHALL be readable through Read, Grep or a Bash reader only when every line on disk is blank, a comment or `NAME=value` with nothing secret-shaped in it. `.env`, `.env.<x>`, a missing file, or a command with another segment that could replace the file MUST keep the block.

#### Scenario: Plain settings
- **WHEN** `cat /tmp/slot/context.env` runs and the file holds `PR_NUMBER=42`
- **THEN** the hook allows

#### Scenario: A scratch copy of a real dotenv
- **WHEN** the Read tool targets `/tmp/slot/copy.env` holding `API_KEY=abc`
- **THEN** the hook blocks
