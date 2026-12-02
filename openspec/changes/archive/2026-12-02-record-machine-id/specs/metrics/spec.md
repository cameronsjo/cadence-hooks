## ADDED Requirements

### Requirement: Rows name their machine
`sessions.jsonl` and `commits.jsonl` rows SHALL carry `machineId`. It MUST be `CADENCE_MACHINE_ID`, trimmed, when that is 1 to 32 characters of `A-Za-z0-9._-`; otherwise `h-` and the first 12 hex digits of a SHA-256 of `cadence-machine:<host name>`; otherwise null. The host name itself MUST NOT be written.

#### Scenario: A label is set
- **WHEN** `CADENCE_MACHINE_ID` is `laptop-1` and a session ends
- **THEN** its row has `machineId` `laptop-1`

#### Scenario: No label
- **WHEN** `CADENCE_MACHINE_ID` is unset or holds a space
- **THEN** `machineId` is `h-` and 12 hex digits, and the row does not contain the host name
