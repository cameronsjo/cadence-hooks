## ADDED Requirements

### Requirement: Rows name their machine
`sessions.jsonl` and `commits.jsonl` rows SHALL carry `machineId`. It MUST be `CADENCE_MACHINE_ID`, trimmed, when that is 1 to 32 characters of `A-Za-z0-9._-`; otherwise the salted 12-hex machine digest of the host name that committed plans and `plan-links.jsonl` already carry; otherwise null. The host name itself MUST NOT be written.

#### Scenario: A label is set
- **WHEN** `CADENCE_MACHINE_ID` is `laptop-1` and a session ends
- **THEN** its row has `machineId` `laptop-1`

#### Scenario: No label
- **WHEN** `CADENCE_MACHINE_ID` is unset or holds a space
- **THEN** `machineId` is the 12-hex machine digest, and the row does not contain the host name
