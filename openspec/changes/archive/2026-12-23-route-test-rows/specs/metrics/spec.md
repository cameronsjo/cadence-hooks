## ADDED Requirements

### Requirement: Test-row side file
A ledger row whose `sessionId` is present and not a UUID SHALL be appended to `<ledger>.testrows.jsonl` in the same directory instead of `<ledger>.jsonl`. A row whose `sessionId` is null or absent MUST stay in the live ledger. The side file SHALL have the private mode, the cap rotation and the archive age of an ordinary ledger, and its rows MUST NOT reach the `denials` rollup. `failopen.jsonl` keeps every row.

#### Scenario: Hand-piped denial
- **WHEN** a payload with `"session_id":"probe-1"` makes `cadence git-safety` block
- **THEN** the hook exits 2 as before, `denials.testrows.jsonl` gains the row, and `denials.jsonl` does not

#### Scenario: Payload without a session id
- **WHEN** a payload with no `session_id` makes `cadence git-safety` block
- **THEN** `denials.jsonl` gains a row with a null `sessionId`

#### Scenario: Resumed session with a non-UUID id
- **WHEN** such a session has no commit counter and its earlier commits are in `commits.testrows.jsonl`
- **THEN** `log-commit` prices from its last row there, and `log-session` counts those commits

## MODIFIED Requirements

### Requirement: Ledger cat
`cadence-hooks metrics cat <ledger>` SHALL print the ledger's monthly archives in month order, then its segments in name order, then the live file, one row per line. A segment whose bytes a leftover manifest shows already archived MUST print once. `--since` keeps rows whose `ts` is at or after it. `--include-test-rows` prints the ledger's test rows first. A name other than letters, digits, `-` and `_` exits 2.

#### Scenario: History in order
- **WHEN** a ledger has two monthly archives, two segments and a live file
- **THEN** `metrics cat` prints the January archive, the February archive, the segments, then the live rows

#### Scenario: Half-done move
- **WHEN** a crash left a manifest whose archive already holds its segment
- **THEN** `metrics cat` prints that segment's rows once

#### Scenario: Test rows on request
- **WHEN** `hooks.testrows.jsonl` holds a row
- **THEN** `metrics cat hooks` does not print it, and `metrics cat hooks --include-test-rows` prints it before the rows of `hooks.jsonl`

#### Scenario: Quarantined and side-file rows
- **WHEN** `denials` has a quarantine archive and a side file with archives and segments
- **THEN** `--include-test-rows` prints the quarantine archive, the side file's archives, its segments, its live file, then the ledger
