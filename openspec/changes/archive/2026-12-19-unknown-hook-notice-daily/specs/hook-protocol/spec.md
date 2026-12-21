## ADDED Requirements

### Requirement: Version-mismatch notice once a day
The notice for an unknown subcommand run with a hook payload on stdin, and for an unknown `group` member, SHALL show once per UTC day for each binary version, namespace and hook. A repeat that day MUST NOT print it: a standalone run exits 0 with no stderr, and a group drops the notice. The `version_mismatch` row is unchanged. A group's notice SHALL say the member did not run and name `cadence-hooks doctor` for the update command. An unreadable or unwritable marker MUST show the notice again.

#### Scenario: The same unknown hook again that day
- **WHEN** a plugin runs `cadence-hooks future-ns hook` a second time the same day
- **THEN** the exit status is 0 and stderr is empty

#### Scenario: Unknown member again that day
- **WHEN** a group that lists only `cadence/nope` runs a second time the same day
- **THEN** it exits 0 with no stderr

#### Scenario: Another unknown hook the same day
- **WHEN** `cadence-hooks future-ns other` runs after `future-ns hook` was named today
- **THEN** it exits 1 with its own notice

### Requirement: A hand-run typo fails every time
An unknown flag, or an unknown subcommand run without a hook payload on stdin (JSON with a non-empty `hook_event_name`), MUST exit 1 with the version-mismatch notice every time. It MUST NOT be silenced by the daily limit, so a caller that reads exit 0 with empty stderr as success never mistakes a run that did not happen for a clean one.

#### Scenario: A CLI typo run twice
- **WHEN** someone runs `cadence-hooks cadence redact-scan --no-such-flag` twice the same day
- **THEN** both runs exit 1 with the notice
