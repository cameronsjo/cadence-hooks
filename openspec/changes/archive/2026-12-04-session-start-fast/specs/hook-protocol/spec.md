## MODIFIED Requirements

### Requirement: Group membership
`cadence-hooks group <ns>/<hook>...` SHALL run each listed check against one stdin payload in one process, each member on its own thread with its own git budget, panic guard, `CADENCE_DISABLE`, remote policy and audit rows. PreToolUse, PostToolUse and SessionStart checks MAY join, and so MAY the loggers `log-session-start`, `end` and `backstop-record`, which never block or emit. An unknown member, another logger, a CLI action, or a duplicate MUST be skipped with a notice while the others run.

#### Scenario: Bad members do not stop the rest
- **WHEN** `group cadence/git-safety cadence/nope metrics/snapshot` receives `ls`
- **THEN** git-safety runs, stderr carries one notice each for `cadence/nope` and `metrics/snapshot`, and the exit status is 1

#### Scenario: Unknown member is logged
- **WHEN** a group lists `cadence/nope`
- **THEN** `failopen.jsonl` gains a `version_mismatch` row for it

#### Scenario: Malformed payload
- **WHEN** a group of two members receives a payload that is not JSON
- **THEN** it exits 0 and writes one `parse` row per member

#### Scenario: SessionStart group
- **WHEN** `group cadence/platform-drift=<baseline> session/start metrics/log-session-start` receives a SessionStart payload for a repo
- **THEN** the session is registered, `state/<session_id>.start` is written, and one envelope carries the drift nudge and the start disclosures a separate run of each would print

#### Scenario: SessionEnd group
- **WHEN** `group session/end session/backstop-record` receives a SessionEnd payload
- **THEN** the session's registry record is removed and nothing is printed


## ADDED Requirements

### Requirement: Group member option
A group member MAY carry its one path option as `<ns>/<hook>=<value>`: `cadence/platform-drift=<path>` is `--baseline <path>` and `cadence/guard-held-close=<path>` is `--ledger <path>`. The same `=<value>` on any other member MUST skip that member with a notice.

#### Scenario: Baseline through a group
- **WHEN** a group lists `cadence/platform-drift=<drifted baseline>`
- **THEN** it nudges as `platform-drift --baseline <drifted baseline>` does

#### Scenario: Option on a member that takes none
- **WHEN** a group lists `session/start=/x`
- **THEN** that member is skipped with a notice and the others run
