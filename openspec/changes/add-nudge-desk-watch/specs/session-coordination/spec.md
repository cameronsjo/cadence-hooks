## ADDED Requirements

### Requirement: Desk watch reminder
`session nudge-desk-watch` SHALL, on UserPromptSubmit, read the transcript tail and nudge when a main-thread Bash call ran `forgectl desk add <name>` or `forgectl desk ask <name>` without `--watch` and no later main-thread Bash call ran `forgectl desk watch <name>` or a nameless `forgectl desk watch`. Each name SHALL be named at most once per session, recorded in `<metrics_dir>/state/<sid>.desk-watch`. It MUST NOT block.

#### Scenario: Add with no watch
- **WHEN** the previous turn ran `forgectl desk add build-x` and no `forgectl desk watch build-x` followed
- **THEN** the hook nudges naming `build-x` and `forgectl desk watch build-x`, and does not name `build-x` again that session

#### Scenario: Add then watch
- **WHEN** the turn ran `forgectl desk add build-x` and a later call ran `forgectl desk watch build-x`
- **THEN** the hook exits 0 with no message and writes no state

#### Scenario: Watch for a different name
- **WHEN** the turn ran `forgectl desk add build-x` and then `forgectl desk watch build-y`
- **THEN** the hook nudges naming `build-x`

#### Scenario: No forgectl
- **WHEN** the transcript tail holds no `forgectl desk` call
- **THEN** the hook exits 0 with no message and reads no state file

### Requirement: Desk watch reminder fails open
`session nudge-desk-watch` SHALL NOT block when its state file cannot be read or written, and SHALL NOT track a name outside `[A-Za-z0-9._:/@+-]`, starting with `-`, or longer than 64 characters.

#### Scenario: Unreadable state never blocks
- **WHEN** the state path is a directory
- **THEN** the hook exits 0 with a nudge or nothing

#### Scenario: Unreadable name
- **WHEN** the turn ran `forgectl desk add "$NAME"`
- **THEN** the hook tracks nothing for that call
