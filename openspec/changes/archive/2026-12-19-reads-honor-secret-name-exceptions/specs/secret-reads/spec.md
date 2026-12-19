## ADDED Requirements

### Requirement: Reads honor the published exceptions list
`prevent-secret-leaks` SHALL allow a Read, Grep or Bash read of a `<stem>.env` file whose stem names no secret and is not only an environment name, when the file lies inside its git checkout, the `.cadence/secret-name-exceptions` list on the remote-tracking default branch names its repo-relative path, and the file matches that branch's blob byte for byte. A working-tree or unpushed entry, a local edit, or a local branch named like the remote ref MUST NOT allow a read.

#### Scenario: Published pins file
- **WHEN** `origin/main`'s list names `deploy/pins.env` and the file holds only `CHART_VERSION=1.0.0`
- **THEN** `cat deploy/pins.env` and a Read of it are allowed

#### Scenario: Entry not yet pushed
- **WHEN** the list naming `deploy/pins.env` is committed but not on the remote
- **THEN** a Read of it blocks, and the message names `.cadence/secret-name-exceptions`

#### Scenario: Local edit to a listed file
- **WHEN** a listed file now holds `DB_PASSWORD=hunter2` that is not on the remote
- **THEN** a read blocks until the edit is pushed
