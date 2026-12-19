## ADDED Requirements

### Requirement: Reads honor the published exceptions list
`prevent-secret-leaks` SHALL allow a Read, Grep or Bash read of a `<stem>.env` file whose stem names no secret and is not only an environment name, when the file lies inside its git checkout, the `.cadence/secret-name-exceptions` list on the remote default branch names its repo-relative path, and its content holds no secret value. A working-tree or unpushed entry MUST NOT allow a read.

#### Scenario: Published pins file
- **WHEN** `origin/main`'s list names `deploy/pins.env` and the file holds only `CHART_VERSION=1.0.0`
- **THEN** `cat deploy/pins.env` and a Read of it are allowed

#### Scenario: Entry not yet pushed
- **WHEN** the list naming `deploy/pins.env` is committed but not on the remote
- **THEN** a Read of it blocks, and the message names `.cadence/secret-name-exceptions`

#### Scenario: Secret pasted into a listed file
- **WHEN** a listed file now holds a GitHub token
- **THEN** a read blocks
