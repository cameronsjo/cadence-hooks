## ADDED Requirements

### Requirement: Reads honor the published exceptions list
`prevent-secret-leaks` SHALL allow a Read, Grep or Bash read of a listable `<stem>.env` in a git checkout when `.cadence/secret-name-exceptions` on the remote-tracking default branch names its repo-relative path and the file (1 MiB at most) matches that branch's copy, line endings aside. A link is judged by its target. An unpushed entry, a local edit, a relative path after a `cd`, or a command that could rewrite the file first MUST NOT allow a read.

#### Scenario: Names that cannot be listed
- **WHEN** the published list names `.env`, `api-keys.env` or `production.env`
- **THEN** a Read of it still blocks

#### Scenario: Entry removed from the default branch
- **WHEN** `origin/HEAD` points at a branch without the list and `origin/master` still has it
- **THEN** a Read of the once-listed file blocks

#### Scenario: Published pins file
- **WHEN** `origin/main`'s list names `deploy/pins.env` and the file holds only `CHART_VERSION=1.0.0`
- **THEN** `cat deploy/pins.env` and a Read of it are allowed

#### Scenario: Entry not yet pushed
- **WHEN** the list naming `deploy/pins.env` is committed but not on the remote
- **THEN** a Read of it blocks, and the message names `.cadence/secret-name-exceptions`

#### Scenario: Local edit to a listed file
- **WHEN** a listed file now holds `DB_PASSWORD=hunter2` that is not on the remote
- **THEN** a read blocks until the edit is pushed, and the message says so
