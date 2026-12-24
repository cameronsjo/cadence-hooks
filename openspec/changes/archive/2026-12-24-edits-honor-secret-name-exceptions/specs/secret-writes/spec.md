## ADDED Requirements

### Requirement: Edits honor the published exceptions list
`prevent-secret-writes` SHALL allow a Write, Edit or Bash write to an existing `<stem>.env` in a git checkout when its name can be listed and `.cadence/secret-name-exceptions` on the remote-tracking default branch names its repo-relative path. A link is judged by its target. An unpushed entry, a relative path after a `cd`, a live secret value in the content, or a command segment naming another secret file MUST NOT be allowed.

#### Scenario: Version bump in a listed file
- **WHEN** `origin/main`'s list names `deploy/pins.env` and the Edit tool or `sed -i` changes a version in it, once or again before a push
- **THEN** the hook allows

#### Scenario: Secret copied into a listed file
- **WHEN** a Bash command runs `cp .env deploy/pins.env`
- **THEN** the hook blocks

#### Scenario: File not listed
- **WHEN** the Edit tool targets `deploy/pins.env` and the pushed list does not name it
- **THEN** the hook blocks, and the message names `.cadence/secret-name-exceptions`
