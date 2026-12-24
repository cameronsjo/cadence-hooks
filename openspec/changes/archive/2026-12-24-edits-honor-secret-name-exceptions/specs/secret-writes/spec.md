## ADDED Requirements

### Requirement: Edits honor the published exceptions list
`prevent-secret-writes` SHALL allow a plain edit of an existing `<stem>.env` in a git checkout when its name can be listed and `.cadence/secret-name-exceptions` on the remote-tracking default branch names its repo-relative path: Write, Edit, or a Bash segment that spells out the new text (`echo`, `printf`, a heredoc to `cat` or `tee`, in-place `sed` or `perl`). A link is judged by its target. An unpushed entry or a relative path after a `cd` MUST keep the block.

#### Scenario: Version bump in a listed file
- **WHEN** `origin/main`'s list names `deploy/pins.env` and the Edit tool changes a version in it, once or again before a push
- **THEN** the hook allows, as it does for `sed -i` and `echo`

#### Scenario: Not a plain edit
- **WHEN** a Bash command runs `rm deploy/pins.env`, `find . -name pins.env -delete`, `git -C sub rm deploy/pins.env` or `cp new.txt deploy/pins.env`
- **THEN** the hook blocks

#### Scenario: File not listed
- **WHEN** the Edit tool targets `deploy/pins.env` and the pushed list does not name it
- **THEN** the hook blocks, and the message names `.cadence/secret-name-exceptions`

### Requirement: A secret going into a listed file blocks
A write to a listed file MUST keep the block when an added line (for Bash, the command) holds a live credential value, a URL with a login in it, or a setting or variable named like a secret that is not a pin (`KEYCLOAK_VERSION` is one), or when the Bash text comes from a `$(…)` or the segment names another secret file.

#### Scenario: Password added
- **WHEN** the Edit tool adds `DB_PASSWORD=hunter2` to a listed file, or `echo DB_PASSWORD=hunter2 >>` it
- **THEN** the hook blocks

#### Scenario: Secret piped or copied in
- **WHEN** a Bash command runs `sops -d s.yaml | tee deploy/pins.env`, `echo "V=$(sops -d s.yaml)" > deploy/pins.env` or `cp .env deploy/pins.env`
- **THEN** the hook blocks
