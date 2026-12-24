## ADDED Requirements

### Requirement: One process takes the commit marker
`log-commit` SHALL take the `.before` marker by locking it and emptying it before the delete. Where the filesystem supports locks, a successful delete alone MUST NOT count as taking it. A process that finds the marker locked or empty SHALL write no row, and MUST NOT wait for the lock.

#### Scenario: Both deletes succeed
- **WHEN** two `log-commit` processes run for the same commit and the filesystem reports both deletes as successful
- **THEN** one row is written

## MODIFIED Requirements

### Requirement: Commit detection and snapshot
`snapshot` SHALL, on a PreToolUse Bash command that runs `git commit` (or `git -C <dir> commit`, but not `git commit-tree`), write HEAD's SHA to `state/<session_id>.before`. `log-commit` SHALL, after such a command, read and delete that marker and append a `commits.jsonl` row only when HEAD moved. Only the process that takes the marker SHALL write the row. Both MUST no-op when the session id is empty or holds anything but ASCII letters, digits, `-`, and `_`.

#### Scenario: Nothing to commit
- **WHEN** `git commit` runs and HEAD does not move
- **THEN** no row is written and the `.before` marker is removed

#### Scenario: Ordinary command is ignored
- **WHEN** the Bash command is `git status`
- **THEN** neither logger writes anything

#### Scenario: Path-like session id
- **WHEN** the session id is `../../etc/passwd`
- **THEN** no marker or row is written

#### Scenario: Two entries match one command
- **WHEN** two `log-commit` processes run for the same commit
- **THEN** one row is written
