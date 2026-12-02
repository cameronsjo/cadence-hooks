## MODIFIED Requirements

### Requirement: Commit detection and snapshot
`snapshot` SHALL, on a PreToolUse Bash command that runs `git commit` (or `git -C <dir> commit`, but not `git commit-tree`), write HEAD's SHA to `state/<session_id>.before`. When the command's unconditional leading `cd` chain lands in a repo inside the session's tree, `snapshot` SHALL read HEAD in that repo and record its directory on the marker's second line. `log-commit` SHALL, after such a command, read and delete that marker, read HEAD, `branch` and `repo` from the recorded directory (or its own `cwd` when the marker records none), and append a `commits.jsonl` row only when HEAD moved. Both MUST no-op when the session id is empty or holds anything but ASCII letters, digits, `-`, and `_`.

#### Scenario: Nothing to commit
- **WHEN** `git commit` runs and HEAD does not move
- **THEN** no row is written and the `.before` marker is removed

#### Scenario: Ordinary command is ignored
- **WHEN** the Bash command is `git status`
- **THEN** neither logger writes anything

#### Scenario: Path-like session id
- **WHEN** the session id is `../../etc/passwd`
- **THEN** no marker or row is written

#### Scenario: A persisted cd into a nested repo
- **WHEN** `cd inner && git commit -m two` runs from repo `R`, the commit lands in `R/inner`, and the PostToolUse `cwd` is `R/inner`
- **THEN** one row records `inner`'s old HEAD as `commitHashBefore`, its new HEAD as `commitHashAfter`, and `repo` `inner`

#### Scenario: A cd that did not persist
- **WHEN** the same commit lands but the PostToolUse `cwd` is still `R`
- **THEN** one row is written with `inner`'s before and after HEADs

#### Scenario: A cd commit that lands nothing
- **WHEN** `cd inner && git commit -m two` commits nothing and the PostToolUse `cwd` is `R/inner`
- **THEN** no row is written

#### Scenario: A cd outside the session's tree
- **WHEN** the command `cd`s into a repo outside the session's tree
- **THEN** `snapshot` reads HEAD from its own `cwd` and writes a SHA-only marker
