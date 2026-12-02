## ADDED Requirements

### Requirement: Commit repo follows a leading cd
When a commit command's unconditional leading `cd` chain lands in a repo inside the session's tree, `snapshot` SHALL read HEAD in that repo and record its directory on the `.before` marker's second line. `log-commit` SHALL read HEAD, `branch` and `repo` from the recorded directory, or from its own `cwd` when the marker records none.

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
