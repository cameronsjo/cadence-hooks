## MODIFIED Requirements

### Requirement: Worktree entry posture
`warn-entry-posture` SHALL check once per session per worktree, on the first `Write` or `Edit` in a linked worktree on a branch other than `main`, `master` or the default branch: when the branch is not pushed it SHALL nudge to `git push -u origin <branch>`; when it is pushed but has no open PR for the branch it SHALL nudge to open a draft PR. A git timeout, a gh failure or timeout, unparseable gh output, or an unwritable marker MUST yield silence, and it MUST NOT block.

#### Scenario: Unpushed worktree branch
- **WHEN** a session's first Edit lands in a linked worktree on `feat/x` with no upstream
- **THEN** the hook exits 0 with a nudge naming `git push -u origin feat/x`

#### Scenario: Pushed with an open PR
- **WHEN** the branch's upstream is the same branch on its remote and an open PR has it as head
- **THEN** the hook exits 0 with no message

## ADDED Requirements

### Requirement: Entry posture pushed test
`warn-entry-posture` SHALL count a branch as pushed only when `branch.<name>.remote` names a remote other than `.` and `branch.<name>.merge` is exactly `refs/heads/<name>`. An upstream on another branch, a local upstream, or a branch config that cannot be read MUST read as not pushed. It MUST decide with local git reads only.

#### Scenario: Branch tracking the default branch
- **WHEN** a session's first Edit lands in a linked worktree on `feat/x` created from `origin/main`, so its upstream is `origin/main`
- **THEN** the hook exits 0 with a nudge saying `feat/x` is not pushed and naming `git push -u origin feat/x`, and no PR lookup runs

#### Scenario: Branch tracking its own remote branch
- **WHEN** the branch was pushed with `git push -u origin feat/x`
- **THEN** the branch counts as pushed and the PR lookup runs
