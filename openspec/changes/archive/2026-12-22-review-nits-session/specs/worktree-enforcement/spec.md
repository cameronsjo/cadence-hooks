## MODIFIED Requirements

### Requirement: Main-branch nudge
`warn-main-branch` SHALL nudge (exit 0, never block) once per session per repo on a file edit while the repo's branch is `main` or `master`, with a message beginning `You're editing files directly on '<branch>'.` that names the dismiss command and `CADENCE_ALLOW_MAIN`. It MUST stay silent for edits inside a `.claude/` directory, under `docs/plans/` or under the repo's `CADENCE_PLANS_DIR` folder, on other branches, outside a repository, when `CADENCE_ALLOW_MAIN` is truthy, and while snoozed.

#### Scenario: First edit on main
- **WHEN** a session's first Edit lands in a repo on `main`
- **THEN** the hook exits 0 with the main-branch nudge

#### Scenario: Second edit in the same session
- **WHEN** the same session edits another file in that repo
- **THEN** the hook exits 0 with no message

#### Scenario: Submodule in a linked worktree declares allow-main
- **WHEN** a submodule checked out inside a linked worktree is on `main` and its own `.claude/settings.json` sets `CADENCE_ALLOW_MAIN` to `true`
- **THEN** an Edit there exits 0 with no message

### Requirement: Worktree entry posture
`warn-entry-posture` SHALL check once per session per worktree, on the first `Write` or `Edit` in a linked worktree on a branch other than `main`, `master` or the default branch: when the branch is not pushed it SHALL nudge to `git push -u origin <branch>`; when it is pushed but has no open PR for the branch it SHALL nudge to open a draft PR. A git timeout, a gh failure or timeout, unparseable gh output, or an unwritable marker MUST yield silence, and it MUST NOT block.

#### Scenario: Unpushed worktree branch
- **WHEN** a session's first Edit lands in a linked worktree on `feat/x` with no upstream
- **THEN** the hook exits 0 with a nudge naming `git push -u origin feat/x`

#### Scenario: Pushed with an open PR
- **WHEN** the branch's upstream is the same branch on its remote and an open PR has it as head
- **THEN** the hook exits 0 with no message

#### Scenario: Submodule inside a linked worktree
- **WHEN** a session's first Edit lands in a submodule checked out inside a linked worktree, on `feat/sub` with no upstream
- **THEN** the hook exits 0 with a nudge naming `git push -u origin feat/sub`, since the submodule is part of that worktree's work
