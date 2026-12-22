## MODIFIED Requirements

### Requirement: Primary-checkout commits and edits block
`enforce-worktree` SHALL block (exit 2) a PreToolUse Bash command whose `git commit` lands in the primary checkout of a branch-mode repository, and an `Edit`, `Write` or `MultiEdit` of a file in the primary checkout of the session's own repository. A commit or edit in a linked worktree MUST be allowed, including in a submodule checked out inside that linked worktree. A submodule of a primary checkout SHALL be judged as its own primary checkout.

#### Scenario: Commit in the primary
- **WHEN** the session cwd is the primary checkout of a repo on `main` and a Bash command runs `git commit -m x`
- **THEN** the hook exits 2 and stderr says the repo is a primary checkout

#### Scenario: Ordinary work in a worktree
- **WHEN** the session cwd is a linked worktree and a Bash command runs `git add -A && git commit -m x`
- **THEN** the hook exits 0 with no message

#### Scenario: Read-only command in the primary
- **WHEN** the session cwd is the primary checkout and a Bash command runs `git status && cargo test`
- **THEN** the hook exits 0 with no message

#### Scenario: Commit in a submodule of a linked worktree
- **WHEN** the session cwd is a linked worktree whose submodule `vendor/sub` is initialized there, and a Bash command runs `git -C vendor/sub commit -am x`
- **THEN** the hook exits 0

#### Scenario: Commit in a submodule of the primary
- **WHEN** the session cwd is the primary checkout and a Bash command runs `git -C vendor/sub commit -am x` in its initialized submodule
- **THEN** the hook exits 2 naming `vendor/sub`
