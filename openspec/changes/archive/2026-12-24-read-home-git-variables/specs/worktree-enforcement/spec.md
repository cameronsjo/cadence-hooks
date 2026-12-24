## ADDED Requirements

### Requirement: Home directory in a git variable
`enforce-worktree` SHALL read a leading `$HOME` or `${HOME}` in a `GIT_DIR` prefix or `export`, and in a `GIT_WORK_TREE` set beside it, as it reads one in `--git-dir`, when the command assigns and exports no other variable and runs only commands that cannot change `HOME`. In any other command, and in a `GIT_WORK_TREE` with no `GIT_DIR` beside it, the value MUST stay a guess. An exported value applies to every commit in the command, whatever their order, as a literal path does.

#### Scenario: Git dir prefix into a primary
- **WHEN** from a linked worktree a command runs `GIT_DIR=$HOME/A/.git git commit -m x` or `export GIT_DIR="$HOME/A/.git"; git commit -m x`, where `~/A` is a primary checkout
- **THEN** the hook exits 2

#### Scenario: Git dir prefix into a worktree
- **WHEN** from a linked worktree at `~/w` a command runs `GIT_DIR=$HOME/w/.git git commit -m x`
- **THEN** the hook exits 0 with no output

#### Scenario: Work tree alone from a primary
- **WHEN** the session cwd is a primary checkout and a command runs `GIT_WORK_TREE=$HOME/w git commit -m x`
- **THEN** the hook exits 2, because git finds the repository from the cwd

#### Scenario: HOME changed first
- **WHEN** from a linked worktree a command runs `export HOME=/elsewhere; GIT_DIR=$HOME/A/.git git commit -m x`
- **THEN** the hook exits 0 with a warning
