## ADDED Requirements

### Requirement: Home directory in a git variable
`enforce-worktree` SHALL read a leading `$HOME` or `${HOME}` in a `GIT_DIR` or `GIT_WORK_TREE` prefix or `export` as it reads one in `--git-dir`, when the command assigns and exports no other variable and runs only commands that cannot change `HOME`. In any other command the value MUST stay a guess, which warns.

#### Scenario: Git dir prefix into a primary
- **WHEN** from a linked worktree a command runs `GIT_DIR=$HOME/A/.git git commit -m x` or `export GIT_DIR="$HOME/A/.git"; git commit -m x`, where `~/A` is a primary checkout
- **THEN** the hook exits 2

#### Scenario: Git dir prefix into a worktree
- **WHEN** from a linked worktree at `~/w` a command runs `GIT_DIR=$HOME/w/.git git commit -m x`
- **THEN** the hook exits 0 with no output

#### Scenario: HOME changed first
- **WHEN** from a linked worktree a command runs `export HOME=/elsewhere; GIT_DIR=$HOME/A/.git git commit -m x`
- **THEN** the hook exits 0 with a warning
