## ADDED Requirements

### Requirement: A primary reached only by a failed step warns
When a plain command's commit lands in a primary checkout only if an earlier step fails, `enforce-worktree` SHALL exit 0 with a warning that says to join the steps with `&&`. The step is the command before `&& cd <dir>`, or the one that makes `<dir>` (`git worktree add`, `git clone`, `git init`, `mkdir`). A `cd` to a missing directory the command does not make, and a `cd` right after `false &&`, MUST still block.

#### Scenario: Fetch, then commit in the worktree
- **WHEN** the session cwd is a primary checkout and a command runs `git fetch && cd <worktree>; git commit -m x`
- **THEN** the hook exits 0 with a warning that says to join the steps with `&&`

#### Scenario: Worktree made on the line before
- **WHEN** the session cwd is a primary checkout and a command runs `git worktree add <new> -b f`, `cd <new>` and `git commit -m x` on separate lines
- **THEN** the hook exits 0 with the same warning

#### Scenario: Directory nothing makes
- **WHEN** the session cwd is a primary checkout, `/nope` does not exist, and a command runs `cd /nope; git commit -m x`
- **THEN** the hook exits 2
