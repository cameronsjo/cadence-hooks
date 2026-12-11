## ADDED Requirements

### Requirement: Worktree location nudge
`cadence-hooks guardrails warn-worktree-location` SHALL nudge (exit 0) on a PreToolUse Bash command whose `git worktree add` path, resolved from the payload `cwd` and any `git -C` before the subcommand and canonicalized, is not inside `<primary>/.claude/worktrees/`, where `<primary>` is the parent of the owning repository's git common dir. It MUST NOT block and keeps no state.

#### Scenario: Sibling directory
- **WHEN** the session cwd is the primary checkout `/src/repo` and a Bash command runs `git worktree add ../repo-wt-x -b feat/x`
- **THEN** the hook exits 0 with a nudge naming `/src/repo-wt-x` and `/src/repo/.claude/worktrees/`

#### Scenario: The worktree home
- **WHEN** the command runs `git worktree add .claude/worktrees/x -b feat/x` from the primary, or `git worktree add /src/repo/.claude/worktrees/x` from a linked worktree of the same repo
- **THEN** the hook exits 0 with no message

#### Scenario: Symlinked spelling
- **WHEN** the cwd is `/tmp/r` and the path is `/private/tmp/r/.claude/worktrees/x`, the same directory on macOS
- **THEN** the hook exits 0 with no message

### Requirement: Worktree location nudge text
The nudge text SHALL be, with `<resolved>` the canonical target and `<primary>` the canonical primary checkout:

```text
`git worktree add` target <resolved> is outside <primary>/.claude/worktrees/ (git-workflow rule). Use <primary>/.claude/worktrees/<slug>. If this repo keeps worktrees elsewhere on purpose, set CADENCE_ALLOW_WORKTREE_ELSEWHERE=true in <primary>/.claude/settings.json env.
```

#### Scenario: Text names the fix and the switch
- **WHEN** the nudge fires for a primary checkout at `/src/repo`
- **THEN** the text names `/src/repo/.claude/worktrees/<slug>` and `CADENCE_ALLOW_WORKTREE_ELSEWHERE=true in /src/repo/.claude/settings.json`

### Requirement: Worktree location nudge fails open
The nudge SHALL stay silent when the target cannot be read for certain: an add after a `cd`, `pushd` or `popd` in the command, a path or `-C` value holding an expansion, `~`, glob or backslash escape, an option the parse does not know, `--git-dir`/`--work-tree` or a `GIT_DIR=`, `GIT_WORK_TREE=` or `GIT_COMMON_DIR=` prefix, no payload `cwd` or a relative one, a `-C` directory that does not exist, no repository, or a git common dir not named `.git`.

#### Scenario: Quoted path
- **WHEN** the command is `git worktree add "../repo-wt-x"` from the primary
- **THEN** the quotes are removed first and the hook nudges as for `../repo-wt-x`

#### Scenario: Directory change first
- **WHEN** the command is `cd .. && git worktree add repo-wt-x`
- **THEN** the hook exits 0 with no message

#### Scenario: Add then enter
- **WHEN** the command is `git worktree add ../repo-wt-x -b x && cd ../repo-wt-x` from the primary
- **THEN** the add is judged and the hook nudges

### Requirement: Nested worktree nudge
A target inside `<primary>/.claude/worktrees/` that sits below an existing worktree there (a directory between the home and the target holds a `.git` entry) SHALL nudge with the text naming that worktree: `is inside the linked worktree <worktree>, not directly in <primary>/.claude/worktrees/` in place of `is outside <primary>/.claude/worktrees/`. A target that is the home directory itself SHALL say `is <primary>/.claude/worktrees itself, not a <slug> below it` there.

#### Scenario: Same command from inside a worktree
- **WHEN** the cwd is `<primary>/.claude/worktrees/a` and the command is `git worktree add .claude/worktrees/b -b b`
- **THEN** the hook nudges naming `<primary>/.claude/worktrees/a`

### Requirement: Worktree location switch
The nudge SHALL stay silent when the owning repository's `.claude/settings.local.json` or `.claude/settings.json` env sets `CADENCE_ALLOW_WORKTREE_ELSEWHERE` to `1`, `true` or `yes` (trimmed, any case). Only this hook reads the key: it MUST NOT exempt `enforce-worktree` or silence `warn-main-branch`.

#### Scenario: Dotfiles keeps its own layout
- **WHEN** `/home/u/.dotfiles/.claude/settings.json` sets `CADENCE_ALLOW_WORKTREE_ELSEWHERE` to `true` and the command runs `git -C /home/u/.dotfiles worktree add /home/u/.dotfiles-wt/x`
- **THEN** the hook exits 0 with no message

#### Scenario: The switch exempts nothing else
- **WHEN** the same setting is in a branch-mode repo and the session edits a file in its primary checkout
- **THEN** `enforce-worktree` still blocks
