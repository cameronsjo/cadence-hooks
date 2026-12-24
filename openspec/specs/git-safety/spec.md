# git-safety Specification

## Purpose
Guards on Bash commands that run git: `cadence-hooks cadence git-safety` blocks git operations that destroy local work or rewrite a protected branch and nudges on milder history edits, while `cadence-hooks guardrails warn-untracked` and `cadence-hooks guardrails warn-branch-base` are advisory nudges that never block.

## Requirements

### Requirement: Destructive git operations block
`git-safety` SHALL block (exit 2, stderr beginning `BLOCKED: git-safety: dangerous git operation` with a `Found:` line) a Bash command in which any segment runs: `git reset --hard`; `git clean` with `-f` or `--force`; `git checkout` or worktree-touching `git restore` of `.`, `./` or `:/`; `git reflog expire --expire=...`; `git gc --prune=now`; `git filter-branch` or `git filter-repo`; or `git push --mirror`.

#### Scenario: Reset hard
- **WHEN** a Bash command is `git reset --hard HEAD~1`
- **THEN** the hook exits 2 and stderr names `git reset --hard`

#### Scenario: Ordinary command is allowed
- **WHEN** a Bash command is `git status && git log --oneline -5`
- **THEN** the hook exits 0 with no message

### Requirement: Every segment is judged
`git-safety` SHALL judge each command segment on its own, so a destructive segment MUST block when it sits beside benign ones (`git status && git reset --hard`) or inside a subshell, group or `sh -c` wrapper the guard reads. Any blocking segment SHALL win over a nudging one.

#### Scenario: Shielded by a benign segment
- **WHEN** a Bash command is `git status && git clean -fd`
- **THEN** the hook exits 2

### Requirement: Protected branches
`git-safety` SHALL treat `main` and `master` as protected and block: a force push naming a protected destination; a `+` refspec to a protected branch; a force push of bare `HEAD` while on a protected branch; deleting a protected branch by `git push --delete`, a `:main` refspec, `git branch -d`/`-D` or `git update-ref -d`; and repointing a protected ref with `git update-ref`. A `git rebase` naming a protected branch MUST NOT block.

#### Scenario: Force push to main
- **WHEN** a Bash command is `git push --force origin main`
- **THEN** the hook exits 2 naming a force push to a protected branch

#### Scenario: Restacking onto main
- **WHEN** a Bash command is `git rebase --onto main old-base feature`
- **THEN** the command is not blocked

#### Scenario: Force push of the rebased branch
- **WHEN** a Bash command is `git rebase main && git push --force origin main`
- **THEN** the hook exits 2 naming a force push to a protected branch

#### Scenario: Force push of HEAD where git cannot name the branch
- **WHEN** a Bash command is `git push --force origin HEAD` and git cannot name the current branch (not a repository, a detached `HEAD`, or past the 16-directory lookup cap)
- **THEN** the command is not blocked

### Requirement: Force push of other branches nudges
A force push (a force flag or a `+` refspec) to a branch other than `main` or `master` MUST NOT block; `git-safety` SHALL nudge instead.

#### Scenario: Force push of a feature branch
- **WHEN** a Bash command is `git push --force-with-lease origin feat/x`
- **THEN** the hook exits 0 with a nudge that the git operation may modify history

### Requirement: Milder history edits nudge
`git-safety` SHALL nudge (exit 0 with a message beginning `Git operation may modify history or lose work:`) when no segment blocks and some segment runs: `git reset` without `--hard`; any `git rebase`; `git commit --amend`; `git stash drop` or `clear`; `git branch -d` of a non-protected branch; `git remote remove`/`rm`; `git restore` or `git checkout -- <named paths>` that overwrite local edits; `git update-ref -d` of a non-protected ref; or `git update-ref --stdin`.

#### Scenario: Soft reset
- **WHEN** a Bash command is `git reset HEAD~1`
- **THEN** the hook exits 0 with the history nudge

#### Scenario: Named-path checkout
- **WHEN** a Bash command is `git checkout -- src/lib.rs`
- **THEN** the hook exits 0 with the history nudge, not a block

#### Scenario: Rebase naming a protected branch
- **WHEN** a Bash command is `git rebase -i main`
- **THEN** the hook exits 0 with the history nudge, not a block

### Requirement: Normalization before matching
`git-safety` SHALL match git commands after quote-aware tokenizing, lowercasing, removing shell backslash escapes, accepting a path to git (`/usr/bin/git`), and skipping global options between `git` and the subcommand (`-C <path>`, `-c <k>=<v>`, `--git-dir`, `--work-tree` and other dash options). A segment that defines a git alias (`git config alias.x ...`) SHALL be exempt, but a destructive sibling segment MUST still block.

#### Scenario: Global flags before the subcommand
- **WHEN** a Bash command is `git -C /repo -c core.pager=cat reset --hard`
- **THEN** the hook exits 2

#### Scenario: Quoted text is not a command
- **WHEN** a Bash command is `git commit -m "never run git reset --hard here"`
- **THEN** the command is not blocked

### Requirement: Judges what it read and allows the rest
Per ADR-0046, `git-safety` MUST NOT refuse a command because part of it could not be parsed (an oversized brace expansion, a `#` glued to a parenthesis, an unusual function header, a bash 5.3 `${ cmd; }`). It SHALL judge the segments it did read, so a readable destructive segment beside an unreadable shape still blocks.

#### Scenario: Padding does not refuse an ordinary command
- **WHEN** a Bash command is `echo {1..9999}; git status`
- **THEN** the hook does not block

### Requirement: Fail-open on its own failures
`git-safety` SHALL allow when the payload carries no Bash command. When resolving the current branch for a bare-`HEAD` force push times out under the hook deadline, it MUST NOT block on that basis and SHALL record a suppressed block instead. It is a protected guard: `CADENCE_DISABLE` naming it MUST NOT switch it off.

#### Scenario: Branch probe times out
- **WHEN** `git push --force origin HEAD` runs and the branch probe hits the deadline
- **THEN** the push is not blocked for an unresolved branch

### Requirement: Untracked files at commit
`warn-untracked` SHALL nudge (exit 0, never block) on a `git add` or `git commit` segment when the target repository has untracked, non-ignored files that are not already being staged by a `git add` segment in the same command, listing up to 20 sanitized names and a count of the rest, and filtering build artifacts (`.log`, `.tmp`, `.cache`, `.pyc`, `.class`, `.o`, `.a`, `.so`, `.dylib`). Any git failure or unresolvable directory MUST yield silence.

#### Scenario: Forgotten file
- **WHEN** `git commit -m x` runs with an untracked `notes.md` at the repository root
- **THEN** the hook exits 0 with a nudge listing `?? notes.md`

#### Scenario: Untracked file staged in the same command
- **WHEN** `git add notes.md && git commit -m x` runs and `notes.md` is the only untracked file
- **THEN** the hook exits 0 with no message

#### Scenario: Only artifacts
- **WHEN** the only untracked file is `debug.log`
- **THEN** the hook exits 0 with no message

### Requirement: Untracked check runs safely in the right repo
`warn-untracked` SHALL judge the repository a leading unconditional `cd` moves into within the session's tree, and MUST run git there with `core.fsmonitor` and the untracked cache switched off. When a plain `git commit` takes only staged content and a plan under `docs/plans` is modified but unstaged in the session's own checkout, it SHALL add a line naming that plan.

#### Scenario: Nested repo
- **WHEN** a meta-repo session runs `cd nested && git commit -m x` and `nested` has an untracked file
- **THEN** the nudge lists the nested repo's file, not the meta-repo's

### Requirement: Branch created from a non-main base
`warn-branch-base` SHALL nudge (exit 0, never block) on `git checkout -b`/`-B` or `git switch -c`/`-C`/`--create` when the explicit base, or else the current branch, is not `main` or `master`. It MUST stay silent when the directory a leading `cd` names does not exist or the branch cannot be read.

#### Scenario: Stacked branch in a worktree
- **WHEN** `git checkout -b feat/y` runs in a linked worktree on `feat/x`
- **THEN** the hook exits 0 with a nudge that the branch is created from `feat/x`, not main

#### Scenario: Branch from main
- **WHEN** `git switch -c feat/y main` runs in a linked worktree
- **THEN** the hook exits 0 with no message

### Requirement: Branching in a primary checkout
In a primary checkout where `enforce-worktree` would block, `warn-branch-base` SHALL nudge that branching in a primary checkout is the pattern `enforce-worktree` prevents and point to creating a worktree, whatever base is named.

#### Scenario: Branch in the primary
- **WHEN** `git checkout -b feat/y main` runs in the primary checkout of a branch-mode repo
- **THEN** the hook exits 0 with the worktree-first nudge

### Requirement: A rebase nudge names the way back
When a segment runs `git rebase`, the history nudge SHALL add a line telling the agent to run `git reflog` to find the commit from before the rebase. A nudge with no rebase segment MUST NOT carry that line.

#### Scenario: Rebase onto main
- **WHEN** a Bash command is `git rebase main`
- **THEN** the hook exits 0 with the history nudge and a line naming `git reflog`

#### Scenario: Amend
- **WHEN** a Bash command is `git commit --amend`
- **THEN** the hook exits 0 with the history nudge and no `git reflog` line

### Requirement: Commands the guard cannot read are allowed silently
When a command runs text `git-safety` cannot read (a script file it cannot read under the next requirement, an `eval` of text built at run time, or a command named by a substitution) and no segment it does read blocks or nudges, the hook SHALL exit 0 with no output. A block or nudge from a segment it reads MUST still apply.

#### Scenario: Script run
- **WHEN** a Bash command is `bash missing.sh` (no such file) or `eval "$CMD"`
- **THEN** the hook exits 0 with no output

#### Scenario: Script beside a destructive git command
- **WHEN** a Bash command is `bash x.sh && git reset --hard`
- **THEN** the hook blocks

### Requirement: Forced branch switch nudges
`git-safety` SHALL nudge with the history nudge when no segment blocks and some segment runs `git checkout` with `-f`, `--force` or a short flag cluster carrying `f`, or `git switch` with `-f`, `--force` or `--discard-changes`. Only flags before `--` count. To keep the edits, the nudge MUST name a wip commit first and `git stash` second.

#### Scenario: Forced branch switch
- **WHEN** a Bash command is `git switch --discard-changes feature`
- **THEN** the hook exits 0 with the history nudge, and the nudge names a wip commit, then `git stash`

#### Scenario: Force flag after the separator
- **WHEN** a Bash command is `git checkout -- -f`
- **THEN** the nudge does not mention `git stash`

### Requirement: Script files a command runs
When a Bash segment runs a script file by a literal name (`bash F`, `source F`, `. F`, or a `*.sh`/`*.bash` path), `git-safety` SHALL read it from the segment's directory and, when it holds a git operation that would block or nudge if typed, nudge naming the script, that operation, and an action that keeps what the operation destroys. It MUST NOT block on or echo script text, MUST skip a file that is not regular UTF-8 of at most 64 KiB, and MUST NOT follow a script run from the script.

#### Scenario: History rewrite in a script
- **WHEN** a Bash command is `bash rewrite.sh` and `rewrite.sh` holds `git filter-branch -f --msg-filter cat HEAD~2..HEAD`
- **THEN** the hook exits 0 with a nudge naming script `rewrite.sh`, `git filter-branch` and a `git clone --mirror` backup

#### Scenario: Script that deletes untracked files
- **WHEN** a Bash command is `bash tidy.sh` and `tidy.sh` holds `git clean -fd`
- **THEN** the nudge says to run `git add -A && git commit -m wip` first

#### Scenario: Script that clears the stash
- **WHEN** a Bash command is `bash tidy.sh` and `tidy.sh` holds `git stash clear`
- **THEN** the nudge says to put a branch on each stash to keep, and does not advise `git stash`

#### Scenario: Script that cannot be read
- **WHEN** a Bash command is `bash missing.sh` and no such file exists
- **THEN** the hook judges only the typed text and allows it

### Requirement: Force push in a script
`git-safety` does not look up the branch a script's push would write. It MUST call a script's force push "non-protected" only when the push names a literal branch, and otherwise SHALL say the branch was not checked. A push inside `$( … )` or `bash -c` is read with defaults filled in, so `${1:-topic}` there still counts as literal.

#### Scenario: Script that force-pushes without naming a branch
- **WHEN** a Bash command is `bash publish.sh` and `publish.sh` holds `git push --force`, or `git push --force origin "$BRANCH"`
- **THEN** the nudge says `Force push (branch not checked)`

#### Scenario: Script that force-pushes a literal branch
- **WHEN** a Bash command is `bash publish.sh` and `publish.sh` holds `git push --force origin topic`
- **THEN** the nudge says `Force push (non-protected branch)`
