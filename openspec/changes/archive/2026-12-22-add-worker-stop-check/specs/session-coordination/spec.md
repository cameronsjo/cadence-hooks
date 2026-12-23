## ADDED Requirements

### Requirement: Worker stop check
`session stop-check` SHALL, on Stop, run the repo's `scripts/check.sh` and exit 2 while it fails, with one line saying what failed, then at most its last 80 lines. It MUST exit 0 with no output, before any git or file read of its own, unless `FORGECTL_DRAIN_WORKER` is `1`, `FORGECTL_WORKER` is non-empty, or `CLAUDE_CODE_REMOTE` is `true`. What it relays or records MUST have secret values masked and control and bidirectional characters removed.

#### Scenario: Failing check
- **WHEN** a worker stops in an opted-in repo whose `scripts/check.sh` exits 1
- **THEN** the hook exits 2 and stderr ends with the check's last lines

#### Scenario: Passing check
- **WHEN** the check exits 0
- **THEN** the hook exits 0 with no output

#### Scenario: Attended session
- **WHEN** none of the three worker signals is set
- **THEN** the hook exits 0 with no output and runs nothing

### Requirement: Worker stop check waits for background tasks
While the payload lists a background task, `session stop-check` SHALL run nothing and exit 0 with no output. When a check was due it SHALL add one `skipped` line to the record file, because a task such as a dev server may never end.

#### Scenario: Background task still running
- **WHEN** the payload's `background_tasks` holds an entry
- **THEN** the hook exits 0 with no output, runs nothing, leaves the retry count as it was, and adds one `skipped` line to the record file when a check was due

### Requirement: Worker stop check checks the session's repo
`session stop-check` SHALL check the repo `CLAUDE_PROJECT_DIR` is in. It SHALL use the worktree holding the payload `cwd` only when the project is the repo's primary checkout and git has registered that linked worktree with it; any other `cwd` MUST be ignored. A send-back MUST name the worktree checked. When `CLAUDE_PROJECT_DIR` is not an absolute path it MUST run nothing and exit 0 with a `systemMessage`.

#### Scenario: Stop inside a nested clone
- **WHEN** a worker stops in a clone inside its project, and only the clone opted in
- **THEN** the hook runs nothing and exits 0 with no output

#### Scenario: Worktree entered mid-session
- **WHEN** `CLAUDE_PROJECT_DIR` is the primary checkout and `cwd` is in a linked worktree of it
- **THEN** the check runs at the linked worktree's top level

#### Scenario: Project is a linked worktree
- **WHEN** `CLAUDE_PROJECT_DIR` is a linked worktree and `cwd` is in the primary checkout or another worktree
- **THEN** the check runs at the project's top level

### Requirement: Worker stop check opt-in
`session stop-check` SHALL run only when `.claude/settings.json` in the `HEAD` of the project `CLAUDE_PROJECT_DIR` names sets `env.CADENCE_STOP_CHECK` to `1`, which runs `scripts/check.sh`, or `no-test`, which adds `--no-test`. It MUST NOT read the value from the process environment, the working tree or an entered worktree. Any other value MUST run nothing and exit 0 with a message naming the value.

#### Scenario: Opt-in from user settings
- **WHEN** `CADENCE_STOP_CHECK=1` is in the process environment and the repo's settings file does not set it
- **THEN** the hook exits 0 with no output and runs nothing

#### Scenario: Uncommitted edit
- **WHEN** the working-tree settings file sets or drops the value and `HEAD` does not agree
- **THEN** `HEAD` decides

#### Scenario: Branch that opts itself in
- **WHEN** the worker stops in a linked worktree whose `HEAD` sets the value and the project's `HEAD` does not
- **THEN** the hook exits 0 with no output and runs nothing

#### Scenario: Unknown value
- **WHEN** the committed settings file sets `CADENCE_STOP_CHECK` to `always`
- **THEN** the hook runs nothing and exits 0 with a `systemMessage` naming `always`

### Requirement: Worker stop check runs only a script the repo committed
`scripts/check.sh` MUST exist in `HEAD` and in the working tree, reached through no symlink, before `session stop-check` runs it; otherwise the hook SHALL exit 0 with a `systemMessage`. When it exists in neither the hook SHALL exit 0 with no output. The copy that runs is the working tree's, uncommitted edits included.

#### Scenario: No script
- **WHEN** the repo opted in and has no `scripts/check.sh`
- **THEN** the hook exits 0 with no output

#### Scenario: Uncommitted edit to the script
- **WHEN** `scripts/check.sh` is in `HEAD` and edited in the working tree
- **THEN** the edited copy runs

#### Scenario: Uncommitted script
- **WHEN** the repo opted in and `scripts/check.sh` is on disk but not in `HEAD`
- **THEN** the hook runs nothing and exits 0 with a `systemMessage` saying so

### Requirement: Worker stop check gives way
`session stop-check` SHALL let the worker stop, with a `systemMessage`, on the third failure in a row for one session and worktree, and when the check is still running at the hook's own deadline of 540 seconds, whose result it MUST report as unknown. A stop with `stop_hook_active` false starts a new count. Any failure of the hook itself, an unusable state file included, MUST exit 0 with a `systemMessage`.

#### Scenario: Third failure
- **WHEN** the check fails on a third stop in a row
- **THEN** the hook exits 0, says the check is still red, and the record file gains one line

#### Scenario: Deadline
- **WHEN** the check has not finished at the deadline
- **THEN** the record file gains one line, and the hook exits 0 saying the result is unknown

#### Scenario: State cannot be written
- **WHEN** the retry count cannot be written
- **THEN** the hook exits 0 with a `systemMessage` naming the path

### Requirement: Worker stop check leaves no process behind
`session stop-check` SHALL kill the check's process group when the check exits, when it reaches the deadline, and when the hook itself receives SIGTERM, SIGINT or SIGHUP.

#### Scenario: Hook terminated
- **WHEN** the hook receives SIGTERM while the check runs
- **THEN** the check and the processes in its group are killed, and the hook exits

#### Scenario: Background process with redirected output
- **WHEN** the check exits and leaves a process in its group that does not hold its output
- **THEN** that process is killed

### Requirement: Worker stop check records what it gave up on
`session stop-check` SHALL append each check it gave up on as one JSON line, with the repo, branch, session id and last lines, to `~/.local/state/cadence/stop-check.jsonl`, readable by its owner only. When `FORGECTL_LEDGER` is set it SHALL also tell the coordinator with `forgectl surface send coordinator`; a failure there only adds to the message.

#### Scenario: Worker with a coordinator
- **WHEN** a check is given up on and `FORGECTL_LEDGER` is set
- **THEN** the record file gains one line and the coordinator is sent the failing lines

### Requirement: Worker stop check skips a settled commit
After a check passes, or is given up on, with a clean tree, `session stop-check` SHALL NOT run it again in that session while HEAD is the same commit and the tree is clean. A run on a tree with uncommitted or untracked files MUST NOT settle the commit under it.

#### Scenario: Same commit, clean tree
- **WHEN** a worker stops twice on one commit with a clean tree and the first check passed
- **THEN** the second stop exits 0 without running the check

#### Scenario: Commit given up on
- **WHEN** a worker stops again on a commit whose check was given up on, with a clean tree both times
- **THEN** the hook exits 0 with no output and adds no record

#### Scenario: Pass with an uncommitted fix
- **WHEN** the check passed with uncommitted changes that are then dropped
- **THEN** the next stop runs the check

## MODIFIED Requirements

### Requirement: Advisory and fail-open behavior
Every session-coordination hook except `stop-check` MUST exit 0: an unreadable registry, a failed git call, or a missing payload field SHALL degrade to a silent allow. Text from registry files, markers, or git refs MUST have control characters flattened and length capped before it reaches additionalContext. The nudges of `warn-branch-drift`, `warn-branch-intent`, `warn-commit-provenance`, and `backstop-warn` MAY be silenced by the repo's `.claude/cadence.json` `nudges` map.

#### Scenario: Crafted marker text
- **WHEN** a `.loose-ends` marker with unpushed commits names a branch containing a newline followed by instruction text
- **THEN** the `session backstop-warn` nudge renders that branch on one line, truncated to the display cap

#### Scenario: Repo silences a suppressible nudge
- **WHEN** `.claude/cadence.json` has `"nudges": {"backstop-warn": {"suppress": true}}` and a loose-ends marker exists
- **THEN** `session backstop-warn` emits no additionalContext
