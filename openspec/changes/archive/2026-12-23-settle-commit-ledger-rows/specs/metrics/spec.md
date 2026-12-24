## MODIFIED Requirements

### Requirement: Subagent lifecycle
`log-subagent` SHALL append a `subagents.jsonl` row for each `SubagentStart` and each `SubagentStop` that names an agent type, with `event`, the session and agent ids, `cwd`, `transcriptPath`, and `durationMs`. A Stop with no payload `durationMs` SHALL take it from the Start. A Stop SHALL add `model`, `tokens`, `byModel`, `unpricedModels`, `costUsd` from `<parent transcript stem>/subagents/agent-<agentId>.jsonl`, `null` if missing, unreadable, not a regular file, or without usage.

#### Scenario: Read-only reviewer finishes
- **WHEN** a `SubagentStop` arrives and the agent's transcript has usage
- **THEN** the row carries a numeric `costUsd`

#### Scenario: Agent transcript not flushed
- **WHEN** a `SubagentStop` arrives and the agent's transcript does not exist
- **THEN** the row is written with `costUsd` `null`, not `0`

#### Scenario: Oversized agent transcript
- **WHEN** a `SubagentStop` arrives and the agent's transcript is over 256 MiB
- **THEN** the row's cost covers the whole lines in the first 256 MiB and the row carries `transcriptPartial` `true`

#### Scenario: Harness side agent
- **WHEN** a `SubagentStop` arrives with an empty or absent agent type
- **THEN** no row is written

#### Scenario: Duration from the Start
- **WHEN** a typed `SubagentStart` and later its `SubagentStop` arrive and the Stop carries no `duration_ms`
- **THEN** the Stop row's `durationMs` is the milliseconds between them and the Start marker is removed

#### Scenario: Unrelated event
- **WHEN** `log-subagent` receives a `SessionEnd` payload
- **THEN** it writes nothing

### Requirement: Skill invocations without raw arguments
`log-skill` SHALL append a `skills.jsonl` row for each PostToolUse `Skill` call and each `UserPromptSubmit` prompt starting with `/name` or `/plugin:name` (excluding built-in slash commands), marking slash rows `source: "slash"`. Rows carry `event` `skill`, `sessionId`, `repo`, `skill`, `argsHash`, `agentId`, and `agentType`. Raw arguments MUST NOT be written; `argsHash` is 16 hex digits or `null`. Other events write nothing.

#### Scenario: Skill with arguments
- **WHEN** a `Skill` call for `cadence:capture` carries args `secret idea`
- **THEN** the row's `argsHash` is 16 hex digits and the text `secret idea` appears nowhere in `skills.jsonl`

#### Scenario: Skill without arguments
- **WHEN** a `Skill` call carries no args
- **THEN** the row's `argsHash` is `null`

#### Scenario: Slash-command skill with arguments
- **WHEN** a `UserPromptSubmit` prompt is `/cadence:attune plan secret-feature`
- **THEN** `log-skill` appends a row with `skill` `cadence:attune`, `source` `slash`, a 16-hex-digit `argsHash`, and `secret-feature` appears nowhere in `skills.jsonl`

#### Scenario: Built-in slash command or file path is ignored
- **WHEN** a `UserPromptSubmit` prompt is `/compact` or `/Users/cameron/file.md`
- **THEN** `log-skill` writes nothing to `skills.jsonl`

### Requirement: Commit detection and snapshot
`snapshot` SHALL, on a PreToolUse Bash command that runs `git commit` (or `git -C <dir> commit`, but not `git commit-tree`), write HEAD's SHA to `state/<session_id>.before`. `log-commit` SHALL, after such a command, read and delete that marker and append a `commits.jsonl` row only when HEAD moved. Only the process that deletes the marker SHALL write the row. Both MUST no-op when the session id is empty or holds anything but ASCII letters, digits, `-`, and `_`.

#### Scenario: Nothing to commit
- **WHEN** `git commit` runs and HEAD does not move
- **THEN** no row is written and the `.before` marker is removed

#### Scenario: Ordinary command is ignored
- **WHEN** the Bash command is `git status`
- **THEN** neither logger writes anything

#### Scenario: Path-like session id
- **WHEN** the session id is `../../etc/passwd`
- **THEN** no marker or row is written

#### Scenario: Two entries match one command
- **WHEN** two `log-commit` processes run for the same commit
- **THEN** one row is written

### Requirement: Commit repo follows a leading cd
When a commit's unconditional leading `cd` chain, its `git -C <dir>`, or both land in a repo inside the session's tree, `snapshot` SHALL read HEAD there; with neither, in its `cwd`. The `.before` marker's second line SHALL name that directory, and `log-commit` SHALL read HEAD, `branch` and `repo` from it.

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
- **THEN** `snapshot` reads HEAD from its own `cwd` and marks the marker `unresolved`

#### Scenario: git -C into a nested repo
- **WHEN** `git -C inner commit -m two` runs from repo `R` and the commit lands in `R/inner`
- **THEN** one row is written with `inner`'s before and after HEADs and `repo` `inner`

## ADDED Requirements

### Requirement: A commit whose repo cannot be named writes no cross-repo row
When a commit's `cd` or `git -C` is conditional or leaves the session's tree, `snapshot` SHALL read HEAD in its own `cwd`, MUST NOT run git in the named repo, and SHALL add a third marker line `unresolved`. `log-commit` SHALL then read from its own `cwd`, and SHALL write no row and leave the commit state alone when that is in another repo than the marker's directory. Linked worktrees of one repo count as the same repo.

#### Scenario: A persisted cd outside the session's tree
- **WHEN** the command `cd`s into a repo outside the session's tree and the PostToolUse `cwd` is that repo, whether or not a commit landed
- **THEN** no row is written, and the session's next row prices usage since its previous row

#### Scenario: git -C outside the session's tree
- **WHEN** `git -C ../other commit -m two` names a repo outside the session's tree
- **THEN** `snapshot` does not run git in `other` and no row is written

### Requirement: A removed commit directory writes no row
`log-commit` MUST NOT run git when the directory it would read no longer exists, and SHALL then write no row and leave the commit state alone.

#### Scenario: Worktree removed after the commit
- **WHEN** `git -C wt commit -m x && git worktree remove wt` commits and removes `wt`
- **THEN** no row is written

### Requirement: A commits flatline says script commits are not logged
A flatline nudge that names `commits.jsonl` SHALL say that commits made by a script are not logged, so a quiet `commits.jsonl` can be normal. A flatline that does not name it MUST NOT say so.

#### Scenario: Commits only from scripts
- **WHEN** `sessions.jsonl` was written today and `commits.jsonl` 10 days ago because every commit since ran inside a script
- **THEN** the nudge names `commits.jsonl (10d)` and says commits made by a script are not logged

### Requirement: The session row is the authoritative cost
A session's `sessions.jsonl` row SHALL be its authoritative cost, and its `commits.jsonl` rows a best-effort split of it. A resumed session writes a row per SessionEnd, each covering the whole transcript, so a reader SHALL take the latest and never the sum.

#### Scenario: Resumed session
- **WHEN** a session ends, is resumed, and ends again
- **THEN** its cost is the second row's, which includes the first's

### Requirement: Commit rows bill a message once
For a session counted from its SessionStart, `log-commit` SHALL remember the ids of the messages its rows billed. A later line of one MUST add no tokens to a later row, MUST still count as scanned, and MAY be `lastMessageId`. Usage that grew after its message was billed MAY be missing from the commit rows.

#### Scenario: Message lines on both sides of a commit
- **WHEN** a transcript holds messages `m1 m2`, a commit, `m1` again and `m3`, and a second commit, all with equal usage
- **THEN** the second row bills only `m3`, and the two rows add up to the session row

#### Scenario: Only repeated lines since the last commit
- **WHEN** every line after a commit belongs to messages already billed, and another commit lands
- **THEN** its row is written with zero tokens
