## ADDED Requirements

### Requirement: Guard fires get an outcome
After a hook writes a `denials.jsonl` row for a payload with a session id, a tool name and a `tool_use_id`, the next PreToolUse call of the same session and agent that any hook sees SHALL append one row to `guard-outcomes.jsonl`. Its `denialTs`, `hook`, `event`, `decision`, `rule`, `tool`, `sessionId` and `agentId` MUST equal the denial row's. The row SHALL also carry `outcome`, `nextTool` and `afterMs`.

#### Scenario: Nudge followed by another command
- **WHEN** `git-safety` nudges on `git commit --amend` and the session's next call is `git log`
- **THEN** `guard-outcomes.jsonl` gains one row with `"decision":"nudge"`, `"outcome":"changed"` and `"nextTool":"Bash"`

#### Scenario: Several hooks see the next call
- **WHEN** 16 hooks run at once on the next call
- **THEN** one row is written for the fire

#### Scenario: Nudge kept out of the denial log
- **WHEN** `CADENCE_LOG_NUDGES=0` is set and a hook nudges
- **THEN** no `guard-outcomes.jsonl` row is written for it

### Requirement: Outcome values
`outcome` MUST be `none` when the next call came more than 30 minutes after the fire, else `different-tool` for another tool, `retried-same` for the same command (or the same input, for a tool without one), and `changed` otherwise.

#### Scenario: Same command, other description
- **WHEN** a nudged Bash command is sent again with a different `description`
- **THEN** the outcome is `retried-same`

### Requirement: Only a later call settles a fire
Another hook of the call that fired, a call the transcript shows was sent in the same assistant message, and a call from another agent MUST NOT settle a fire. When the transcript shows the fired call but not the new one, the new call SHALL settle the fire only if the fired call's result is there too. When it does not show the fired call, the new call SHALL settle it.

#### Scenario: Parallel calls
- **WHEN** one message sends two Bash calls, the first is nudged, and the next message sends a third
- **THEN** the third call settles the nudge

### Requirement: Fires left over are closed
At SessionEnd `log-session` SHALL append a row with `outcome` `none` and null `afterMs` and `nextTool` for each fire still waiting, then remove the session's markers. With `CLAUDE_CODE_REMOTE=true`, where `log-session` does nothing, no such row is written. `metrics rotate` SHALL remove the markers of a session untouched for 7 days and write no row for them.

#### Scenario: The session ends after a block
- **WHEN** `git-safety` blocks `git reset --hard` and the session ends with no further call
- **THEN** one row has `"decision":"deny"` and `"outcome":"none"`, and the session's marker directory is gone

### Requirement: Outcomes carry no content
A `guard-outcomes.jsonl` row MUST NOT hold a command, path, content, tool call id or any digest of them. The pending digest MUST stay in local state and be removed when the fire is settled.

#### Scenario: A nudged command
- **WHEN** a nudge on `git commit --amend` is settled
- **THEN** the row does not contain `commit` or a digest of the command

## MODIFIED Requirements

### Requirement: Stale per-session state is swept
`metrics rotate` SHALL remove `state/subagents/<session>/`, `state/bypass/<session>/`, `state/commits/<session>/` and `state/outcomes/<session>/` when the newest entry inside is older than 7 days. It MUST only remove real directories whose name passes the session-id check, under parents that are real directories, and MUST NOT follow a symlink.

#### Scenario: A session that never ended
- **WHEN** `state/subagents/<id>/` was last written 8 days ago and `state/subagents/<other>/` 6 days ago
- **THEN** the first is removed and the second stays

#### Scenario: Symlinked state
- **WHEN** `state/bypass/<id>` or `state/commits` is a symlink to a directory with old entries
- **THEN** nothing the symlink points at is removed
