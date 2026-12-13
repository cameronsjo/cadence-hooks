## ADDED Requirements

### Requirement: Transcript reads are bounded and refuse non-regular files
The metrics loggers SHALL open a transcript only when its path resolves to a regular file, and SHALL treat a FIFO, device, directory, or symlink to one as absent without blocking. One scan SHALL read at most 512 MiB (`log-subagent`: 256 MiB). Past the cap, the scan SHALL stop at the last whole line inside it, and the row MUST carry `transcriptPartial` `true`; a row read whole MUST NOT carry it.

#### Scenario: Transcript path is a named pipe
- **WHEN** a `SessionEnd` payload's `transcript_path` names a FIFO with no writer
- **THEN** `log-session` returns promptly and writes no `sessions.jsonl` row

#### Scenario: Subagent child is a directory
- **WHEN** a ship anchor runs and `<parent stem>/subagents/agent-x.jsonl` is a directory
- **THEN** `log-polish-nudge` skips it and the row's `polished` reflects the other transcripts

#### Scenario: Transcript past the cap
- **WHEN** a session's transcript is larger than 512 MiB
- **THEN** its `sessions.jsonl` row prices the whole lines in the first 512 MiB and carries `transcriptPartial` `true`

#### Scenario: Commit marker past the cap
- **WHEN** `log-commit` has no usable offset hint and the previous commit's marker message sits more than 512 MiB into the transcript
- **THEN** it scans the last 512 MiB: with the marker there, the row prices the range after it in full; with no marker there, the row prices that window and carries `transcriptPartial` `true`

#### Scenario: Normal transcript
- **WHEN** a session's transcript is under the cap
- **THEN** its row is the same as before and has no `transcriptPartial` key

## MODIFIED Requirements

### Requirement: Subagent lifecycle
`log-subagent` SHALL append a `subagents.jsonl` row for each `SubagentStart` and each `SubagentStop` that names an agent type, with `event`, the session, agent, and parent ids, `cwd`, `transcriptPath`, and `durationMs`. A Stop with no payload `durationMs` SHALL take it from the Start. A Stop SHALL add `model`, `tokens`, `byModel`, `unpricedModels`, `costUsd` from `<parent transcript stem>/subagents/agent-<agentId>.jsonl`, `null` if missing, unreadable, not a regular file, or without usage.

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
