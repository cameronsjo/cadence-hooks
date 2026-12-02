## ADDED Requirements

### Requirement: Sessions record what they produced
A `sessions.jsonl` row SHALL carry `outcomes`, an object of counts read from the transcript `log-session` already scanned: `pushes`, `prsOpened`, `prsMerged`, `issuesFiled` and `filesWritten`. The row MUST NOT name any path, repo or title.

#### Scenario: A session that shipped
- **WHEN** a session's transcript has a `git push` call, a `gh pr create` call and two `Edit` calls on one file
- **THEN** its row has `outcomes` with `pushes` 1, `prsOpened` 1 and `filesWritten` 1

#### Scenario: A read-only session
- **WHEN** a session's transcript has only `Read` and `git status` calls
- **THEN** every count in its row's `outcomes` is 0

### Requirement: Outcome counts are tool calls that tried the action
`pushes` SHALL count Bash calls that run `git push`; `prsOpened`, `prsMerged` and `issuesFiled` SHALL count `gh pr create`, `gh pr merge` and `gh issue create` Bash calls plus MCP `create_pull_request`, `merge_pull_request` and `create_issue` calls. `filesWritten` SHALL count distinct paths given to `Write`, `Edit`, `MultiEdit` or `NotebookEdit`. Each kind MUST count once per call and each call id once.

#### Scenario: Two pushes in one call
- **WHEN** one Bash call runs `git push && git push origin feat`
- **THEN** `pushes` counts 1 for that call

#### Scenario: A repeated call id
- **WHEN** a resumed transcript holds the same `tool_use` id twice
- **THEN** that call counts once
