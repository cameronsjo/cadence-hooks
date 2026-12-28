## MODIFIED Requirements

### Requirement: Worker stop check gives way
`session stop-check` SHALL let the worker stop, with a `systemMessage`, on the third failure in a row for one session and worktree, when the check exits 69 (a tool it needs is missing), and when the check is still running at the hook's own deadline of 540 seconds. It MUST report the last two results as unknown. A stop with `stop_hook_active` false starts a new count. Any failure of the hook itself, an unusable state file included, MUST exit 0 with a `systemMessage`.

#### Scenario: Third failure
- **WHEN** the check fails on a third stop in a row
- **THEN** the hook exits 0, says the check is still red, and the record file gains one line

#### Scenario: Missing tool
- **WHEN** the check exits 69
- **THEN** the record file gains one `unavailable` line, the retry count does not grow, and the hook exits 0 saying the result is unknown

#### Scenario: Deadline
- **WHEN** the check has not finished at the deadline
- **THEN** the record file gains one line, and the hook exits 0 saying the result is unknown

#### Scenario: State cannot be written
- **WHEN** the retry count cannot be written
- **THEN** the hook exits 0 with a `systemMessage` naming the path
