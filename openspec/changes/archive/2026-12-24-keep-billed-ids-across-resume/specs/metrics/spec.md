## ADDED Requirements

### Requirement: Billed message ids outlive SessionEnd
At `SessionEnd`, `log-session` SHALL keep the ids of the messages the session's commit rows billed and remove the rest of `state/commits/<session>/`, so a resumed session does not bill them again. The stale-state sweep removes them. Remembering them MUST NOT create a commit counter.

#### Scenario: Message repeated after a resume
- **WHEN** a session bills `m1 m2` to a commit, ends, resumes, adds `m1` again and `m3`, and commits
- **THEN** the second row bills only `m3`, and the rows add up to the session's latest row

## MODIFIED Requirements

### Requirement: Commit rows bill a message once
`log-commit` SHALL remember the ids of the messages a session's rows billed. A later line of one MUST add no tokens to a later row, MUST still count as scanned, and MAY be `lastMessageId`. Usage that grew after its message was billed MAY be missing from the commit rows.

#### Scenario: Message lines on both sides of a commit
- **WHEN** a transcript holds messages `m1 m2`, a commit, `m1` again and `m3`, and a second commit, all with equal usage
- **THEN** the second row bills only `m3`, and the two rows add up to the session row

#### Scenario: Only repeated lines since the last commit
- **WHEN** every line after a commit belongs to messages already billed, and another commit lands
- **THEN** its row is written with zero tokens
