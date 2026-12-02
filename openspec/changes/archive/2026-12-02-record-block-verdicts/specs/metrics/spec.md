## ADDED Requirements

### Requirement: Blocks get a verdict
After a hook blocks or asks in a session, its next allowed or nudged run in that session SHALL append one row to `block-verdicts.jsonl` with `hook`, `verdict`, `sessionId` and `afterMs`. The verdict MUST be `changed` when the tool input differs from the blocked one, `false-alarm` when it is the same and a bypass was ridden, and `unclear` when it is the same with no bypass. A repeat block MUST NOT write a row.

#### Scenario: The session reworks a blocked call
- **WHEN** `prevent-secret-writes` blocks an edit to `.env` and the session's next call to it edits another file
- **THEN** `block-verdicts.jsonl` gains one row with verdict `changed`

### Requirement: Verdicts carry no content
A verdict row MUST NOT hold the command, path, content or any digest of them. The pending digest MUST stay in local state and be removed when its verdict is written or the session ends.

#### Scenario: A blocked secret path
- **WHEN** a block on `.env` is settled
- **THEN** neither the verdict row nor any ledger names `.env`, and the pending marker is gone
