## MODIFIED Requirements

### Requirement: Persist a same-session approval
On PostToolUse for `ExitPlanMode`, `session persist-plan-approval` SHALL write the plan to `<plans_dir>/<local-date>-<slug>.md`, the slug taken from its first heading. The text SHALL come from the tool response, else the tool input, else the `planFilePath` plan-store file, with harness-appended trailing paragraphs stripped. Only a top-level approval (response says not an agent, no `agent_id`) MUST persist.

#### Scenario: Top-level approval in a repo
- **WHEN** a top-level session approves a plan headed `# Add retry budget` on 2026-10-20 in a repo whose remotes all fall under `CADENCE_ALLOWED_OWNERS`
- **THEN** `docs/plans/2026-10-20-add-retry-budget.md` is created and the hook exits 0 with a nudge beginning `Approved plan persisted to`

#### Scenario: Subagent approval
- **WHEN** the `ExitPlanMode` payload carries an `agent_id`
- **THEN** no plan file is written and the hook exits 0 with no output

#### Scenario: Heading with no ASCII letters or digits
- **WHEN** a plan is headed `# 計画の第一版`
- **THEN** it is written to `<local-date>-approved-plan-<8 hex digits>.md`, the digits taken from the heading's SHA-256, so plans with other such headings get other names

### Requirement: Idempotent writes that never overwrite
The persist MUST NOT overwrite a file. When the target name holds a different plan it SHALL try `-2` through `-9`, then the session's short id; when all are taken or a write fails it SHALL nudge that the plan was NOT persisted. A re-fire of a body this session already persisted MUST write no copy. When the earlier copy is known only from the `plan-links.jsonl` ledger (moved, deleted, or under another date), it SHALL nudge that it was already persisted and whether that copy is still there.

#### Scenario: Same approval fires twice
- **WHEN** the same session's identical approval fires a second time and the first copy is still at its name
- **THEN** no second file is written and the nudge names that existing file

#### Scenario: Earlier copy deleted
- **WHEN** this session's persisted copy was deleted and the same approval fires again
- **THEN** no file is written and the nudge says `This session already persisted this plan` and that it is no longer there

#### Scenario: Different plan, same slug and date
- **WHEN** `2026-10-20-add-retry-budget.md` already holds a different plan
- **THEN** the new plan is written to `2026-10-20-add-retry-budget-2.md`

#### Scenario: Every name is taken
- **WHEN** the base name, `-2` through `-9` and the short-id name all hold other plans
- **THEN** no file is written and the hook exits 0 with a nudge saying the plan was NOT persisted
