## ADDED Requirements

### Requirement: Approval payload drift is named
When an `ExitPlanMode` approval payload without an `agent_id` drifted from the shape `session persist-plan-approval` reads (a mistyped `tool_input` or `tool_response` field, a missing or non-object `tool_response`, no readable `isAgent`, or no plan source at all), the hook SHALL persist from the fields that read and SHALL nudge naming each drifted field and whether the plan was persisted. The nudge MUST carry field names only, never payload values.

#### Scenario: Drifted response field
- **WHEN** a top-level approval's `tool_response` carries `isAgent: false` and a plan, and its `filePath` is a JSON object
- **THEN** the plan file is written and the nudge names `tool_response.filePath` and says the plan was persisted from the fields that did read

#### Scenario: Unreadable isAgent
- **WHEN** an approval's `tool_response.isAgent` is absent or not a bool, and the payload has no `agent_id`
- **THEN** no plan file is written and the hook exits 0 with a nudge naming `tool_response.isAgent`, saying the approval could not be attributed, and asking to confirm with the operator before saving it

#### Scenario: Hand save in a repo the operator does not own
- **WHEN** a top-level approval with no plan source arrives in a repo whose remote owner is not in `CADENCE_ALLOWED_OWNERS`
- **THEN** the nudge names the user-scoped plans dir, not the repo, and no directory is created

#### Scenario: Drift in an opted-out repo
- **WHEN** a drifted approval that persists nothing arrives in a repo whose settings set `CADENCE_NO_PERSIST_PLAN`
- **THEN** the hook exits 0 with no output and creates no directory

## MODIFIED Requirements

### Requirement: Persist opt-out, ledger, and fail-open
A non-empty `CADENCE_NO_PERSIST_PLAN`, in the process environment or a repo's `.claude/settings.json` or `.claude/settings.local.json` `env` block, SHALL disable the persist only, not the plan guards or start-time plan lines. Each persist SHALL append a row to `<metrics_dir>/plan-links.jsonl` with session ids, `machine`, `plan_path`, and `body_sha256`. The hook MUST NOT block; any failure SHALL allow, except that a skip caused by payload drift SHALL nudge.

#### Scenario: Repo opts out
- **WHEN** a repo's `.claude/settings.json` sets `CADENCE_NO_PERSIST_PLAN` to `1` and a plan is approved there
- **THEN** no plan file and no ledger row are written and the hook exits 0

#### Scenario: Approval with no plan text
- **WHEN** a top-level `ExitPlanMode` PostToolUse payload carries no plan text and no `planFilePath`
- **THEN** the hook exits 0 with a nudge naming `plan` and saying the plan was NOT persisted

#### Scenario: Plan-store file that will not read
- **WHEN** a top-level approval carries no inline plan and its `planFilePath` names a file outside the plan store
- **THEN** the hook exits 0 with no output
