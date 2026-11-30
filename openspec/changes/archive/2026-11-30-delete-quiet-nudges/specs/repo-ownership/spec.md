## REMOVED Requirements

### Requirement: Going-public term scan
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

### Requirement: Going-public relief
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

## MODIFIED Requirements

### Requirement: Protected ownership guards
`CADENCE_DISABLE` MUST NOT switch off `guard-gh-write` or `guard-gh-dangerous`: the name is reported as refused and the guard still runs. `CADENCE_BYPASS=1` SHALL switch them off. `guard-push-remote`, `guard-forge-write`, `inject-gh-write-context` and `guard-git-init` SHALL honour `CADENCE_DISABLE`. Every hook here SHALL run unchanged under `CLAUDE_CODE_REMOTE=true`.

#### Scenario: Disable refused
- **WHEN** `CADENCE_DISABLE=guard-gh-write` and the command writes to an unowned repo
- **THEN** the write still blocks

#### Scenario: Push nudge switched off
- **WHEN** `CADENCE_DISABLE=guard-push-remote` and `guardrails guard-push-remote` runs
- **THEN** it exits 0 without reading stdin
