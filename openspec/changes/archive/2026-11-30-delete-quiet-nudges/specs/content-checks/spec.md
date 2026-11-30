## REMOVED Requirements

### Requirement: Orphaned code markers
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

### Requirement: Orphaned-marker exemptions
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

### Requirement: Shell script line endings
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

### Requirement: Generic environment variable names
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

### Requirement: Markdown lint
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

### Requirement: Narrative in always-loaded instruction files
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

### Requirement: Narrative nudge escape and fail-open
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

### Requirement: Plugin-root docs and scripts
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

### Requirement: Runner-pool audit after a workflow edit
**Reason**: Near-silent. The 90-day work census (2026-07-23 to 2026-10-21) recorded few or no fires, and the wiring was removed in cameronsjo/cadence#2388.
**Migration**: None. Nothing replaces it.

### Requirement: Advisory nudges can be silenced per repo
**Reason**: Two of the three hooks it named are deleted, and its first scenario used one of them. "Live-memory nudge can be silenced per repo" replaces it for the hook that is left.
**Migration**: None. `warn-live-memory-write` keeps honoring the `nudges` map.

## ADDED Requirements

### Requirement: Live-memory nudge can be silenced per repo
`warn-live-memory-write` SHALL honor the `nudges` map of `.claude/cadence.json`: `{"<hook>": {"suppress": true}}` silences every call, and a glob list silences calls whose file path matches. The other hooks in this capability MUST NOT be silenced by that map, and a malformed entry MUST yield no suppression.

#### Scenario: Suppressed live-memory nudge
- **WHEN** `.claude/cadence.json` sets `"nudges": {"warn-live-memory-write": {"suppress": true}}` and a direct write to live auto-memory would nudge
- **THEN** the hook exits 0 with no output

#### Scenario: Blocking check is not suppressible
- **WHEN** the map names `memory-guard` and an Edit pushes `MEMORY.md` past its line limit
- **THEN** the hook still exits 2
