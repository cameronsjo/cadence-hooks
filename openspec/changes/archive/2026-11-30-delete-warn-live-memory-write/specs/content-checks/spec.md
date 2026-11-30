## REMOVED Requirements

### Requirement: Direct writes to live auto-memory
**Reason**: The hook was never wired: cameronsjo/cadence-hooks#618 closed as shipped, but no plugin hooks.json calls it, so it has not run in any session.
**Migration**: None. Direct writes to live auto-memory get no nudge, as today.

## MODIFIED Requirements

### Requirement: Advisory nudges can be silenced per repo
`warn-instruction-narrative` and `warn-plugin-root-cruft` SHALL honor the `nudges` map of `.claude/cadence.json`: `{"<hook>": {"suppress": true}}` silences every call, and a glob list silences calls whose file path matches. The other hooks in this capability MUST NOT be silenced by that map, and a malformed entry MUST yield no suppression.

#### Scenario: Suppressed narrative nudge
- **WHEN** `.claude/cadence.json` sets `"nudges": {"warn-instruction-narrative": {"suppress": true}}` and a CLAUDE.md edit would nudge
- **THEN** the hook exits 0 with no output

#### Scenario: Blocking check is not suppressible
- **WHEN** the map names `orphaned-todos` and a Write adds an unreferenced marker to `src/main.rs`
- **THEN** the hook still exits 2
