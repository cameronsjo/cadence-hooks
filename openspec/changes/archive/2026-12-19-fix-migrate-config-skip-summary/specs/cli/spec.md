## MODIFIED Requirements

### Requirement: Migrate-config command surface
`cadence-hooks migrate-config` SHALL resolve the git root from the current directory and exit 1 with `not inside a git repository` when there is none. It SHALL print a line per section written and per legacy file renamed, a `skipped` line for a section needing attention, then a summary per "Migrate-config summary names skipped files", and SHALL exit 0. A rename failure after a successful write MUST still print what succeeded and exit 1.

#### Scenario: Outside a repository
- **WHEN** `cadence-hooks migrate-config` runs in a directory with no git root above it
- **THEN** it exits 1 and writes nothing

#### Scenario: One section migrated
- **WHEN** `.claude/redaction.json` exists and `.claude/cadence.json` holds only `{"version":1}`
- **THEN** it prints `wrote 'redaction' section`, renames the legacy file to `redaction.json.migrated`, keeps `version`, and exits 0

## ADDED Requirements

### Requirement: Migrate-config summary names skipped files
`migrate-config` MUST print `nothing to migrate` only when no legacy file exists. Otherwise its summary SHALL count sections written, files renamed, and legacy files skipped and left in place. An unreadable or invalid legacy file MUST make it exit 1; a section already present in `cadence.json` alone MUST NOT.

#### Scenario: Legacy files skipped
- **WHEN** `.claude/cadence.json` already has a `terminology` section beside `.claude/terminology.json`, and `.claude/redaction.json` is not valid JSON
- **THEN** it prints a `skipped` line for each, a summary counting `2 legacy file(s) skipped and left in place` and no `nothing to migrate`, and exits 1

#### Scenario: No legacy file
- **WHEN** `.claude/` holds neither legacy file
- **THEN** it prints `nothing to migrate` and exits 0
