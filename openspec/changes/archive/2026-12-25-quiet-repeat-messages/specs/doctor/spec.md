## ADDED Requirements

### Requirement: Acknowledged switches are listed
In default mode without `--root`, `doctor` SHALL print one line per folder the acknowledged-switches file acknowledges (text report only). It SHALL warn when the file is refused, with the reason, and for each stale entry: a folder that cannot be found, a path that is not a folder or resolves elsewhere, or a folder whose own `.claude/settings.local.json` and `.claude/settings.json` no longer set `CADENCE_ALLOW_MAIN`. A missing file yields nothing.

#### Scenario: Stale entry
- **WHEN** the file lists `/p/notes` and its settings no longer set `CADENCE_ALLOW_MAIN`
- **THEN** `doctor` lists the entry, warns that it is stale, and exits 1

#### Scenario: Refused file
- **WHEN** the file is writable by its group
- **THEN** `doctor` lists no entry and warns that the file acknowledges nothing because its group or others can write to it
