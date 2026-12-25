## ADDED Requirements

### Requirement: Acknowledged switches are listed
In default mode without `--root`, `doctor` SHALL print one line per folder the acknowledged-switches file acknowledges (text report only). It SHALL warn when the file is refused, with the reason, and for each stale entry: a path that is missing, not a folder, or resolves elsewhere. It SHALL also warn when the folder's own settings do not set `CADENCE_ALLOW_MAIN`, but MUST NOT call that entry stale: user settings or the shell can set it. A missing file yields nothing.

#### Scenario: Stale entry
- **WHEN** the file lists `/p/notes` and that folder does not exist
- **THEN** `doctor` lists the entry, warns that it is stale, and exits 1

#### Scenario: Switch not set by the folder
- **WHEN** the file lists `/p/notes` and that folder's settings do not set `CADENCE_ALLOW_MAIN`
- **THEN** `doctor` warns that this folder's settings do not set it, and says to remove the line only if nothing else does

#### Scenario: Refused file
- **WHEN** the file is writable by its group
- **THEN** `doctor` lists no entry and warns that the file acknowledges nothing because its group or others can write to it
