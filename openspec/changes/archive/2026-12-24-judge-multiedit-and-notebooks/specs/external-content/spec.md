## ADDED Requirements

### Requirement: Identity scan of MultiEdit and NotebookEdit
`redact-external-content` SHALL scan a MultiEdit and a NotebookEdit as it scans an Edit. Each MultiEdit edit counts against its own `old_string`. A NotebookEdit that replaces a cell counts against that cell's source on disk, found by its `id` or by its `cell-<index>` position; when the cell cannot be read, all of the new source counts as introduced. The `new_source` of a `delete` MUST NOT be scanned.

#### Scenario: A term in a new cell
- **WHEN** a NotebookEdit inserts a cell holding an identity term into a notebook inside a repo
- **THEN** the hook exits 2

#### Scenario: A term the cell already holds
- **WHEN** a NotebookEdit replaces a cell that holds an identity term once with source that holds it once
- **THEN** the hook exits 0
