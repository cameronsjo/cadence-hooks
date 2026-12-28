## ADDED Requirements

### Requirement: MultiEdit and NotebookEdit are judged
`prevent-secret-writes` SHALL judge a MultiEdit as it judges an Edit, checking each edit's new text. It SHALL judge a NotebookEdit by its `notebook_path` and by the lines it adds to the cell it replaces, read from disk. For an insert, or when that cell cannot be read, every line counts as added. The `new_source` of a `delete` is not written, so it MUST NOT be scanned.

#### Scenario: A token in a later edit
- **WHEN** a MultiEdit of `notes.md` introduces a GitHub token in its second edit
- **THEN** the hook exits 2 and does not echo the value

#### Scenario: A token in a notebook cell
- **WHEN** a NotebookEdit writes a cell containing a GitHub token
- **THEN** the hook exits 2 and does not echo the value

#### Scenario: An ordinary cell
- **WHEN** a NotebookEdit writes a cell that reads a token from the environment
- **THEN** the hook allows

#### Scenario: A cell that already holds a token
- **WHEN** a NotebookEdit changes another line of a cell that already holds a GitHub token
- **THEN** the hook allows

### Requirement: Which notebook lines count as added
When it compares a cell with the source it replaces, `prevent-secret-writes` SHALL ignore indentation and count repeats, so another copy of a held line is added. When key text is added inside a PEM private-key block, the whole block SHALL count as added.

#### Scenario: A second copy of a held token
- **WHEN** a NotebookEdit repeats a line of the cell that holds a GitHub token
- **THEN** the hook exits 2

#### Scenario: A swapped private key
- **WHEN** a NotebookEdit replaces the body of a PEM private key in a cell and keeps its BEGIN line
- **THEN** the hook exits 2

## MODIFIED Requirements

### Requirement: Protected, remote-armed, and without an escape
`prevent-secret-writes` SHALL be a protected guard: naming it in `CADENCE_DISABLE` MUST NOT switch it off, and only `CADENCE_BYPASS=1` does. It SHALL run in remote (cloud) sessions, it has no per-hook escape variable, and it MUST allow when the payload carries no path, no command, or a tool other than Write, Edit, MultiEdit, NotebookEdit, or Bash.

#### Scenario: Disable refused
- **WHEN** `CADENCE_DISABLE=prevent-secret-writes` is set and the Write tool targets `.env`
- **THEN** the hook still blocks

#### Scenario: Unrelated tool
- **WHEN** the payload's tool is `WebFetch`
- **THEN** the hook allows
