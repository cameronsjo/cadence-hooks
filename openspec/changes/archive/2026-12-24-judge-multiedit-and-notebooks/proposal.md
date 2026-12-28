## Why

`prevent-secret-writes` allowed every MultiEdit and NotebookEdit call, and `redact-external-content` could not read a NotebookEdit call. A secret or a work-identifiable term written with either tool was not checked (cameronsjo/cadence-hooks#1796).

## What Changes

- `prevent-secret-writes` judges a MultiEdit like an Edit, and a NotebookEdit by its notebook path and the lines it adds to the cell.
- `redact-external-content` scans the cell source a NotebookEdit writes, and counts it against the text the cell already holds on disk. MultiEdit was already read.
- A deleted cell's `new_source` is not scanned, because it is not written.
- A `notebook_path` or `new_source` of the wrong type counts as an unreadable field, like the Write and Edit fields.

## Capabilities

### Modified Capabilities
- `secret-writes`: the tools the guard judges.
- `external-content`: the tools whose file writes the identity tier scans.

## Impact

`crates/core/src/lib.rs`, `crates/cadence/src/prevent_secret_writes.rs`, `crates/cadence/src/redact_external_content.rs`. The hooks run on these tools only once the plugin's `Write|Edit` matcher in cameronsjo/cadence names them.
