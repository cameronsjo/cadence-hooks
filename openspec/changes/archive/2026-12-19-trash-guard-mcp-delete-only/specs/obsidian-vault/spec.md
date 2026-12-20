## MODIFIED Requirements

### Requirement: Empty writes and harness deletes
`trash-guard` SHALL block a Write whose content is empty or only Unicode whitespace when the target, read lexically or through a symlinked parent, is an existing vault file. A Write with real content, or to a file that does not exist yet, MUST be allowed. It SHALL block an `mcp__` tool whose name contains `delete` or `remove` when it names a vault path. An `mcp__` `move` or `rename` tool, which the matcher also reaches, and another tool's `operation: "delete"` MUST be allowed.

#### Scenario: Empty Write over a note
- **WHEN** a Write of `""` targets an existing `/vault/note.md`
- **THEN** the hook exits 2

#### Scenario: MCP delete of a note
- **WHEN** an `mcp__obsidian__delete_note` call names `/vault/note.md`
- **THEN** the hook exits 2

#### Scenario: MCP rename into the trash
- **WHEN** an `mcp__obsidian__move_note` call moves `/vault/note.md` to `/vault/.trash/note.md`
- **THEN** the hook exits 0

#### Scenario: Patch delete is not trash-guard's
- **WHEN** an `apply_patch` `*** Delete File: /vault/note.md` reaches the hook (no trash-guard matcher fires on `apply_patch`)
- **THEN** the hook exits 0

#### Scenario: Patch rename into the trash
- **WHEN** an `apply_patch` moves `/vault/note.md` to `/vault/.trash/note.md`
- **THEN** the hook exits 0
