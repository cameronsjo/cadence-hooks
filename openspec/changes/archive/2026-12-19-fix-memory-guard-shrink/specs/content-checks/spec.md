## MODIFIED Requirements

### Requirement: Auto-memory line limits
`cadence memory-guard` SHALL judge only files under `<config dir>/projects/<slug>/memory/` (honoring `CLAUDE_CONFIG_DIR`) or a `.claude/projects/<slug>/memory/` tree, `..` resolved, counting lines of the resulting document. A `MEMORY.md` grown past 200 lines MUST block with `MEMORY.md is <n> lines (limit: 200)`; 180 to 200 lines MUST nudge; any other memory file over 300 lines MUST nudge. A `memory/` not directly under a slug MUST be allowed, and so must a call with nothing readable.

#### Scenario: Edit pushes MEMORY.md past the limit
- **WHEN** an Edit to `~/.claude/projects/foo/memory/MEMORY.md` would leave 250 lines
- **THEN** the hook exits 2 and stderr reads `MEMORY.md is 250 lines (limit: 200)`

#### Scenario: Exactly 200 lines
- **WHEN** a Write leaves `MEMORY.md` at 200 lines
- **THEN** the hook exits 0 with a nudge

#### Scenario: Project docs memory directory
- **WHEN** a 500-line Write targets `/project/docs/memory/MEMORY.md`
- **THEN** the hook exits 0 with no output

## ADDED Requirements

### Requirement: An over-limit MEMORY.md can shrink or move
`cadence memory-guard` SHALL block an over-limit `MEMORY.md` result only when it is longer than the current file. A result no longer than the current file MUST nudge instead. A call with no new text to measure (an MCP move, rename or delete) MUST be allowed.

#### Scenario: Edit shrinks an over-limit MEMORY.md
- **WHEN** `MEMORY.md` is 250 lines and an Edit removes 10 of them
- **THEN** the hook exits 0 with a nudge naming 240 lines

#### Scenario: Moving an over-limit MEMORY.md
- **WHEN** `MEMORY.md` is 250 lines and `mcp__fs__move_file` names it as `path`
- **THEN** the hook exits 0
