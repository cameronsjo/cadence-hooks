## ADDED Requirements

### Requirement: MCP writes to the term source block
An `mcp__*` call whose tool name carries a file-changing word (`write`, `edit`, `move`, `delete` and similar) MUST block (exit 2), whatever the tier's state, when a top-level path key or `paths` entry is the term source, absolute or as `~/.config/cadence/redaction.toml`. A copy blocks only as its destination, and an editor tool is judged by its `command`. A tool name led by a read word (`get`, `view`, `list`, `read`, `preview`), a dry run or a relative path MUST NOT block on this check.

#### Scenario: MCP write weakens the tier
- **WHEN** an `mcp__filesystem__write_file` call's `path` is the term source and its `content` is `mode = "warn"`
- **THEN** the hook exits 2 and the message names the operator's own terminal

#### Scenario: MCP move takes the term source away
- **WHEN** an `mcp__filesystem__move_file` call's `source` is the term source
- **THEN** the hook exits 2

#### Scenario: MCP rename onto the term source
- **WHEN** an `mcp__fs__rename_file` call's `new_path` is the term source
- **THEN** the hook exits 2

#### Scenario: Read tool with a write word in its name
- **WHEN** an `mcp__fs__get_last_update` call's `path` is the term source
- **THEN** this check does not block it

#### Scenario: MCP read of the term source
- **WHEN** an `mcp__filesystem__read_text_file` call's `path` is the term source
- **THEN** this check does not block it

#### Scenario: Same path inside a remote repo
- **WHEN** an `mcp__github__create_or_update_file` call's `path` is `.config/cadence/redaction.toml`
- **THEN** this check does not block it

#### Scenario: Editor tool viewing the term source
- **WHEN** an `mcp__ed__str_replace_based_edit_tool` call's `command` is `view` and its `path` is the term source
- **THEN** this check does not block it, while the same call with `command` `str_replace` exits 2
