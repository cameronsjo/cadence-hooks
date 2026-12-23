## ADDED Requirements

### Requirement: Only a Skill call's args is typed
`tool_input.args` SHALL be typed as a string only when `tool_name` is `Skill`. A non-string `args` on any other tool SHALL be dropped from the typed input before the schema drift check, SHALL NOT write a `schema_drift` row, and its value MUST NOT be logged. For an MCP call (`mcp__*`) the value SHALL stay in the raw `tool_input` snapshot that the external-posting content guards scan.

#### Scenario: Workflow args object
- **WHEN** a `Workflow` payload's `tool_input.args` is a JSON object
- **THEN** no `schema_drift` row is written, and the parsed input has no `args`

#### Scenario: Skill args object
- **WHEN** a `Skill` payload's `tool_input.args` is a JSON object
- **THEN** the `schema_drift` row has `toolName` `Skill` and `field` `args`, and does not contain the object's text

#### Scenario: MCP args object
- **WHEN** an `mcp__github__create_issue` payload's `tool_input.args` is a JSON object holding a string
- **THEN** no `schema_drift` row is written, the typed input has no `args`, and the raw MCP `tool_input` snapshot still holds the nested string
