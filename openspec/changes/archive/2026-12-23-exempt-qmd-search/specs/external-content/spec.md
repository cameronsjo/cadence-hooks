## MODIFIED Requirements

### Requirement: Local MCP tools skip the identity tier
The identity tier MUST NOT run on a call to a local tool: `c3` `compact`, `model` or `rename`, `easel` `chart`, `herdr-bridge` `panes` or `read`, `qmd` `query`, `get`, `multi_get`, `metadata` or `status`, or a `rea` tool on the binary's list of rea tools that neither launch a process, reach the network, nor write files. Server and tool are the text after `mcp__` split at the next `__`, matched exactly. Every other call SHALL get the identity tier, and every call SHALL get the credential tier.

#### Scenario: Local tool call
- **WHEN** an `mcp__herdr-bridge__read` call carries an identity term
- **THEN** the hook exits 0

#### Scenario: Prompt typed into another agent
- **WHEN** an `mcp__herdr-bridge__send` call carries an identity term
- **THEN** the hook exits 2

#### Scenario: Server that only resembles a listed one
- **WHEN** an `mcp__c3x__post` call carries an identity term
- **THEN** the hook exits 2

#### Scenario: rea tool that reaches a process or the network
- **WHEN** an `mcp__rea__gdb_console` call carries an identity term
- **THEN** the hook exits 2

#### Scenario: Tool name holding another separator
- **WHEN** an `mcp__rea__cloud__post` call carries an identity term
- **THEN** the hook exits 2

#### Scenario: Search of local notes
- **WHEN** an `mcp__qmd__query` call carries an identity term
- **THEN** the hook exits 0, and exits 2 when it carries a token
