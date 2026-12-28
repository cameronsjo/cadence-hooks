## Why

An agent `Write` or `Edit` to the redaction term source blocks (cameronsjo/cadence-hooks#1627), but an MCP file tool could still make the same change. The MCP scan looks only for listed terms in the call, so a write that sets `mode = "warn"`, drops a term, or moves or deletes the file passed (cameronsjo/cadence-hooks#1778, cameronsjo/cadence-hooks#1795).

## What Changes

- An `mcp__*` call whose tool name carries a write verb (`write`, `edit`, `move`, `delete` and similar), and whose top-level path key (or a top-level `paths` array) holds the term source as an absolute path or in its `~` form, blocks (exit 2) with the message the `Write`/`Edit` block already uses.
- A `copy` blocks only when the term source is its destination. A move or rename blocks for its source too.
- An editor tool that takes a `command` (`view`, `str_replace`, …) is judged by that command.
- A tool name led by `get`, `view`, `list`, `read` or `preview` is a read, whatever word follows.
- Reads, dry runs, a relative path (it belongs to the server's repo or sandbox) and any other call shape go on to the content scan as before.
- Moving or deleting the directory that holds the term source, and a batch call that nests its paths, are not recognised.
- Bash writes to the term source stay uncovered. That leg needs an owner decision and a line in cadence-ecosystem ADR-0046.

## Impact

- `crates/cadence/src/redact_external_content.rs`: `mcp_writes_term_source`, called first on the MCP surface.
- No wiring change: the hook already runs on every `mcp__*` call.
