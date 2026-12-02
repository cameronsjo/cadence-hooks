## Why

An agent `Write` or `Edit` to the redaction term source (`~/.config/cadence/redaction.toml`) was exempt from `redact-external-content`, so an agent could add an `allow` entry or drop a term and change what the guard lets through (cameronsjo/cadence-hooks#1627). cadence-ecosystem ADR-0046 rule 2 now lists an agent edit to a guard's own deny or allow source as a harm that may block.

## What Changes

- A `Write`, `Edit` or `MultiEdit` whose path is the term source, literally or after resolving symlinks, blocks (exit 2) whatever the identity tier's state. The block runs before the local-config exemption and before the term source is loaded.
- The message names the `~` form of the path and sends the edit to the operator's own terminal (`$EDITOR ~/.config/cadence/redaction.toml`, then `cadence-hooks cadence redact-scan --validate-config`).
- The old self-exemption in the edit scan is removed.
- Bash and MCP writes to the term source are out of scope here (cameronsjo/cadence-hooks#1795), as is `MultiEdit`/`NotebookEdit` wiring (cameronsjo/cadence-hooks#1796).

## Impact

- `crates/cadence/src/redact_external_content.rs`: `run_command_or_edit`, `run_edit`, new `term_source_edit_message`.
- `crates/cadence/src/redact_external_content/identity.rs`: doc comment on `is_term_source`.
- Operators lose Claude-assisted editing of the term source; skill text that sends an agent there changes in cameronsjo/cadence#2470.
