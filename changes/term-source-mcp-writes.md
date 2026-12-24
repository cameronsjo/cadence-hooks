---
section: Fixed
---

- **`redact-external-content` blocks an MCP file write to its own term source.** A `Write` or `Edit` to `~/.config/cadence/redaction.toml` already blocked, but an MCP tool could still set `mode = "warn"`, drop a term, move the file or delete it. A call whose tool name says it changes a file, and whose path is the term source, now blocks with the same message. Reading it, or copying it elsewhere, is unchanged. (#1778)
