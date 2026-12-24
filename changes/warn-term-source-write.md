---
section: Added
---

- **`warn-term-source-write` nudges on a shell write to the redaction term source.** A command that writes, moves or deletes `~/.config/cadence/redaction.toml` gets a reminder that the operator makes that edit. It never blocks, and it does nothing until the cadence plugin wires it (#1778).
