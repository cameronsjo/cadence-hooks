---
section: Fixed
---

- **A metrics row that cannot be written is no longer lost in silence.** The hook adds a `ledger_write_failed` row to `failopen.jsonl` once a day per ledger, and `doctor` warns about it and about a metrics folder that cannot be written at all. A `Skill` or `AskUserQuestion` call with an unreadable input is recorded as `schema_drift` (#1697).
