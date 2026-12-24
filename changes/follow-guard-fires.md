---
section: Added
---

- **The metrics record what happened after a guard fired.** Each deny, ask or nudge on a tool call gets a `guard-outcomes.jsonl` row that says what the session's next call seen by a cadence hook was: the same command again, a changed one, another tool, or none. Rows hold tool names, never a command (#1602).
