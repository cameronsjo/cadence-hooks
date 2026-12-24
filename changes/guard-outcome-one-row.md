---
section: Fixed
---

- **One `guard-outcomes.jsonl` row per guard fire on Windows.** When several hooks ran at once for the next tool call, more than one could write a row for the same fire. Now only the hook that locks the fire's marker writes it, and the lock is never waited for.
