---
section: Fixed
---

- **`log-commit` writes one row per commit on macOS.** When two `log-commit` processes ran for the same commit, both could write a row to `commits.jsonl`. Now only the process that locks the `.before` marker writes it, and the lock is never waited for.
