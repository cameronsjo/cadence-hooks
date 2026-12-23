---
section: Changed
---

- **A worker is no longer sent back because a tool is missing.** When a repo's `scripts/check.sh` exits 69, `session stop-check` lets the worker stop, says the result is unknown, and records it. Other failures still send the worker back.
