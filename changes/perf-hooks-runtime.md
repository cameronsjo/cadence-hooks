---
section: Changed
---

- **`antigravity` runs hooks in-process and reads user settings env fallbacks.** `cadence-hooks antigravity` now hydrates `OBSIDIAN_VAULT`, `CADENCE_ALLOWED_OWNERS`, and `CADENCE_RUNBOOKS_DIR` from user settings when unset in the environment and dispatches single hooks and `group` specs in-process instead of spawning a child binary.
- **Lower per-call overhead across `group`, `session`, and `rules`.** `session` skips spawning `git` in directories proven outside any repository and reuses in-process branch reads on heartbeats, `rules security-patterns` short-circuits on non-write tools, and `group` batches per-member telemetry writes.
