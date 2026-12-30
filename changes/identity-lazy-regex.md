---
section: Changed
---

- **`redact-external-content` compiles identity term and allow patterns only when a scan needs them.** Clean file edits, posts and MCP calls now build only the combined pre-filter set, skipping per-term, dotted-term and allow regex compilation until the pre-filter matches. Verdicts and messages are unchanged.
