---
section: Changed
---

- **`commits`, `subagents`, `skills` and `polish_nudges` rows no longer carry parent or source agent ids.** `parentSessionId`, `parentAgentId` and `sourceAgentId` were null on every row, because no hook payload carries them. `sessionId` and `agentId` still tie a subagent to its session. `skills.jsonl` rows are now `schemaVersion` 2 (#1752).
