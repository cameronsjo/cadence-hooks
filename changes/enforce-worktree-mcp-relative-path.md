---
section: Fixed
---

- **`enforce-worktree` no longer blocks notes written to a remote MCP server.** A relative `path` in such a call was read as a file in the current checkout, and retrying the call switched the guard off there for 30 minutes. Absolute paths and known local filesystem servers are still checked.
