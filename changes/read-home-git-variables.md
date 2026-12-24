---
section: Fixed
---

- **`enforce-worktree` reads `$HOME` in `GIT_DIR` and `GIT_WORK_TREE`.** `GIT_DIR=$HOME/repo/.git git commit`, or the same path exported, now blocks when it commits into a primary checkout and passes quietly when it commits into a worktree. Before, both only warned (#1841).
