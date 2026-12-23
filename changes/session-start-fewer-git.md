---
section: Fixed
---

- **`session start` runs no `git` process in an ordinary checkout.** When the default branch is level with `origin` and there is no linked worktree, it reads that from the git directory instead. On a busy machine each process start is most of the hook's time (#1858).
