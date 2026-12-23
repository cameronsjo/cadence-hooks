---
section: Fixed
---

- **`enforce-worktree` warns instead of blocking when a commit reaches the primary only if an earlier step fails.** `git fetch && cd <worktree>; git commit`, and `git worktree add <dir>`, `cd <dir>`, `git commit` on separate lines, were blocked as commits in the primary checkout, though they land in the worktree. They now pass with a warning that says to join the steps with `&&`. A commit that does reach the primary still blocks. The guard also reads `git -C <repo> worktree add <dir>` as making `<dir>`.
