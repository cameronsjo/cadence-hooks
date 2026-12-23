---
section: Fixed
---

- **The issue-link reminder reads a commit message piped in as a heredoc.** `warn-pr-issue-link` stayed silent when the only `Fixes #N` was in a heredoc fed to `git commit`, although the pull request body had no link. It now reminds, as it does for `git commit -m "Fixes #N"` (#1963).
