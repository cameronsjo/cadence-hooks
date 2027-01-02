---
section: Fixed
---

- **`prevent-secret-push` scans a push that names its folder the Git Bash way.** On Windows, `git -C /c/work/repo push` and `cd /c/work/repo && git push` went ahead without a secret scan, because the guard looked for a folder called `/c/work/repo`. It now reads that as `C:/work/repo` (#2067).
