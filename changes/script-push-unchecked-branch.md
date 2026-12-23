---
section: Fixed
---

- **The git reminder no longer calls an unread branch "non-protected".** When a script force-pushes without naming a branch (`git push --force`), or names it with a variable, `git-safety` now says "branch not checked". It never looked that branch up, so the old wording was wrong on the default branch (#1965).
