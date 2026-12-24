---
section: Fixed
---

- **`prevent-secret-writes` no longer calls a scratch file "tracked".** When it blocks a Write or Edit that adds a live-looking credential, the reason now says the rule covers any file, inside a repo or outside one. What it blocks is unchanged. (#1761)
