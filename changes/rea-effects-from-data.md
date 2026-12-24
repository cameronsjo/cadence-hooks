---
section: Fixed
---

- **The maintainer script that derives the rea tools `redact-external-content` exempts from its identity check reads rea's evaluated tool effects.** It used to pattern-match rea's TypeScript, which could print too long a list without an error and could not read rea's current source at all. The shipped list is unchanged (#1626).
