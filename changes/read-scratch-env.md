---
section: Fixed
---

- **`prevent-secret-leaks` lets a tool's own scratch settings file be read.** A `<name>.env` in a temp folder outside any repo can be read when every line is a plain setting, such as a PR number. `.env` itself, a secret-named setting, a login in a URL or a long random value keeps the block (#1849).
