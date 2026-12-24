---
section: Fixed
---

- **`redact-secret-output` masks an unquoted webhook setting whose comment names a secret.** `WEBHOOK=enabled # password hunter2` printed the password, because a short plain word does not look like a credential. A `#` comment that holds a word such as `password`, `token` or `credentials` now masks along with the setting, even in ordinary prose (`# token rotation is manual`). A very long line of tab-separated webhook fields no longer slows the filter down. (#2009)
