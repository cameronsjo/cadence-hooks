---
section: Fixed
---

- **`prevent-secret-push` no longer reads a private-key header alone as a key.** A script that searches for `-----BEGIN … PRIVATE KEY-----`, a parser's constant or a doc sample holds no key, but pushing one was blocked. The header now counts only when key material follows it: an unbroken base64 run of 40 characters or more, before the next `BEGIN` or `END` line and within 600 characters. A real key still blocks, encrypted, indented or on one line.
