---
section: Fixed
---

- **An underscore no longer hides a term or a token.** `redact-external-content` and `redact-scan` now match a work-identifiable term joined to other text by `_` (`ACME_TOKEN`, `my_acme`), and they and `prevent-secret-push` match a credential written right after one (`X_` + token). A name that only holds a token prefix (`test_github_pat_rejects_expired_tokens`) still passes. If a listed term is also part of an ordinary identifier, excuse it with a `pattern` allow in `redaction.toml`. (#1774)
