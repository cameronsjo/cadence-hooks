---
section: Fixed
---

- **`prevent-secret-writes` says why it cannot place an edit of a listed file.** An edit in several parts, or of text that appears more than once, was told it adds a secret. The message now asks for each part as its own edit, of text that appears once or with every copy replaced. Pins such as `valkeyPort=`, `HELM_EXTERNAL_SECRETS=` and `MAX_TOKENS=` no longer block. (#1905)
