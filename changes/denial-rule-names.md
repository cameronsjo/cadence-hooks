---
section: Added
---

- **A denial row says which rule fired.** `denials.jsonl` rows have a new `rule` field. `git-safety` and `warn-overshare` fill it with a short fixed name such as `force-push-protected`; every other hook records null for now (#1754).
