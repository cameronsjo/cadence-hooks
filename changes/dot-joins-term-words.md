---
section: Fixed
---

- **A dot no longer hides a multi-word term.** With `acme widget` in `redaction.toml`, `redact-external-content` and `redact-scan` now also match `acme.widget`, as in a hostname or package name. A sentence break (`Acme. Widget`) still does not match. `AcmeWidget` does not either; to catch it, list `acmewidget` as its own term. To excuse a dotted name, add a `pattern` allow for it. (#1774)
