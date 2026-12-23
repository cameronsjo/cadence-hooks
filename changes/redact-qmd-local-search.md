---
section: Fixed
---

- **`redact-external-content` no longer blocks a search of your own notes with `qmd`.** `qmd` searches an index on this machine, so a redaction term in the query leaks nothing. Its five tools (`query`, `get`, `multi_get`, `metadata`, `status`) skip the term check, like the other local tools. A credential in the query still blocks. If you point `qmd` at a remote embedder or reranker, queries go to that service unchecked. (#1896)
