---
section: Changed
---

- **`prevent-secret-leaks` honors the published `.cadence/secret-name-exceptions` list.** A `<stem>.env` file of public pins (`deploy/pins.env`) blocked every Read, Grep and `cat`/`grep` by name alone, though the push guard already accepted it once listed. A read now goes ahead when the list on the remote-tracking default branch names the file's repo-relative path, the name is one the push guard can list (no secret stem, not a bare `production.env`), the file stays inside its checkout, and it matches that branch's copy, line endings aside, so a read shows only what is already published. An unpushed entry or a local edit spares nothing, and a block on a listable name now names the list. Edits are unchanged. (#1905, #1790, #1436)
