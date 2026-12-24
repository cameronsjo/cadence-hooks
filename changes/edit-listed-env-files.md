---
section: Changed
---

- **`prevent-secret-writes` lets a listed pins file be edited.** An existing `<stem>.env` file named by `.cadence/secret-name-exceptions` on the remote default branch can now be changed with Edit, Write, or a shell edit that spells out the new text (`echo`, `printf`, a heredoc, in-place `sed` or `perl`), as it can already be read and pushed. Deleting it, adding a credential or a secret-named setting such as `DB_PASSWORD=`, filling it from a copy, a pipe or `$(…)`, and names the list cannot spare (`.env`, `production.env`) still block. (#1905, #1436)
