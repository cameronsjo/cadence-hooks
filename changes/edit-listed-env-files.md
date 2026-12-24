---
section: Changed
---

- **`prevent-secret-writes` lets a listed pins file be edited.** An existing `<stem>.env` file named by `.cadence/secret-name-exceptions` on the remote default branch can now be changed with Edit, Write, or a plain shell edit (`echo`, `printf`, `cat`, `tee`, `sed`, `perl`, `cp`), as it can already be read and pushed. Deleting it, adding a credential or a secret-named setting such as `DB_PASSWORD=`, copying another secret file into it, and names the list cannot spare (`.env`, `production.env`) still block. (#1905, #1436)
