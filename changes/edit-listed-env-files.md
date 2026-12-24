---
section: Changed
---

- **`prevent-secret-writes` lets a listed pins file be edited.** An existing `<stem>.env` file named by `.cadence/secret-name-exceptions` on the remote default branch can now be changed with the Edit and Write tools, as it can already be read and pushed. A change that adds a credential or a secret-named setting such as `DB_PASSWORD=` still blocks, and so do shell writes and names the list cannot spare (`.env`, `production.env`). (#1905, #1436)
