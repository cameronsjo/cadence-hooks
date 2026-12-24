---
section: Changed
---

- **`prevent-secret-writes` lets a listed pins file be edited.** A `<stem>.env` file named by `.cadence/secret-name-exceptions` on the remote default branch can now be changed with Edit, Write or a shell command such as `sed -i`, as it can already be read and pushed. A live credential in the new content, a command that also names another secret file (`cp .env deploy/pins.env`), and names the list cannot spare (`.env`, `production.env`) still block. (#1905, #1436)
