---
section: Changed
---

- **`redact-external-content` warns on a local note instead of blocking it.** A Write or Edit of a note in a temp or local config folder, outside any repo and synced folder, now goes through with a warning that names the term. Notes in a repo, patch files, files in a `herdr-worker-*` folder and scanned posts still block (related to #1673).
