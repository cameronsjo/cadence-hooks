---
section: Fixed
---

- **`prevent-secret-writes` allows a first `cp .env.example .env`.** A plain copy from a safe template to a `.env` or `.env.<name>` that does not exist yet goes through. Overwriting an existing file, and values typed into a command, still block (#1761).
- **`prevent-secret-push` warns when it cannot read a diff header.** It used to block the push. It now scans the content under that header, and a secret found there still blocks (#1761).
