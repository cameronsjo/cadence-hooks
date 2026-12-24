---
section: Fixed
---

- **`guard-gh-write` catches three writes it missed.** It now judges a write directly after a parenthesis (`(gh issue create -R them/x)`), a write under an `export GH_REPO=` inside `bash -c '…'`, and an untargeted write in a checkout whose remote named `github` belongs to someone else, because gh prefers that remote to `origin` (#1642).
