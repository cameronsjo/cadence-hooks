---
section: Changed
---

- **`guard-gh-write` blocks six more writes on a repo you don't own:** `gh run delete`, `gh run cancel`, `gh run rerun`, `gh cache delete`, `gh pr revert` and `gh repo unarchive`. On your own repos they still run. One that names no repo now gets the same reminder as other `gh` writes (#1527).
