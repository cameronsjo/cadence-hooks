---
section: Fixed
---

- **Commit rows after a resume no longer bill a message twice.** A resumed session forgot which messages its earlier commits had billed, and did not remember new ones, so its `commits.jsonl` rows could still add up to more than its `sessions.jsonl` row, or leave a message out. `log-session` now keeps the billed message ids for a resume within 7 days (#1786).
