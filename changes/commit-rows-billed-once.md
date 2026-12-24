---
section: Fixed
---

- **Commit rows no longer bill a message twice.** When a message had transcript lines on both sides of a commit, the next `commits.jsonl` row charged it again, so a session's commit rows could add up to more than its `sessions.jsonl` row. The session row is the authoritative total; commit rows are a split of it (#1786).
- **A commit row no longer loses a message.** A new message followed by a late line of the last billed one was dropped from every commit row (#1786).
