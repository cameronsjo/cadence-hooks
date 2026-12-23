---
section: Fixed
---

- **`metrics price` and `metrics grade` skip a transcript line that is not valid UTF-8.** One such line made both exit 1 with no figures, while the hooks that write `commits.jsonl` and `sessions.jsonl` already skipped it. (#1758)
