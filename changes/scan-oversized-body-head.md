---
section: Fixed
---

- **`redact-external-content` scans the start of a body file over 1 MiB.** Such a file (`--body-file`, `git commit -F`, `gh api --input`, `$(cat F)`, `< F`, `cat F |`) used to post with none of it scanned. Its first 1 MiB is now scanned for credentials and work-identifiable terms, and a match blocks as it does in a smaller file. A match past that point still posts, and stderr says only the first 1 MiB was read. (#1876)
