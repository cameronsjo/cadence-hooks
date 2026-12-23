---
section: Fixed
---

- **`redact-external-content` scans the start of a body file over 1 MiB.** Such a file (`--body-file`, `git commit -F`, `gh api --input`, `$(cat F)`, `< F`, `cat F |`) used to post with none of it scanned. Its first 1 MiB is now scanned for credentials and work-identifiable terms, and a match blocks. A match past that point still posts, and stderr says the rest is not checked. A long JSON `--input` is scanned as raw text, so a term glued to a `\uXXXX` escape is missed, and a binary is not scanned. (#1876)
