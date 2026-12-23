---
section: Fixed
---

- **A local note named `herdr-worker-*.md` warns, and a note name linked to a patch file blocks.** `redact-external-content` read the file's own name as a worker folder, and checked for `.patch`, `.diff` and `.mbox` only on the name as written, not on the file a link leads to.
