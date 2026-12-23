---
section: Added
---

- **`warn-post-provenance` checks the provenance block in a PR or issue body.** It nudges when `gh` posts bare `Session-Id:` lines or Linear's `>>> Provenance` to a repo you own, and prints the right block filled in. Bare lines stay fine in a PR whose repo squashes with the PR body. It never blocks, and it runs once the cadence-guardrails plugin wires it (#1966).
