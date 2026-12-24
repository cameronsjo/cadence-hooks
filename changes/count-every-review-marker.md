---
section: Fixed
---

- **A review with open findings no longer reads as reviewed.** `warn-unreviewed-ready-flip` now counts only `cadence-review` markers your own account posted, and warns while any reviewer's newest marker reports critical or important findings, even if another reviewer's is clean. `guard-gh-merge` now blocks on open important findings as well as critical ones; repeating the command still passes once.
