---
section: Changed
---

- **PR ready and merge checks share one `gh` lookup inside `cadence-hooks group`.** `warn-unreviewed-ready-flip`, `warn-stale-pr-body` and `guard-gh-merge` now reuse one GraphQL query and PR resolution per target instead of starting separate `gh` calls. All verdicts are unchanged.
