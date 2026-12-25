---
section: Changed
---

- **Five small guards nudge instead of blocking.** `guard-dotfiles`, `guard-held-close`, `memory-guard`, `lint-plan-shape` and `validate-frontmatter` now say what is wrong and let the call go ahead. This loosens them: a held issue can be closed, and a plan with no settled `Panel:` line is shown (#1638).
- **`guard-critical-grade` blocks only a label it can read.** `--add-label impact:critical` still blocks; `--add-label "$L"` and a request body the guard cannot read are now allowed (#1638).
