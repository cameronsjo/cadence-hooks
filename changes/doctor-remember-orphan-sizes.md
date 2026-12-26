---
section: Changed
---

- **`doctor` is about ten times faster on a machine with many old plugin versions.** It added up the size of every orphaned plugin-cache version on each run. It now keeps each size in `<metrics_dir>/state/orphan-sizes.json` and measures only new or changed versions. `claude --version` also runs beside the other checks. The findings are the same, and orphan findings now come in a fixed order. `doctor --prune` still measures every directory.
