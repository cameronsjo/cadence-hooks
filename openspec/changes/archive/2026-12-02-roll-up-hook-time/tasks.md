## 1. Implementation

- [x] 1.1 Add `hook_time` with `record`, `rollup` and the opt-out switch
- [x] 1.2 Record every run from `log_timing`, before its slow-hook gate
- [x] 1.3 Fold the rollup into `sessions.jsonl` as `hookTime`, clear it, prune stale directories
- [x] 1.4 Unit tests for the rollup, opt-out and pruning; integration test from two logger runs to the row
