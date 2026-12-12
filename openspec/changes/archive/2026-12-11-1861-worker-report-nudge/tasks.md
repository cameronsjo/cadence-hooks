## 1. Worker-report nudge

- [x] 1.1 `is_system_temp_root` (equality) and `worker_report_dir` (four rules on the resolved path) in `context.rs`, with no `unwrap` on the new path
- [x] 1.2 Worker-report arm in `combine`'s decision, after the env switch
- [x] 1.3 Worker-report message arm and `worker-scratch` bypass row with term ids and count
- [x] 1.4 `path` allow hint on a block inside a work tree
- [x] 1.5 Tests for each nudge and refusal case, with a staged break per predicate clause
- [x] 1.6 `docs/configuration.md` runbook for never-published repos and the worker-report paragraph
