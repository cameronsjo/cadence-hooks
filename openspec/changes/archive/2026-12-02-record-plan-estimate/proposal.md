## Why

Nothing records how long a task was expected to take, so the metrics story reports spend with nothing to compare it to (cameronsjo/cadence#2412).

## What Changes

- `persist-plan-approval` reads the plan's `Estimate:` line (bold or plain, in a list or frontmatter; units minutes, hours or days) and writes `estimate_minutes` on its `plan-links.jsonl` row. A day is 24 hours, matching the calendar time from approval to merge it is compared with.
- The field is omitted when the plan states no estimate, like `recommended_model`.
- The cadence plan template and the story's estimate-vs-actual section follow in cadence PRs.

## Impact

- `crates/session/src/plan_scan.rs` (`estimate_minutes`), `persist_plan.rs` (`add_estimate`).
- Additive field: no schema version bump.
