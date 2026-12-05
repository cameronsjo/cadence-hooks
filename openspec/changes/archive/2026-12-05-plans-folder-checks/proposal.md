## Why

cameronsjo/cadence-hooks#1842 carries three follow-ups that cameronsjo/cadence-hooks#1840 left after the plan readers learned `CADENCE_PLANS_DIR` (cameronsjo/cadence#2153):

1. `nudge-plan-tick` and `warn-plan-ready-flip` looked like they took only the first plan on the branch, so a `docs/plans/` plan beside a plan in a gitignored plans folder might never be named.
2. The `session start` plans block told plans in a gitignored plans folder to "tick the plan in the commit", but those plans are never committed.
3. Three checks recognised only `docs/plans/`: `is_plan_doc_dir` (the `enforce-worktree` and `warn-main-branch` carve-out), `pathclass.rs`, and `is_plan_path` in `rules validate-frontmatter`.

## What Changes

- **Guards and the first plan.** No behavior change. Main already drops gitignored plans before it picks one, and narrows several committable plans to the one this session approved (#1676). A regression test pins that case.
- **`session start` tick advice.** One `git check-ignore` call, with one plan per configured folder, tells which configured folders git ignores. `docs/plans/` is never checked. Plans in an ignored folder get no commit advice. When tracked and ignored folders both hold plans, the block keeps the commit advice and names the ignored folder.
- **One validator for the setting.** `crates/core/src/plans_dir.rs` now holds what the readers used: `is_plain_relative`, the 120-byte cap, `real_folder_in_checkout` and the linked-worktree settings fallback. The readers (`persist_plan::scan_plans_dir`) and the new carve-out (`worktree::configured_plans_dir`) both call it. A value they refuse falls back to `docs/plans/` for the readers and exempts nothing for the guards.
- **Carve-outs.** `enforce-worktree` (Edit/Write arm and subprocess-mutation arm), `warn-main-branch` and `would_block_here` use `is_any_plans_dir`: the lexical `docs/plans` test first, then the configured folder.
- **Frontmatter.** `rules validate-frontmatter` judges a direct child `.md` of the configured folder as a living plan.
- `pathclass.rs` has no plan logic left (its classifier went with the recursive-delete guard), so it needs no change.

## Impact

- Code: `crates/core/src/{plans_dir,worktree,lib}.rs`, `crates/guardrails/src/{enforce_worktree,warn_main_branch}.rs`, `crates/rules/src/validate_skill_frontmatter.rs`, `crates/session/src/{persist_plan,plan_scan,plan_guards}.rs`.
- Specs: worktree-enforcement, content-checks, plan-lifecycle.
- A plan in a configured folder can now be blocked by `validate-frontmatter`, under the same rules as a `docs/plans/` plan.
