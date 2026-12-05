## 1. Implementation

- [x] 1.1 Pin that `nudge-plan-tick` and `warn-plan-ready-flip` name a `docs/plans/` plan beside a plan in a gitignored folder (no code change needed)
- [x] 1.2 `session start`: drop the commit advice for plans in gitignored configured folders
- [x] 1.3 Move the readers' `CADENCE_PLANS_DIR` validator into `crates/core/src/plans_dir.rs` and call it from both the readers and the carve-out
- [x] 1.4 Carve-out in `enforce-worktree` (both arms), `warn-main-branch` and `would_block_here`
- [x] 1.5 `validate-frontmatter` judges direct children of the configured folder as plans

## 2. Verification

- [x] 2.1 Tests: configured folder exempt and control blocking in each carve-out site; symlink to `.` and to `.git`, a backslash value and an over-cap value refused; frontmatter classification; start-block tick advice tracked, ignored and mixed
- [x] 2.2 Mutation: reverting each of the four carve-out sites to `is_plan_doc_dir` turns its test red
- [x] 2.3 `cargo test` for the touched crates, `cargo fmt --check`, clippy, `scripts/openspec.sh validate --all --strict`
