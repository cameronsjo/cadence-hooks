## 1. Behavior

- [x] 1.1 Resolve the repo root and branch in process in `registry.rs` and `start.rs`, with a git fallback; test a linked worktree, a detached HEAD and a symlinked cwd against git's own answers
- [x] 1.2 Replace the per-worktree ancestor probes with one `for-each-ref --merged` over the capped candidate list; test a mixed set and the cap
- [x] 1.3 Skip the fail-open ledger read when the top tier is claimed, and read the live ledger from its end; test both, with a control for each
- [x] 1.4 Let `group` run SessionStart checks and the three lifecycle loggers, with `=<value>` for a member's one path option; teach `doctor` and the registration audit to read the form

## 2. Docs

- [x] 2.1 Stage the CHANGELOG.md bullet under [Unreleased]
