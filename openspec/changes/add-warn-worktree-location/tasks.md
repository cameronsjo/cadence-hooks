## 1. Check

- [x] 1.1 `warn_worktree_location`: segment parse, `-C` and path resolution, primary checkout from the git common dir, canonical comparison, switch.
- [x] 1.2 Share the `worktree add` path parse with `enforce_worktree/commit_gaps.rs` (`worktree_add_path`).
- [x] 1.3 Unit tests: sibling warns with the pinned text; home silent from the primary and from a linked worktree; `-C`; `-b`/`-B`/`--detach` before and after the path; symlinked and `/tmp` spellings; switch truthy and falsy; unreadable commands; no repo.
- [x] 1.4 The switch does not exempt `enforce-worktree` or silence `warn-main-branch` (tests in each module).

## 2. Messages

- [x] 2.1 `WORKTREE_CREATE_RECIPE` and `warn-subagent-worktree` name `<primary>/.claude/worktrees/<slug>`.

## 3. Registration

- [x] 3.1 clap variant, `HOOKS` entry and `try` sample, `docs/hooks.md` row, README counts.
- [x] 3.2 `PENDING_WIRING_HOOKS` entry; `NOT_A_BYPASS` entry for the switch.

## 4. Later

- [ ] 4.1 Wire in cadence-guardrails `hooks.json` (plan Task 3); refresh the fixture; drop the pending entry.
