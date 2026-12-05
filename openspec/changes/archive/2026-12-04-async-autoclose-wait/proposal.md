## Why

`verify-pr-autoclose` holds the turn after every `gh pr merge` for its auto-close wait (`GH_AUTOCLOSE_WAIT_SECONDS`, 10 s by default) before Claude can continue. The plugins-and-mods latency plan (Task 3) moves that wait off the critical path. Claude Code 2.1.337 runs an `asyncRewake` hook in the background and wakes Claude with its stderr when it exits 2, so the merge half can report the same turn without blocking it.

## What Changes

- `verify-pr-autoclose` keeps the create check and returns at once on a merge, before any `git` or `gh` call.
- New `verify-pr-autoclose-wait` (PostToolUse, meant for `asyncRewake` on `Bash(*gh pr merge*)`) runs the merge flow from the same payload. It resolves the PR once, before the wait, polls the refs every 2 s with one `gh api graphql` call, and re-checks `CADENCE_BYPASS`/`CADENCE_DISABLE` before closing anything. It exits 0 when there is nothing to say, and exits 2 with PR and issue numbers on stderr when it closed a straggler, could not close or read a ref, or ran out of its 25 s flow budget. A panic exits 0.
- The dispatcher renders an async-rewake hook's nudge as stderr with exit 2 (no feedback footer), listed in `registry::ASYNC_REWAKE_HOOKS`. `group` refuses such a hook as a member, and `doctor` flags it, because a group runs members in the foreground and never wakes Claude.
- Wiring lands in a later cadence-guardrails PR; the hook is listed in the audit's `PENDING_WIRING_HOOKS` until then.

## Impact

- `crates/guardrails/src/verify_pr_autoclose.rs`, `src/main.rs`, `src/registry.rs`, `src/dispatch.rs`, `tests/hook_registration_audit.rs`, `docs/hooks.md`, `README.md`.
- Between this release and the wiring PR, a merge gets no straggler close: the sync half no longer runs the merge flow and the wait half is not wired yet.
