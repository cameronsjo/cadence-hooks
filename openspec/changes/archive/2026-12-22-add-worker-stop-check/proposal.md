## Why

An unattended worker (a forgectl worker or a cloud session) can finish its turn on a branch whose own checks fail. Nobody is watching, so the failure surfaces later, in CI or in review. Each repo already has `scripts/check.sh`, the fast local subset of its CI, and nothing makes a worker run it before it stops.

No tracking issue exists. The change implements the first half of Task 4 in the cadence-ecosystem plan `docs/plans/2026-12-18-best-practices-setup-series.md`.

## What Changes

- **New hook `session stop-check`** (Stop). In a session with `FORGECTL_DRAIN_WORKER=1`, a non-empty `FORGECTL_WORKER`, or `CLAUDE_CODE_REMOTE=true`, it runs the repo's `scripts/check.sh` and exits 2 with the check's last lines while the check fails.
- **Opt-in per repo** through `env.CADENCE_STOP_CHECK` (`1` or `no-test`) in the committed `.claude/settings.json`, read from the project's `HEAD` and never from the process environment, the working tree or an entered worktree.
- **Bounded.** The third failure in a row, or a check still running at the hook's own 540 s deadline (`CADENCE_STOP_CHECK_DEADLINE_MS` shortens it), is recorded and lets the worker stop. The commit is not checked again until it or the tree changes.
- **The session's own repo.** `CLAUDE_PROJECT_DIR` names it; the payload `cwd` counts only when that is the primary checkout and `cwd` is in a linked worktree of it. A stop with a background task in flight is left alone, and recorded when a check was due.
- **New files:** per-session state in the private marker directory (`stop-check-*`, mode 0600, pruned after 7 days), and `~/.local/state/cadence/stop-check.jsonl` (mode 0600) for checks given up on or skipped. With `FORGECTL_LEDGER` set, the coordinator is also told through `forgectl surface send coordinator`.
- **Hook protocol:** the `Stop` event is modelled, an allow may carry a top-level `systemMessage`, and a block on Stop has no feedback footer.

A `hooks.json` entry on Stop with `"timeout": 600` ships in a separate cameronsjo/cadence PR after release. Until then the hook sits in `PENDING_WIRING_HOOKS`.

## Block posture

This block holds a turn open; it refuses no command. The harm it prevents is a worker reporting done on a branch its repo's own checks reject. It fires only on the exit status of a script the repo committed and opted in to, so it guesses at nothing, and it gives way after three tries. That is not one of the harms ADR-0046 lists, so the ADR needs a line for it.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `session-coordination`: adds the worker stop check; the fail-open requirement names it as the one hook there that may exit 2.
- `hook-protocol`: an allow may carry a `systemMessage`.

## Impact

`crates/session/src/stop_check.rs`, `crates/core/src/{lib,markers,shell}.rs`, `crates/cadence/src/redact_secret_output.rs`, `src/{main,registry,dispatch}.rs`, `docs/hooks.md`, `docs/configuration.md`, `README.md`, `CHANGELOG.md`.
