## Why

The `session start` hook (cameronsjo/cadence-hooks) sat at p90 406 ms on the latency bench: it spawned `git` four times to learn what it can read from `.git`, one `git merge-base --is-ancestor` per linked worktree (up to 16), and it read the whole `failopen.jsonl` (up to 16 MiB) to count the last 24 hours. Cadence also runs three SessionStart hooks (`platform-drift`, `session start`, `backstop-warn`) and two more at SessionEnd as separate processes, plus two metrics hooks at SessionStart, each paying a process launch.

## What Changes

- `session start` reads the repo root and branch from `GitState` in process (the `rev-parse --show-toplevel` and `branch --show-current` spawns are gone), falling back to git only where `GitState` cannot place the cwd. The registry key is unchanged, including for a symlinked cwd.
- The stale-worktree line asks git once (`for-each-ref --merged` over the candidate branches) instead of once per worktree. The 16-branch cap, the counts and the line are unchanged.
- The guard fail-open disclosure skips the ledger when today's top tier (`not-enforcing`) is already claimed, and otherwise reads the live ledger from its end back to the 24-hour window instead of from its start.
- `cadence-hooks group` accepts SessionStart checks (`session/start`, `session/backstop-warn`, `cadence/platform-drift`, `metrics/warn-stale`) and the lifecycle loggers (`metrics/log-session-start`, `session/end`, `session/backstop-record`). A member can carry its one path option as `<ns>/<hook>=<value>` (`cadence/platform-drift=<baseline.json>`). `doctor` judges these members the same way.

No hook changes a decision: `session start` prints the same lines, `doctor --quiet` the same findings. The old subcommands keep working; the cadence wiring PR that collapses them into groups follows the release.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `hook-protocol`: "Group membership" modified.
- `doctor`: "Group entries judged per member" modified.
- `session-coordination`: two requirements added.

## Impact

- `crates/session/src/start.rs`, `crates/session/src/registry.rs`, `crates/metrics/src/common.rs`, `log_failopen.rs`, `failopen_disclose.rs`, `src/group.rs`, `src/dispatch.rs`, `src/main.rs`, `src/doctor.rs`, `tests/`, `CHANGELOG.md`.
- `registry::repo_root` and `registry::sessions_dir` (used by `session end`, `backstop-*`, `persist-plan-approval` and others) now resolve in process too.
- Benchmarks: see the PR body.
