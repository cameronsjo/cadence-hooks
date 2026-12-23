## Why

Reviews of the 2026-12-19 bug-hunt fixes (#1939, #1947, #1949, #1952, #1953, #1955, #1956, #1957) left nits that were promised for a later push. Those PRs merged first, so the nits land here.

## What Changes

- Session git parsing skips the values of `--git-dir`, `--work-tree` and `--namespace` (#1939 review).
- `configure guardrails`: a settings link into a read-only location is refused with text saying to edit the file at its source; `write_atomically` docs say callers resolve links first (#1947 review).
- `try`: an unknown `permissionDecision` is labelled `DECISION: <value>`, never `ALLOW` (#1949 review).
- `doctor` latency: a `group` with any unknown member gets no label, so it never merges with another group (#1953 review).
- The confirm gate treats a whitespace-only session id as missing, like the nudge markers (#1955 review).
- A submodule checked out inside a linked worktree gets the entry-posture check, and its own settings may still declare `CADENCE_ALLOW_MAIN` for `warn-main-branch` (#1957 review).
- New tests: backstop-warn through a group on `clear`/`compact` (#1952 review), persist-plan give-up on a failed write (#1956 review).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cli`: two requirements modified.
- `worktree-enforcement`: two requirements modified.

## Impact

- No new hook, flag or process. No `hooks.json` change in cameronsjo/cadence.
