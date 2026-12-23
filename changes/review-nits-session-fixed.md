---
section: Fixed
---

- The session nudges also skip the value of `git --git-dir <path>`, `--work-tree <path>` and `--namespace <name>`, so `git --git-dir .git checkout main` is seen as a branch switch. (#1930 review)
- `configure guardrails` says to edit the file at its source when `settings.json` links into a read-only location (a nix or home-manager store), instead of a bare `Failed to replace`. (#1926 review)
- `cadence-hooks try` labels an unknown `permissionDecision` by its own text (`DECISION: defer`) instead of `ALLOW`. (#1927 review)
- `doctor`'s hook latency no longer tallies a `group` with an unknown member under only its leading members. (#1935 review)
- The confirm gate treats a whitespace-only `session_id` as missing, like the nudge markers. (#1934 review)
- A submodule checked out inside a linked worktree can still declare `CADENCE_ALLOW_MAIN` in its own settings for `warn-main-branch`, and `warn-entry-posture` now checks it like the rest of that worktree. (#1937 review)
