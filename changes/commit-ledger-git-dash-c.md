---
section: Fixed
---

- **`git -C <dir> commit` is logged in the repo it names.** `snapshot` and `log-commit` read HEAD there when it is the session's repo or one inside its tree, the same limit a leading `cd` has. The cadence-metrics plugin needs a matching `if:` entry before the hooks run on that shape (#1767).
- **The flatline notice says a quiet `commits.jsonl` can be normal.** Commits made by a script are not logged (#1767).
- **A commit row no longer mixes two repos.** When a `cd` leaves the session's tree, `log-commit` wrote one repo's HEAD as `commitHashBefore` and another's as `commitHashAfter`, or a row for a commit that never happened. It now writes no row, and the session's next commit row carries the tokens. Worktrees of one repo still count as the same repo (#1768).
