## 1. Resolve the commit's repo once

- [x] 1.1 Add `format_before_marker` and `parse_before_marker` with table tests
- [x] 1.2 `snapshot` reads HEAD from `command_repo_dir`'s repo and records it in the marker
- [x] 1.3 `log-commit` reads HEAD, `branch` and `repo` from the recorded directory
- [x] 1.4 Integration tests for a persisted `cd`, an unpersisted `cd`, a commit that lands nothing, and a `cd` outside the session's tree
