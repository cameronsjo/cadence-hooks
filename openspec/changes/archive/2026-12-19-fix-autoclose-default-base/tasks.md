## 1. Behavior

- [x] 1.1 Read `baseRefName` with the merged PR and the default branch with `gh repo view`; skip the wait and the close when they differ or either is unreadable
- [x] 1.2 Pin: a merge into `feat/a`, an unreadable default branch and a missing base each close nothing and never sleep; record red then green
