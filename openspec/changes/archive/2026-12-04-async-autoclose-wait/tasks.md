## 1. Implementation

- [x] 1.1 Split the merge flow into `VerifyPrAutocloseWait`; the sync half returns on a merge before any spawn
- [x] 1.2 Poll every 2 s with one `gh api graphql` call; resolve the PR once before the wait; re-check the bypass before closing
- [x] 1.3 Report closed, still-open, unreadable and timed-out refs by number only
- [x] 1.4 Register the hook, render async-rewake output as stderr with exit 2, list it as pending wiring
- [x] 1.5 Tests: instruction-like body yields numbers only, a branch switch mid-wait keeps the PR, a bypass seen before the close closes nothing
- [x] 1.6 `group` refuses an asyncRewake member with a notice, and `doctor` flags it as wiring
