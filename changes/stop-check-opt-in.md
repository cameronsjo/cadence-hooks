---
section: Changed
---

- **Unattended workers in this repo are sent back while its checks fail.** The repo opts in to `session stop-check` without the test suite, which stays in CI. `THREAT_MODEL.md` now says that the project's `HEAD` decides the opt-in and that a check cut short is recorded as `timed out`.
