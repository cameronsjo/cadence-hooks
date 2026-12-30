---
section: Fixed
---

- **Bounded `doctor --prune` no longer stalls on idle, resumed, or cleared sessions.** `--older-than` and `--keep-newest` now bound running `claude` processes from `ps` elapsed times and live `sessions/<pid>.json` records, ignoring dead PIDs, so sessions idle past the heartbeat window, outside a git repository, or cleared or resumed in place no longer keep old cache versions once every running process has a known start time.
