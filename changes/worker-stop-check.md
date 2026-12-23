---
section: Added
---

- **An unattended worker is sent back while its repo's own checks fail.** The new Stop hook `session stop-check` runs `scripts/check.sh` in repos that set `CADENCE_STOP_CHECK` in their committed `.claude/settings.json`, and gives way after three failures or 540 s, recording what failed. See `docs/hooks.md`. It does nothing until the cadence plugin wires it.
