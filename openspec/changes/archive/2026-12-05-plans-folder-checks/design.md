## Security boundary

The carve-out widens an exemption from a blocking guard, so its input matters.

- **Source.** Only the repo's own `.claude/settings.json` and `.claude/settings.local.json` `env` block, or the session checkout's when the edited repo is a linked worktree of it. These are the same files and the same order the plan writer and readers use. `CLAUDE_PROJECT_DIR` only chooses which session checkout's settings to read. The folder itself never comes from process env.
- **Narrower than what those files can already do.** The same files can set `CADENCE_ALLOW_MAIN`, which turns `enforce-worktree` off for the whole repo. A plans folder exempts one folder. Under ADR-0046 (guards stop accidents, not adversaries) a repo that names its plans folder is deliberate configuration, not a mistake to stop.
- **Shape.** One validator (`cadence_hooks_core::plans_dir::configured_plans_dir`) for readers and guards. Every component must match `[A-Za-z0-9._-]`. Absolute paths, `..`, `\` and a `.git` component are refused, and the value is capped at 120 bytes. The folder is resolved through symlinks to its real path, which must be inside the checkout, must not be the checkout root and must contain no `.git` component. So a link to `.` or to `.git` exempts nothing.
- **Failure direction.** Anything the validator refuses exempts nothing, so the guard keeps blocking. The readers fall back to `docs/plans/` as before.

## Cost

`is_any_plans_dir` runs the lexical `docs/plans` test first. On a miss it resolves git state from the filesystem (cached per process) and reads at most two small settings files, with no process spawned. `session start` adds one `git check-ignore` call only when a configured folder that is not `docs/plans` holds a listed plan.
