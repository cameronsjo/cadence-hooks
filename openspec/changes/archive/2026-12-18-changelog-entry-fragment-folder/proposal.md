## Why

CAM-3082: `warn-changelog-entry` nudges on pull requests that already carry their entry when the repository keeps entries as one file per change under a root `changes/` folder. It asks for a `CHANGELOG.md` edit, which such a repository's `changes/README.md` tells contributors not to make.

## What Changes

- In a root-class repository (no `plugins/*/CHANGELOG.md` tracked, a root `CHANGELOG.md` tracked), a root `changes/README.md` tracked at the base makes a file the branch adds under `changes/` count as the entry. Edits to `changes/README.md` or to an entry already on the base do not count. A root `CHANGELOG.md` edit still counts.
- When such a branch has no entry, the nudge names `a new file under changes/ (see changes/README.md)` instead of `CHANGELOG.md`.
- In a monorepo-class repository (`plugins/*/CHANGELOG.md` tracked) whose base also tracks a root `changes/README.md`, a file the branch adds under `changes/<name>/` pays plugin `<name>`, and the nudge names `changes/<name>/` when it is missing. A root `CHANGELOG.md` edit still never pays a plugin.
- The nudge's first line reads `Code changed but no changelog entry.` rather than naming `CHANGELOG.md`.
- Monorepo-class repositories without `changes/README.md`, and repositories with no tracked `CHANGELOG.md`, behave as before.
- ADD "Changelog entry kept as a file", which names the root-class case of "Changelog nudge" it narrows.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `pr-workflow`: one requirement added.

## Impact

- `cadence-hooks cadence warn-changelog-entry` (PreToolUse on Bash): still a nudge, never a block; fewer false nudges. No new `git` calls: the existing `git ls-tree` at the base now also keeps the paths under `changes/`.
- No `hooks.json` change in cameronsjo/cadence.
