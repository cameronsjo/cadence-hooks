## Why

`vault-git-guard` read `git config get <key>` and `git config list` (the subcommand form from git 2.46) as config writes, because any `git config` with two positionals counted as a write. It also listed `archive` and `difftool` as write verbs, though neither changes the repository. All three blocked in a vault (#1921).

## What Changes

- `git config get …` and `git config list …` are reads, after any options such as `--global` or `--file F`.
- `archive` and `difftool` move to the read-only verbs.
- The change only removes blocks.

## Capabilities

### Modified Capabilities

- `obsidian-vault`: adds "Read-only config, archive and difftool".

## Impact

`crates/obsidian/src/vault_git_guard.rs`, `CHANGELOG.md`. Closes cameronsjo/cadence-hooks#1921.
