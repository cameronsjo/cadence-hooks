## Why

`vault-git-guard` read every `git` word in a command as a git call, including one inside quoted text (`grep "git commit" notes/`, a commit message, a `--grep` value) and a vault folder named `git` given as an argument (`ls Tech/git`). Those commands run no git, but blocked in a vault (#1920).

## What Changes

- A `git` word inside a quoted string is judged only when the command holding the quote runs its argument as shell code (`sh`, `bash`, `eval`, `ssh` and similar). Otherwise it is text.
- A path-spelled `git` (`/usr/bin/git`, `Tech/git`) outside quotes is judged only in command position: first in its command, or after a runner prefix such as `sudo` or `xargs`.
- A bare `git` outside quotes is judged as before. The change only removes blocks.

## Capabilities

### Modified Capabilities

- `obsidian-vault`: adds "Git counts only where it runs": git named only in quoted text or as an operand is not a git call.

## Impact

`crates/obsidian/src/vault_git_guard.rs`, `CHANGELOG.md`. Closes cameronsjo/cadence-hooks#1920.
