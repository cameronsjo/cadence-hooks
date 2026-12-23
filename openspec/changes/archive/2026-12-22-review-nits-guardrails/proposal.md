## Why

Reviews of the 2026-12-19 bug-hunt fixes (#1944, #1945, #1946, #1951, #1954) left nits that were promised for a later push. Those PRs merged first, so the nits land here.

## What Changes

- `verify-pr-autoclose-wait`: when the default branch cannot be read, close nothing but say which refs went unchecked (#1944 review).
- `vault-git-guard`: `git difftool` blocks again, since `--dir-diff` can copy edits back and `--extcmd` runs any tool; `git config set`/`unset` behind `--global`, `--file F` and `--` are pinned as blocks (#1945 review).
- `memory-guard`: an edit that keeps an over-limit `MEMORY.md` at the same length says `was N`, not `down from N`; a shrinking Write is tested (#1946 review).
- `warn-pr-issue-link`: a commit message fed by a heredoc counts as a keyword in the command (#1951 review).
- `warn-shell-gate-traps`: reads a non-empty `CLAUDE_CODE_SHELL` before `SHELL`; the decision is a pure, tested function (#1954 review).

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `pr-workflow`: two requirements modified.
- `obsidian-vault`: one requirement renamed and modified.
- `tool-nudges`: one requirement modified.

## Impact

- No new hook, flag or process. No `hooks.json` change in cameronsjo/cadence.
