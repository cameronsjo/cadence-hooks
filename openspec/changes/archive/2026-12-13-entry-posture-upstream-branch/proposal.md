## Why

CAM-2840: `guardrails warn-entry-posture` treats a branch as pushed whenever any upstream is configured. A worktree created from `origin/main` tracks `origin/main`, so a feature branch that was never pushed got the "pushed but has no open PR" nudge instead of the push nudge.

## What Changes

- The branch counts as pushed only when `branch.<name>.remote` names a remote (not `.`) and `branch.<name>.merge` is exactly `refs/heads/<name>`: the same short name on its remote.
- An upstream that names another branch, a local upstream, or a config that cannot be read reads as not pushed. The hook then nudges to `git push -u origin <branch>` and notes the branch its upstream names, when that name is in the safe ref charset.
- The PR lookup and the nudge for a genuinely pushed branch are unchanged. A git timeout is still silence.
- Every probe is a local git read; no network.
- MODIFY "Worktree entry posture" and ADD "Entry posture pushed test".

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `worktree-enforcement`: one requirement modified, one added.

## Impact

- `cadence-hooks guardrails warn-entry-posture` (PreToolUse on Write and Edit): two more `git config --get` reads when an upstream is set. Exit 0 always.
- No `hooks.json` change in cameronsjo/cadence.
