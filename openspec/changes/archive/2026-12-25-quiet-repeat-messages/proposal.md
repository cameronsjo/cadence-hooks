## Why

cameronsjo/cadence-hooks#2053: three advisory messages repeat with nothing new to act on. In one week on one machine `warn-overshare` fired 275 times on `gh pr merge`, which sends no text that was not already checked, and 325 times on pushes. `warn-gh-merge-preflight` prints a fixed checklist on every merge. `enforcement-status` names `CADENCE_ALLOW_MAIN` at every session start in a repo that sets it on purpose.

## What Changes

- `warn-gh-merge-preflight` shows its checklist once per session per agent. Any doubt about the session's state shows it again.
- `warn-overshare` stays silent on a `gh pr merge` that carries no `--body`, `--body-file` or `--subject`. It reads the flags from an allowlist, so an unknown flag still reminds.
- `warn-overshare` still reads a push's destination when `git merge`, `merge-base`, `rev-list` or `ls-remote` runs before it. A replay of the 325 push reminders by command shape found 21 that these verbs alone made unreadable. Creates, variables, wrappers and heredocs into a command still remind every time.
- `enforcement-status` leaves `CADENCE_ALLOW_MAIN` out of the armed-switch line when the operator's `~/.config/cadence/acknowledged-switches` lists the session's exact folder. No other switch can be acknowledged.
- `doctor` lists the acknowledged folders, says why a file was refused, and flags stale entries.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `pr-workflow`: the merge checklist requirement.
- `external-content`: the overshare trigger requirement, and one added for git commands before a push.
- `hook-protocol`: the session-start report requirement, and one added for the acknowledgement file.
- `doctor`: one requirement added.

## Impact

- The three hooks still exit 0 always. No `hooks.json` change in cameronsjo/cadence.
- One new operator file, read only when `CADENCE_ALLOW_MAIN` is set or `doctor` runs. Its home comes from the account database, so a repository's settings cannot move it or acknowledge itself. No environment variable replaces it.
- On Windows the owner and mode cannot be checked, so the file acknowledges nothing there.
