## MODIFIED Requirements

### Requirement: Merge preflight checklist
`warn-gh-merge-preflight` (PreToolUse, Bash) SHALL nudge on the first `gh pr merge` an agent runs in a session with a three-point checklist: check `isDraft` and run `gh pr ready` first, delete a worktree-checked-out branch remotely with `git push origin --delete <branch>` instead of `--delete-branch`, and verify `gh pr view <n> --json mergedAt,mergeCommit` before retrying a failed merge. It SHALL make no `git` or `gh` call and SHALL be silent on every other command, including `git merge`.

#### Scenario: Any merge
- **WHEN** the first `gh pr merge` of the session is `gh pr merge 5 --squash --delete-branch`
- **THEN** the hook nudges with the `gh pr merge preflight` checklist

#### Scenario: Later merge by the same agent
- **WHEN** the checklist has shown and the same agent runs another `gh pr merge` in that session
- **THEN** the hook exits 0 with no output

#### Scenario: Another agent
- **WHEN** a subagent has seen the checklist and the main thread of the same session runs its first `gh pr merge`
- **THEN** the hook nudges with the checklist

#### Scenario: Session state not readable
- **WHEN** the payload has no session id, or the session's marker cannot be written or is not a regular file, and `gh pr merge 5` runs twice
- **THEN** the hook nudges both times
