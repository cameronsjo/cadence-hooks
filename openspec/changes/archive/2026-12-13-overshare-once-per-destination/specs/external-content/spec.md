## MODIFIED Requirements

### Requirement: Overshare audit triggers
`cadence warn-overshare` SHALL nudge, never block, with a `Pre-ship audit:` message asking the model to check outgoing content for personal context (health, relationships, non-technical biography), on a Bash command carrying `git push` or a posting segment as defined for `redact-external-content` (a `git commit`, and a `gh api` write that posts no prose field, excepted), and on a Write, Edit or MultiEdit to a path containing `/docs/field-reports/`. Reads, views and listings MUST be allowed.

#### Scenario: Commit with a push nudges
- **WHEN** a Bash call runs `git commit -m 'x' && git push`, which carries a push as well as the commit
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Commit with a post nudges
- **WHEN** a Bash call runs `git commit -m 'x' && gh pr create --title t`
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Push nudges
- **WHEN** a Bash call runs `git push origin main`
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Ordinary command is allowed
- **WHEN** a Bash call runs `gh pr view 5` or `git status`
- **THEN** the hook exits 0 with no output

#### Scenario: Quoted mention
- **WHEN** the command is `echo 'docs: gh pr comment usage'`
- **THEN** the hook exits 0 with no output

#### Scenario: Push or post after a silenced commit
- **WHEN** a commit-only command has run silently in the session, and the session's first `git push`, `gh pr create`, `gh pr comment`, `gh issue create`, `gh release create`, `gh api` write with a prose field or `gh repo edit` follows, or a Write targets `/docs/field-reports/x.md`
- **THEN** that call exits 0 with a nudge

#### Scenario: Post to another repo after a reminder
- **WHEN** a Bash call has run `git push origin feat` and printed the reminder, and later in the same session a call runs `gh pr comment 5 -R someone/other-repo --body hi` or `git -C ../elsewhere push origin main`
- **THEN** that call exits 0 with a nudge containing `overshare`

## ADDED Requirements

### Requirement: Overshare reminder once per destination
Within one session, `warn-overshare` SHALL stay silent on a command when it has already reminded about every destination the command sends to. A push, or a commit that triggers the reminder, goes to the repository its remote names. A `gh pr|issue comment|edit|review|reopen|merge` whose URL, or whose number together with `-R`, follows the verb has that thread. A thread write SHALL remind again when its arguments or a body file's content changed.

#### Scenario: Second commit and push in one repository
- **WHEN** `git commit -m 'one' && git push` has nudged, and the same session runs `git commit -m 'two' && git push` in that repository
- **THEN** the second call exits 0 with no output

#### Scenario: Another repository, thread or session
- **WHEN** a push or a `gh pr edit 12 -R o/r` has nudged, and a later call pushes to another repository, edits pull request 13, or repeats the command in a new session
- **THEN** that call exits 0 with a nudge

#### Scenario: New text on a known thread
- **WHEN** `gh pr comment 12 -R o/r --body one` or `gh pr edit 12 -R o/r --title one` has nudged, and the session runs the same command with `two`
- **THEN** that call exits 0 with a nudge

#### Scenario: Body file unchanged, then edited
- **WHEN** `gh pr edit 12 -R o/r --body-file b.md` has nudged and runs again in the session
- **THEN** it exits 0 with no output while `b.md` is unchanged, and with a nudge once `b.md` has different content

### Requirement: Overshare reminder per agent
`warn-overshare` SHALL record a reminder for the agent that saw it, so a reminder shown to a subagent MUST NOT silence the main thread, and one shown to the main thread MUST NOT silence a subagent.

#### Scenario: Subagent, then main thread
- **WHEN** a subagent's `git push` has nudged, and the main thread of the same session runs `git push` in that repository
- **THEN** the main thread's call exits 0 with a nudge

### Requirement: Overshare reminder without a readable destination
`warn-overshare` SHALL remind every time when it cannot read every destination of the command exactly, when the payload carries no session id or working directory, and when its session state cannot be read or written. A write to `/docs/field-reports/` SHALL remind every time. A call silenced by `CADENCE_SKIP_OVERSHARE_AUDIT=1` MUST NOT count as a reminder.

#### Scenario: Destination not readable
- **WHEN** `gh pr create --title t`, `gh pr comment 12 --body hi` (no `-R`), `gh pr comment 12 -R o/r --body "$MSG"`, `gh api repos/o/r/issues -f body=x`, `ssh host git push`, `git push "$REMOTE"` or `gh pr edit 12 --body-file -` runs twice in a session
- **THEN** each call exits 0 with a nudge

#### Scenario: Session state not readable
- **WHEN** the marker directory cannot be created or the marker for the destination is not a regular file, and `git push` runs twice in a session
- **THEN** each call exits 0 with a nudge
