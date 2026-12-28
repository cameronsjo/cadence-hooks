## MODIFIED Requirements

### Requirement: Overshare audit triggers
`cadence warn-overshare` SHALL nudge, never block, with a `Pre-ship audit:` message to check outgoing content for personal context (health, relationships, non-technical biography). It fires on a Bash command with `git push` or a posting segment as `redact-external-content` defines it (not `git commit`, a `gh api` write with no prose field, or `gh pr merge` with no new text), and on a Write, Edit or MultiEdit to a `/docs/field-reports/` path. Reads, views and listings MUST be allowed.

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

#### Scenario: Merge with no new text
- **WHEN** a Bash call runs `gh pr merge 5 --squash --delete-branch` or `gh pr merge 5 -R o/r --match-head-commit <sha>`
- **THEN** the hook exits 0 with no output

#### Scenario: Merge that carries text
- **WHEN** a `gh pr merge` has `--body`, `--body-file`, `--subject` or a short form of one, a flag the hook does not know, or a variable after the PR selector
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Merge beside a push or a post
- **WHEN** a Bash call runs `gh pr merge 5 --squash && gh pr comment 5 --body done`
- **THEN** the hook exits 0 with a nudge containing `overshare`

## ADDED Requirements

### Requirement: Overshare git commands before a push
`warn-overshare` SHALL still read a push's destination exactly when the git commands before it in the same command are only `add`, `commit`, `diff`, `fetch`, `log`, `ls-remote`, `merge`, `merge-base`, `push`, `rev-list`, `rev-parse`, `show` or `status`. Any other git command there MUST make the destination unreadable, so the push reminds.

#### Scenario: Merge from main, then push
- **WHEN** a push has nudged in a repository, and the session runs `git fetch origin && git merge origin/main && git push` there
- **THEN** that call exits 0 with no output

#### Scenario: Remote changed, then push
- **WHEN** a push has nudged in a repository, and the session runs `git remote set-url origin <url> && git push` there
- **THEN** that call exits 0 with a nudge
