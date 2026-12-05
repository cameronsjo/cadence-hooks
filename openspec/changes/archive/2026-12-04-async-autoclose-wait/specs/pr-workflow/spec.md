## MODIFIED Requirements

### Requirement: Advisory only
Every hook in this capability SHALL leave its command unblocked. Each SHALL exit 0, silent or with an additionalContext nudge, except `verify-pr-autoclose-wait`, which MAY exit 2 to hand Claude a stderr report. A hook that cannot read what it needs (a failed `git` or `gh` call, a timeout, unparseable JSON, an unresolvable PR) SHALL stay silent unless a requirement below names a nudge or report for it. Every hook here SHALL honour `CADENCE_DISABLE` and `CADENCE_BYPASS=1`; none is protected.

#### Scenario: gh failure during a flip check
- **WHEN** `gh pr ready 5` runs and the hook's `gh` lookup of PR 5 fails
- **THEN** `warn-unreviewed-ready-flip` and `warn-stale-pr-body` exit 0 with no output

### Requirement: Auto-close verification and straggler close
`verify-pr-autoclose` (PostToolUse, Bash) SHALL, after `gh pr create`, read the PR at the URL gh printed and nudge when a closing reference names an issue that is CLOSED or unreadable. On `gh pr merge` it SHALL exit 0 without running `git` or `gh`.

#### Scenario: Merge on the sync half
- **WHEN** `gh pr merge 7` runs
- **THEN** `verify-pr-autoclose` exits 0 with no output and spawns no process

## ADDED Requirements

### Requirement: Merge auto-close wait in the background
`verify-pr-autoclose-wait` (PostToolUse, Bash, wired `asyncRewake`) SHALL act only after `gh pr merge` of a PR GitHub reports MERGED within 10 minutes in `origin`'s repository. It SHALL resolve the PR from the payload's command and cwd once, before any wait, then check the referenced issues every 2 s with one `gh api graphql` call for up to `GH_AUTOCLOSE_WAIT_SECONDS` (default 10, at most 15), and stop silently when all read CLOSED. Its whole flow SHALL stop within 25 s.

#### Scenario: GitHub closed every ref
- **WHEN** `gh pr merge 7` succeeds, PR 7's body says `Closes #3`, and issue 3 reads CLOSED at the first poll
- **THEN** `verify-pr-autoclose-wait` closes nothing and exits 0 with no output after one 2 s wait

#### Scenario: Failed merge
- **WHEN** `gh pr merge 7` ran but GitHub reports PR 7 as OPEN
- **THEN** `verify-pr-autoclose-wait` closes nothing and exits 0 with no output

### Requirement: Straggler close and report
At the end of the wait, `verify-pr-autoclose-wait` SHALL check each ref again and, unless `CADENCE_BYPASS=1` or a `CADENCE_DISABLE` naming it reads as set then, close each one still OPEN with a comment citing the PR and commit. It SHALL exit 2 with a stderr message naming only PR and issue numbers when it closed a straggler, when a ref is still open or unreadable, or when the budget ran out first; otherwise, and on its own fault, it SHALL exit 0. PR body text MUST NOT reach the message.

#### Scenario: Straggler after merge
- **WHEN** `gh pr merge 7 --squash` succeeds, PR 7's body says `Closes #3`, and issue 3 is still OPEN after the wait
- **THEN** `verify-pr-autoclose-wait` closes issue 3 with the commit-citing comment and exits 2 with `closed 1 straggler issue(s) for PR #7: #3` on stderr

#### Scenario: Bypass before the close
- **WHEN** `CADENCE_BYPASS=1` reads as set when the wait ends
- **THEN** `verify-pr-autoclose-wait` closes nothing and exits 0
