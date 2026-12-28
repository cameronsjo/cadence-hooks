# pr-workflow Specification

## Purpose
PR workflow is the set of advisory hooks and the one CLI action that sit on a pull request's path from create to merge: the polish gate `cadence-hooks cadence nudge-polish-before-pr` and its marker writer `cadence-hooks cadence record-polish`, `cadence-hooks cadence warn-docs-update`, `cadence-hooks cadence warn-changelog-entry`, `cadence-hooks guardrails warn-pr-issue-link`, `cadence-hooks guardrails verify-pr-autoclose`, `cadence-hooks guardrails verify-pr-autoclose-wait`, `cadence-hooks guardrails warn-gh-merge-preflight`, `cadence-hooks guardrails warn-unreviewed-ready-flip`, `cadence-hooks guardrails warn-stale-pr-body` and `cadence-hooks guardrails warn-post-provenance`.

## Requirements

### Requirement: Advisory only
Every hook in this capability SHALL leave its command unblocked. Each SHALL exit 0, silent or with an additionalContext nudge, except `verify-pr-autoclose-wait`, which MAY exit 2 to hand Claude a stderr report. A hook that cannot read what it needs (a failed `git` or `gh` call, a timeout, unparseable JSON, an unresolvable PR) SHALL stay silent unless a requirement below names a nudge or report for it. Every hook here SHALL honour `CADENCE_DISABLE` and `CADENCE_BYPASS=1`; none is protected.

#### Scenario: gh failure during a flip check
- **WHEN** `gh pr ready 5` runs and the hook's `gh` lookup of PR 5 fails
- **THEN** `warn-unreviewed-ready-flip` and `warn-stale-pr-body` exit 0 with no output

### Requirement: Polish ship anchors
`nudge-polish-before-pr` (PreToolUse, Bash) SHALL judge only a ship anchor: `gh pr ready`, a `gh pr create` without `--draft`/`-d`, or a bare `gh pr merge` naming no PR number, URL, branch, `-R`/`--repo` or `GH_REPO=`. Every other command SHALL be silent. Each anchor in a command SHALL be judged in the checkout that owns its branch, and the sharpest verdict SHALL win, so a polished first ship cannot vouch for a second.

#### Scenario: Draft create
- **WHEN** the command is `gh pr create --draft --title wip`
- **THEN** the hook exits 0 with no output

#### Scenario: Merge naming its PR
- **WHEN** the command is `gh pr merge 42 --squash`
- **THEN** `nudge-polish-before-pr` exits 0 with no output

### Requirement: Polish marker verdicts
`nudge-polish-before-pr` SHALL look up the polish marker for the anchor's repository and branch. It SHALL nudge with `No polish recorded for this branch` when no marker exists or the marker is older than 30 days (naming the expiry), and SHALL nudge on any branch when the marker's recorded change-set digest differs from a digest of the live working tree. A marker recording a dispositioned skip SHALL satisfy the gate and echo its reason. It MUST NOT compare commit SHAs.

#### Scenario: Unpolished ship
- **WHEN** `gh pr ready` runs on a branch with no polish marker
- **THEN** the hook exits 0 with a nudge starting `No polish recorded for this branch` that names `/polish` and the `record-polish` command

#### Scenario: Moved change set
- **WHEN** a marker was recorded and a later commit changed a code file on the branch
- **THEN** the hook nudges that the reviewed change set has moved and names `record-polish --fresh` or re-running `/polish`

### Requirement: Polish security-arm verdicts
When the branch's diff against `origin/main` touches code, `nudge-polish-before-pr` SHALL nudge, naming the gap, when the marker says the security arm was skipped (including a `docs`-scope pass), ran under a model family other than Opus, ran with no family attested, or when the marker records no arm roster. A current marker with none of these gaps SHALL allow silently. A branch that touches no code SHALL not draw these nudges.

#### Scenario: Polished ship
- **WHEN** `gh pr ready` runs on a code branch whose marker records `security=ran` by `opus` and whose digest matches the working tree
- **THEN** the hook exits 0 with no output

#### Scenario: Security arm skipped
- **WHEN** the marker records `security=skipped` and the branch diff touches code
- **THEN** the hook nudges that the SECURITY arm did not run and names `cadence-forge:security-reviewer`

#### Scenario: Wrong family
- **WHEN** the marker records `security=ran` with `--arm-model security=sonnet` on a code branch
- **THEN** the hook nudges that family `sonnet` does not satisfy the Opus-family requirement

### Requirement: Polish cannot-check and degraded states
`nudge-polish-before-pr` SHALL nudge with `Can't check polish for this PR` when the anchor names a repository that is not a remote of the checkout, a fork head, a head checked out nowhere, or conflicting heads, and when the cwd is in no repository; it MUST NOT give the clean allow in those cases. When the marker directory is not the private per-user one, it SHALL decide on marker presence alone, without reading the arm roster, and SHALL add a note naming the directory.

#### Scenario: Ship for another repository
- **WHEN** `gh pr create -R someone/other --title t` runs in a checkout with no remote for `someone/other`
- **THEN** the hook exits 0 with a `Can't check polish for this PR` nudge

### Requirement: Recording polish
`cadence-hooks cadence record-polish` is a CLI action, not a hook. It SHALL write a polish marker in the private marker directory (a per-user subdirectory of `CADENCE_MARKER_DIR` when set non-empty), keyed on the repository's shared git directory and the branch, so every worktree of the repository resolves it, and SHALL record a digest of the working tree's change set. It SHALL default to the current repository and branch, overridable with `--repo-root` and `--branch`.

#### Scenario: Record after a pass
- **WHEN** `cadence-hooks cadence record-polish --arm security=ran --arm-model security=opus` runs on branch `feat/x`
- **THEN** it exits 0 and a later `gh pr ready` on `feat/x` from any worktree of the repository is satisfied

#### Scenario: Detached HEAD
- **WHEN** `record-polish` runs with a detached HEAD and no `--branch`
- **THEN** it exits 1 and writes nothing

### Requirement: Polish record options and exit codes
`record-polish` SHALL accept `--scope full|code|docs`, repeatable `--arm NAME=STATE`, `--arm-model NAME=FAMILY` and `--arm-report NAME=PATH` (each only beside `--arm` for that name), `--fresh` to replace rather than merge the prior roster, and `--skip <reason>` alone. It MUST exit 0 when a marker was written, 1 when nothing was written or on an unknown flag, and 2 on any other usage error. `CADENCE_DISABLE` MUST NOT affect it; under `CADENCE_BYPASS=1` it SHALL exit 0 writing nothing.

#### Scenario: Unknown scope
- **WHEN** `record-polish --scope everything` runs
- **THEN** it exits 2 and writes nothing

#### Scenario: Skip combined with arms
- **WHEN** `record-polish --skip "dnsmasq line only" --arm security=ran` runs
- **THEN** it exits 2 and writes nothing

### Requirement: Docs nudge
`warn-docs-update` (PreToolUse, Bash) SHALL nudge on `gh pr create` or `gh pr new` when the branch's diff against `origin/main` (else `origin/master`) changes a code file and none of `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md` or `docs/`, listing the doc files to review and noting dependency-manifest and public-API changes. A branch with no code change, or with a doc change, SHALL be silent.

#### Scenario: Code without docs
- **WHEN** `gh pr create --title t` runs and the branch changed only `src/lib.rs`
- **THEN** `warn-docs-update` nudges with `code file(s) changed but no documentation updated`

### Requirement: Changelog nudge
`warn-changelog-entry` (PreToolUse, Bash) SHALL nudge on polish ship anchors when the diff against the PR's base (`--base`, `gh pr view`, or tracked upstream, else `origin/main`/`origin/master`) omits an owed changelog. If any `plugins/*/CHANGELOG.md` is tracked at that base, each changed plugin owes its own (excluding `plugins/<name>/{docs,scripts}/`) and root edits MUST NOT satisfy it; else a tracked root `CHANGELOG.md` is owed. No tracked changelog or an empty diff SHALL be silent.

#### Scenario: Monorepo plugin change
- **WHEN** `gh pr ready` runs, the repo tracks `plugins/a/CHANGELOG.md`, and the branch changed `plugins/a/skills/s/SKILL.md` and the root `CHANGELOG.md` only
- **THEN** `warn-changelog-entry` nudges naming `plugins/a/CHANGELOG.md`

#### Scenario: Stacked PR
- **WHEN** `gh pr ready 1` runs on `stack-top` based on `stack-base`, `stack-base` changed `plugins/lower/` without a changelog, and `stack-top` changed `plugins/upper/` and `plugins/upper/CHANGELOG.md`
- **THEN** `warn-changelog-entry` diffs against `stack-base` and exits 0 with no output

#### Scenario: Repository with no changelog
- **WHEN** `gh pr ready` runs in a repository that tracks no `CHANGELOG.md` anywhere
- **THEN** `warn-changelog-entry` exits 0 with no output

### Requirement: Changelog entry kept as a file
This narrows "Changelog nudge" when the PR's base tracks a root `changes/README.md`. Where the root `CHANGELOG.md` is owed, a file the branch adds under `changes/` SHALL satisfy it; where `plugins/<name>/CHANGELOG.md` is owed, a file added under `changes/<name>/` SHALL satisfy it. When neither is present, the nudge SHALL name that folder. Edits to `changes/README.md` or to an entry already tracked at the base MUST NOT satisfy it.

#### Scenario: Entries kept as files under changes/
- **WHEN** `gh pr create` runs, the base tracks a root `CHANGELOG.md` and `changes/README.md`, and the branch changed `src/main.rs` and added `changes/print-a-line.md`
- **THEN** `warn-changelog-entry` exits 0 with no output

#### Scenario: Fragment repository without an entry
- **WHEN** `gh pr create` runs, the base tracks a root `CHANGELOG.md` and `changes/README.md`, and the branch changed only `src/main.rs`
- **THEN** `warn-changelog-entry` nudges naming `changes/`

#### Scenario: Monorepo entry kept under changes/<plugin>/
- **WHEN** `gh pr ready` runs, the base tracks `plugins/a/CHANGELOG.md` and `changes/README.md`, and the branch changed `plugins/a/skills/s/SKILL.md` only
- **THEN** `warn-changelog-entry` nudges naming `changes/a/`, and adding `changes/a/note.md` to the branch silences it

### Requirement: Closing keyword reminder
`warn-pr-issue-link` (PreToolUse, Bash) SHALL nudge on `gh pr create` when neither the command text nor the `--body-file`/`-F` file's contents hold a closing keyword (`close`, `closes`, `closed`, `fix`, `fixes`, `fixed`, `resolve`, `resolves`, `resolved`, any case) followed by an issue reference. A keyword inside a larger word (`discloses #2`) MUST NOT count. An unreadable body file SHALL be silent. The nudge SHALL say that a PR with no issue can carry on.

#### Scenario: Linked PR
- **WHEN** the command is `gh pr create --title x --body "Closes #12"`
- **THEN** the hook exits 0 with no output

#### Scenario: Unlinked PR
- **WHEN** the command is `gh pr create --title x --body "no link here"`
- **THEN** the hook nudges `PR body has no closing keyword`

### Requirement: Auto-close verification and straggler close
`verify-pr-autoclose` (PostToolUse, Bash) SHALL, after `gh pr create`, read the PR at the URL gh printed and nudge when a closing reference names an issue that is CLOSED or unreadable. On `gh pr merge` it SHALL exit 0 without running `git` or `gh`. A closing reference inside an HTML comment, a fenced code block or an inline code span MUST NOT count, in this hook or in `verify-pr-autoclose-wait`, because GitHub does not read one there.

#### Scenario: Merge on the sync half
- **WHEN** `gh pr merge 7` runs
- **THEN** `verify-pr-autoclose` exits 0 with no output and spawns no process

#### Scenario: Closing keyword in a comment or code
- **WHEN** a merged PR's body is ``<!-- e.g. Closes #123 --> Example: `Closes #12` `` and issues 12 and 123 are OPEN
- **THEN** neither hook reads a closing reference, and neither issue is closed

#### Scenario: Code between a keyword and a number
- **WHEN** a merged PR's body says ``Fixes `memory-guard` #12 regression`` and issue 12 is OPEN
- **THEN** neither hook reads a closing reference, and issue 12 is not closed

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

### Requirement: Unreviewed ready flip
`warn-unreviewed-ready-flip` (PreToolUse, Bash) SHALL nudge on `gh pr ready` or `gh pr merge` when the PR head has no reviewed signal: an APPROVED review on that head by a human other than the author, or a review whose first line, untrimmed, is `<!-- cadence-review: <reviewer> head=<40-hex SHA> crit=0 imp=0 -->` naming the current head. It SHALL also nudge when a reviewer's latest decisive review is CHANGES_REQUESTED, naming the dismissal command.

#### Scenario: Clean marker at head
- **WHEN** `gh pr ready 5` runs and a review on PR 5 has first line `<!-- cadence-review: pr-reviewer head=<current head> crit=0 imp=0 -->`
- **THEN** the hook exits 0 with no output

#### Scenario: Marker for an older head
- **WHEN** the only clean marker names a SHA that is not PR 5's current head
- **THEN** the hook nudges `PR #5 is not reviewed at head <short sha>`

### Requirement: Which review marker counts
In `warn-unreviewed-ready-flip`, a clean marker SHALL count only when the account `gh` is signed in as wrote it and `<reviewer>`, or one of its `+`-joined seats, is `pr-reviewer` or `security-reviewer`, optionally with a `cadence` or `cadence-forge` prefix or a `-generic` suffix. When a clean marker at the head names only other seats, or came from another account, the nudge SHALL say so and MUST NOT echo the name.

#### Scenario: Clean marker from a specialist only
- **WHEN** the only marker at PR 5's head is `<!-- cadence-review: agent-experience-reviewer head=<current head> crit=0 imp=0 -->`
- **THEN** the hook nudges that only a `pr-reviewer` or `security-reviewer` marker counts as a code review

#### Scenario: Combined marker with a code seat
- **WHEN** the only marker at PR 5's head is clean and names `agent-experience-reviewer+pr-reviewer`
- **THEN** the hook exits 0 with no output

#### Scenario: Clean marker from another account
- **WHEN** the only marker at PR 5's head is clean, names `pr-reviewer`, and was posted by an account other than the one `gh` is signed in as
- **THEN** the hook nudges that only markers posted by the signed-in account count

### Requirement: Flip PR resolution
The flip checks (`warn-unreviewed-ready-flip`, `warn-stale-pr-body`) SHALL resolve the PR as gh would: a URL, a number with `-R` or in the cwd's repository, or a branch or no selector through `gh pr view`. They MUST NOT send a request to a host other than `github.com` or `origin`'s host, and SHALL stay silent for such a host, a repo flag with no selector, conflicting repo values or an unreadable selector. The unreviewed nudge SHALL say a marker posted earlier in the same command is not seen.

#### Scenario: Enterprise host named in the command
- **WHEN** the command is `gh pr ready https://ghe.example.com/o/r/pull/5` and `origin` is on `github.com`
- **THEN** both flip checks exit 0 with no output and make no request

### Requirement: Misplaced review marker
`warn-unreviewed-ready-flip` SHALL nudge on `gh pr review` when its inline `--body` or on-disk `--body-file` carries `head=<40 hex>`, `crit=` and `imp=` but its first line is not a well-formed `cadence-review` marker, giving the marker line to paste prefilled with the body's own head and counts. It MUST NOT call `gh` for this check and SHALL be silent when the first line already parses or the body cannot be read.

#### Scenario: Marker values in the summary
- **WHEN** the command is `gh pr review 3 --comment --body "summary: head=<40 hex> crit=1 imp=0"`
- **THEN** the hook nudges with `<!-- cadence-review: <reviewer> head=<40 hex> crit=1 imp=0 -->` to place on the first line

### Requirement: Stale PR body at the flip
`warn-stale-pr-body` (PreToolUse, Bash) SHALL nudge on `gh pr ready` or `gh pr merge` when GitHub reports the PR body was never edited after creation (a title edit does not count) and at least one commit on the PR has a committer date after the PR was opened, naming the commit count and `gh pr edit <n> --body-file <file>`. It SHALL resolve the PR exactly as `warn-unreviewed-ready-flip` does, with the same host restriction.

#### Scenario: Placeholder body
- **WHEN** `gh pr ready 9` runs, PR 9's body was never edited, and 3 commits were made after it was opened
- **THEN** the hook nudges that the body has not been edited and the branch has gained 3 commits

#### Scenario: Refreshed body
- **WHEN** PR 9's body was edited after it was opened
- **THEN** the hook exits 0 with no output

### Requirement: No straggler close off the default branch
GitHub applies closing keywords only on a merge into the repository's default branch. `verify-pr-autoclose-wait` SHALL read the merged PR's base branch and the repository's default branch, and when they differ or the base cannot be read, it SHALL wait on nothing, close nothing and exit 0 with no output. When the default branch cannot be read, it SHALL close nothing and say which refs it did not check.

#### Scenario: Stacked PR merged into a feature branch
- **WHEN** `gh pr merge 7` succeeds, PR 7's base is `feat/a`, the default branch is `main`, its body says `Closes #3`, and issue 3 is OPEN
- **THEN** `verify-pr-autoclose-wait` closes nothing and exits 0 with no output

#### Scenario: Default branch unreadable
- **WHEN** `gh pr merge 7` succeeds, PR 7's base is `main`, its body says `Closes #3`, and `gh repo view` fails
- **THEN** `verify-pr-autoclose-wait` closes nothing and its message names PR 7, issue 3 and the unread default branch

### Requirement: Closing keyword reminder reads the PR's own body file
`warn-pr-issue-link` SHALL read only the `--body-file`/`-F` of the `gh pr create` segment, never a `-F` of another command in the same Bash call. It SHALL resolve a relative body-file path against the payload `cwd` and any `cd` before that segment. A closing keyword typed anywhere in the command SHALL count, except one in a commit message, which counts only when the body may come from the commit (`--fill`, or a `git log`/`git show` in the command).

#### Scenario: Commit message file before the create
- **WHEN** the command is `git commit -F msg.txt && gh pr create --title t --body-file body.md`, `msg.txt` has no closing keyword and `body.md` says `Closes #5`
- **THEN** the hook exits 0 with no output

#### Scenario: Relative body file after a cd
- **WHEN** the payload cwd holds `sub/body.md` saying `Closes #6` and the command is `cd sub && gh pr create --title t -F body.md`
- **THEN** the hook exits 0 with no output

#### Scenario: Body built earlier in the command
- **WHEN** the command is `BODY="Closes #5"; gh pr create --title t --body "$BODY"`, or `echo "Closes #5" >> body.md && gh pr create --title t -F body.md`
- **THEN** the hook exits 0 with no output

### Requirement: Which text is a commit message
For the closing keyword reminder, `warn-pr-issue-link` SHALL read as a commit message the text of a `git commit` segment and the body of a heredoc that feeds one: `git commit -F - <<EOF`, or `cat <<EOF | git commit -F -` when the `cat` writes no file.

#### Scenario: Keyword only in a commit message
- **WHEN** the command is `git commit -m "Fixes #3" && gh pr create --title t --body "tidy"`
- **THEN** the hook nudges that the PR body has no closing keyword

#### Scenario: Commit message fed by a heredoc
- **WHEN** the command is `git commit -F - <<'EOF'`, a body line `Fixes #3`, `EOF`, then `gh pr create --title t --body tidy`
- **THEN** the hook nudges that the PR body has no closing keyword

#### Scenario: Heredoc that writes the body file
- **WHEN** the command is `cat > body.md <<'EOF'`, a body line `Closes #5`, `EOF`, then `gh pr create --title t -F body.md`
- **THEN** the hook exits 0 with no output

### Requirement: Provenance format in posted bodies
`warn-post-provenance` (PreToolUse, Bash) SHALL nudge when a PR or issue body that `gh pr create`, `gh issue create`, `gh pr edit`, `gh issue edit` or the matching `gh api` POST or PATCH sends to an owned repo shows bare `Session-Id:` lines or `>>> Provenance`. Text in an HTML comment or a code block MUST NOT count. The nudge SHALL print this session's block in the right format. It MUST NOT block, and a body it cannot read draws nothing.

#### Scenario: Bare lines in an issue
- **WHEN** `gh issue create -R acme/app -t t --body-file b.md` runs, `acme` is an allowed owner, and `b.md` ends with a bare `Session-Id: abc` line
- **THEN** the hook exits 0 with a nudge holding `<!-- provenance`, this session's `Session-Id:` line and `-->`, and asks GitHub nothing

#### Scenario: Body on standard input
- **WHEN** `gh issue create -R acme/app -t t -F - <<'EOF'` passes the same lines in its heredoc
- **THEN** the hook nudges as it does for a file, and stays silent when the text is piped in or its heredoc holds an expansion

#### Scenario: Hidden block
- **WHEN** the same lines sit inside `<!-- provenance … -->`
- **THEN** the hook exits 0 with no output

#### Scenario: Repo that is not owned
- **WHEN** the target's owner is in neither `CADENCE_ALLOWED_OWNERS` nor `CADENCE_ALLOWED_REPOS`
- **THEN** the hook exits 0 with no output

### Requirement: Provenance check stays off uncertain targets
With no repo in the command, `warn-post-provenance` SHALL judge `GH_REPO` from its environment, else `origin`. It MUST stay silent and send no request when the command sets `GH_HOST=`, `GH_REPO=` or `--hostname`, when a `gh api` endpoint is a full URL, or when gh may use another remote than `origin` (an `upstream` or `github` remote, or a `gh repo set-default` that is not `origin`).

#### Scenario: Fork checkout
- **WHEN** `gh issue create -t t -b "$BODY"` posts bare lines from a checkout with an owned `origin` and an `upstream` remote
- **THEN** the hook exits 0 with no output

### Requirement: Provenance follows the squash setting
Before it nudges on a PR body, `warn-post-provenance` SHALL ask GitHub for the repo's `squash_merge_commit_message`. On `PR_BODY`, or when GitHub does not answer, bare lines MUST draw no nudge. The Linear form SHALL draw one either way, printing bare lines for `PR_BODY` and the hidden comment otherwise. A REST edit of `issues/N` SHALL first ask whether N is a PR. No other issue body, and no body without a fault, MUST cause a request.

#### Scenario: Squash takes the PR body
- **WHEN** a PR body ends with bare `Session-Id:` lines and the repo's setting is `PR_BODY`
- **THEN** the hook exits 0 with no output

#### Scenario: Squash takes the commit messages
- **WHEN** the same body goes to a repo whose setting is `COMMIT_MESSAGES`
- **THEN** the hook nudges with the hidden-comment block

### Requirement: Open findings in review markers
`warn-unreviewed-ready-flip` SHALL NOT count a clean marker while a reviewer has an open finding. It SHALL rank each reviewer's markers by the signed-in account by where their head sits in the PR's commits, and by post time only at the same head. A finding is open exactly when the top-ranked marker has `crit` or `imp` above 0. A joined marker speaks for each seat it names, and a plugin prefix or `-generic` suffix names the same seat.

#### Scenario: Another reviewer's finding
- **WHEN** PR 5's head has a clean `pr-reviewer` marker and a `security-reviewer` marker with `crit=0 imp=1`
- **THEN** the hook nudges that a reviewer's marker still reports `crit=0 imp=1`

#### Scenario: Finding from before a push
- **WHEN** the newest `security-reviewer` marker names an earlier head with `imp=1` and the current head has only a clean `pr-reviewer` marker
- **THEN** the hook nudges and names the earlier head

#### Scenario: Finding cleared at the same head
- **WHEN** a `security-reviewer` marker with `imp=1` is followed by a clean `security-reviewer` marker at the same head
- **THEN** the hook exits 0 with no output

#### Scenario: Late clean marker for an earlier head
- **WHEN** a `security-reviewer` marker with `imp=1` at the current head is followed by a clean `security-reviewer` marker naming an earlier head
- **THEN** the hook nudges

#### Scenario: Late clean marker for a head before the finding's
- **WHEN** a push follows a `security-reviewer` marker with `imp=1`, and that reviewer's later clean marker names a head before the finding's
- **THEN** the hook nudges

#### Scenario: Finding cleared at a later head, then a push
- **WHEN** a `security-reviewer` marker has `imp=1` at one head and a clean one names a later head, and a further push has a clean `pr-reviewer` marker at the current head
- **THEN** the hook exits 0 with no output

#### Scenario: Late finding for an earlier head
- **WHEN** clean `pr-reviewer` and `security-reviewer` markers at the current head are followed by a `security-reviewer` marker with `imp=1` naming an earlier head
- **THEN** the hook exits 0 with no output

### Requirement: Review markers at a removed head
A marker whose head is not in the PR's commits, as after a force push, SHALL rank below every marker at a known head. While a reviewer has no marker at a known head, that reviewer's newest marker at each unknown head SHALL count.

#### Scenario: Finding at a head a force push removed
- **WHEN** a `security-reviewer` marker with `imp=1` names a head that is no longer in the PR's commits, and that reviewer has no marker at a head that is
- **THEN** the hook nudges

#### Scenario: Removed head's finding, then a clean review
- **WHEN** a clean marker from that reviewer names a head that is in the PR's commits, and the current head has a clean `pr-reviewer` marker
- **THEN** the hook exits 0 with no output

### Requirement: Open findings nudge text
The open-findings nudge SHALL give each open marker's counts and head and MUST NOT echo the reviewer name. A non-author human APPROVED review on the head SHALL still count on its own, whatever the markers say.

#### Scenario: Human approval beside a finding
- **WHEN** a human other than the author approved PR 5's head and a `pr-reviewer` marker there has `imp=1`
- **THEN** the hook exits 0 with no output

### Requirement: Unknown review author
When GitHub's answer does not say whether the signed-in account wrote a review that carries a marker, `warn-unreviewed-ready-flip` SHALL exit 0 with no output from the flip check.

#### Scenario: Field missing
- **WHEN** a review with a marker comes back without `viewerDidAuthor`
- **THEN** the flip check gives no output
