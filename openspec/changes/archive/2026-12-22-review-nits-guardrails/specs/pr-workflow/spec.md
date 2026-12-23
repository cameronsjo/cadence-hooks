## MODIFIED Requirements

### Requirement: No straggler close off the default branch
GitHub applies closing keywords only on a merge into the repository's default branch. `verify-pr-autoclose-wait` SHALL read the merged PR's base branch and the repository's default branch, and when they differ or the base cannot be read, it SHALL wait on nothing, close nothing and exit 0 with no output. When the default branch cannot be read, it SHALL close nothing and say which refs it did not check.

#### Scenario: Stacked PR merged into a feature branch
- **WHEN** `gh pr merge 7` succeeds, PR 7's base is `feat/a`, the default branch is `main`, its body says `Closes #3`, and issue 3 is OPEN
- **THEN** `verify-pr-autoclose-wait` closes nothing and exits 0 with no output

#### Scenario: Default branch unreadable
- **WHEN** `gh pr merge 7` succeeds, PR 7's base is `main`, its body says `Closes #3`, and `gh repo view` fails
- **THEN** `verify-pr-autoclose-wait` closes nothing and its message names PR 7, issue 3 and the unread default branch

### Requirement: Closing keyword reminder reads the PR's own body file
`warn-pr-issue-link` SHALL read only the `--body-file`/`-F` of the `gh pr create` segment, never a `-F` of another command in the same Bash call. It SHALL resolve a relative body-file path against the payload `cwd` and any `cd` before that segment. A closing keyword typed anywhere in the command SHALL count, except one in a `git commit` segment, which counts only when the body may come from the commit (`--fill`, or a `git log`/`git show` in the command).

#### Scenario: Commit message file before the create
- **WHEN** the command is `git commit -F msg.txt && gh pr create --title t --body-file body.md`, `msg.txt` has no closing keyword and `body.md` says `Closes #5`
- **THEN** the hook exits 0 with no output

#### Scenario: Relative body file after a cd
- **WHEN** the payload cwd holds `sub/body.md` saying `Closes #6` and the command is `cd sub && gh pr create --title t -F body.md`
- **THEN** the hook exits 0 with no output

#### Scenario: Body built earlier in the command
- **WHEN** the command is `BODY="Closes #5"; gh pr create --title t --body "$BODY"`, or `echo "Closes #5" >> body.md && gh pr create --title t -F body.md`
- **THEN** the hook exits 0 with no output

#### Scenario: Keyword only in a commit message
- **WHEN** the command is `git commit -m "Fixes #3" && gh pr create --title t --body "tidy"`
- **THEN** the hook nudges that the PR body has no closing keyword

#### Scenario: Commit message fed by a heredoc
- **WHEN** the command is `git commit -F - <<'EOF'`, a body line `Fixes #3`, `EOF`, then `gh pr create --title t --body tidy`
- **THEN** the hook exits 0 with no output, since a heredoc body is in no segment and counts like other text in the command
