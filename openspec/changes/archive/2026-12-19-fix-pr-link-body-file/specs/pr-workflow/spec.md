## ADDED Requirements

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
