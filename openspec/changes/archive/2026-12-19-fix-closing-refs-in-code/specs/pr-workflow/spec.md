## MODIFIED Requirements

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
