## ADDED Requirements

### Requirement: No straggler close off the default branch
GitHub applies closing keywords only on a merge into the repository's default branch. `verify-pr-autoclose-wait` SHALL read the merged PR's base branch and the repository's default branch, and when they differ, or either cannot be read, it SHALL wait on nothing, close nothing and exit 0 with no output.

#### Scenario: Stacked PR merged into a feature branch
- **WHEN** `gh pr merge 7` succeeds, PR 7's base is `feat/a`, the default branch is `main`, its body says `Closes #3`, and issue 3 is OPEN
- **THEN** `verify-pr-autoclose-wait` closes nothing and exits 0 with no output
