## ADDED Requirements

### Requirement: Merge gate reads forgectl's snapshot
`cadence-hooks guardrails guard-gh-merge` SHALL act only on a `gh pr merge` that the shared merge matcher pins to one PR number in the repository of the checkout's `origin` remote on github.com. For that PR it SHALL run `forgectl events state <owner/repo#N> --json` and judge the answer only when it names the same PR.

#### Scenario: PR in another repository
- **WHEN** the command is `gh pr merge 7 -R someone/else` and origin is `o/r`
- **THEN** the hook exits 0 with no output and runs no forgectl command

### Requirement: Merge gate blocks on facts it read
With a snapshot of an open PR polled under 10 minutes ago, the gate SHALL block when the check rollup at the head is `FAILURE`, `ERROR`, `PENDING` or `EXPECTED`; when no cadence-review marker counts at the head; when a marker there reports critical or open important findings; when the PR carries `CITL`; or when `--match-head-commit` does not match the head (see below). The block message SHALL name each such fact on its own line. A PR with no check rollup SHALL NOT be blocked for its checks.

#### Scenario: Red checks
- **WHEN** the snapshot says checks at the head are `FAILURE` and a clean marker counts at the head
- **THEN** the merge is blocked and the message says `checks at the head are FAILURE`

### Requirement: Merge gate counts only open important findings
The gate SHALL block when the snapshot's `crit` is above 0. When its `imp` is above 0 and `crit` is 0, it SHALL read the PR's reviews from github.com and block only if a marker with findings at that head is still its reviewer's newest. When it cannot read them, the head moved, or no marker there reports findings, it SHALL allow with a nudge unless another fact blocks.

#### Scenario: Open important finding
- **WHEN** the snapshot's marker at the head has `imp` 1, it is that reviewer's newest, and nothing else is wrong
- **THEN** the merge is blocked and the message says `a review at the head has open important findings`

#### Scenario: Finding cleared at the same head
- **WHEN** the snapshot says `imp` 1 and the same reviewer has since posted a clean marker at that head, alone or joined with another
- **THEN** the hook exits 0 with no output

#### Scenario: Reviews unreadable
- **WHEN** the snapshot says `imp` 1 and `gh` fails
- **THEN** the merge is allowed and a nudge says to check each reviewer's newest marker

### Requirement: Merge gate reads --match-head-commit as a prefix
A `--match-head-commit` value of 7 to 40 hex digits SHALL count as a failed fact when the head does not start with it, compared without case. Any other value SHALL be skipped.

#### Scenario: Abbreviated head
- **WHEN** `--match-head-commit` names the first 7 digits of the head
- **THEN** that fact passes

### Requirement: Merge gate judges only a named PR in origin
A `gh pr merge` that names no PR, or whose `--repo` or URL names a repository other than origin, SHALL be allowed with no output. The guard does not resolve the current branch's PR.

#### Scenario: Bare merge
- **WHEN** the command is `gh pr merge --squash`
- **THEN** it is allowed with no output

### Requirement: Merge gate reads the REST merge call
The gate SHALL judge the one `gh api` call in a command whose method is `PUT` and whose endpoint is `repos/<owner>/<repo>/pulls/<N>/merge` with a literal owner, repo and number, or with gh's `{owner}/{repo}` placeholders, which name origin. Its `sha` field SHALL be judged as `--match-head-commit` is.

#### Scenario: REST merge on red checks
- **WHEN** the command is `gh api -X PUT repos/o/r/pulls/7/merge` and the snapshot says checks at the head are `FAILURE`
- **THEN** the merge is blocked and the message names `o/r#7`

### Requirement: Merge gate allows a REST merge it cannot read
A `gh api` merge SHALL be allowed with no output when its repo or number is not literal, when the command names a host or sets `GH_REPO`, when it holds two such calls, or when it carries `--help`.

#### Scenario: Number in a variable
- **WHEN** the command is `gh api -X PUT repos/o/r/pulls/$n/merge`
- **THEN** the hook exits 0 with no output

### Requirement: Merge gate is on the confirm tier
A block SHALL pass once on an identical second attempt in the same session, recorded as `confirmed`, keyed on the PR and the whole command.

#### Scenario: Deliberate retry
- **WHEN** the same `gh pr merge 7 --merge` is retried right after its block
- **THEN** it is allowed once

### Requirement: Merge gate allows what it cannot read
The gate SHALL allow with no output for `--auto` or `--disable-auto`, a PR that is not open, no forgectl on PATH, no snapshot (forgectl exits 3), or a timeout. It SHALL allow with a nudge naming `forgectl events poll --once` when the snapshot is older than 10 minutes, has an unreadable time or check state, names no head, or does not parse.

#### Scenario: Stale snapshot
- **WHEN** the snapshot says checks failed but was polled 11 minutes ago
- **THEN** the merge is allowed and a nudge says the checks were not checked
