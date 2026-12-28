## MODIFIED Requirements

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

## ADDED Requirements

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
