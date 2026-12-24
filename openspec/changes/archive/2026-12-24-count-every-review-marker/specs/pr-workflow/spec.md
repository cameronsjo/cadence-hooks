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
`warn-unreviewed-ready-flip` SHALL NOT count a clean marker while a marker by the signed-in account, at any head, has `crit` or `imp` above 0 and its reviewer has not answered it. A reviewer's later marker SHALL answer an earlier one only when it names the same head or the current head. A joined marker speaks for each seat it names, and a plugin prefix or `-generic` suffix names the same seat.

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
- **WHEN** a push follows a `security-reviewer` marker with `imp=1`, and that reviewer's later clean marker names neither the finding's head nor the current one
- **THEN** the hook nudges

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
