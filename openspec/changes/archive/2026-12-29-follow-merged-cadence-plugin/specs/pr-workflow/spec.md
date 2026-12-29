## MODIFIED Requirements

### Requirement: Polish security-arm verdicts
When the branch's diff against `origin/main` touches code, `nudge-polish-before-pr` SHALL nudge, naming the gap, when the marker says the security arm was skipped (including a `docs`-scope pass), ran under a model family other than Opus, ran with no family attested, or when the marker records no arm roster. A current marker with none of these gaps SHALL allow silently. A branch that touches no code SHALL not draw these nudges.

#### Scenario: Polished ship
- **WHEN** `gh pr ready` runs on a code branch whose marker records `security=ran` by `opus` and whose digest matches the working tree
- **THEN** the hook exits 0 with no output

#### Scenario: Security arm skipped
- **WHEN** the marker records `security=skipped` and the branch diff touches code
- **THEN** the hook nudges that the SECURITY arm did not run and names `cadence:security-reviewer`

#### Scenario: Wrong family
- **WHEN** the marker records `security=ran` with `--arm-model security=sonnet` on a code branch
- **THEN** the hook nudges that family `sonnet` does not satisfy the Opus-family requirement
