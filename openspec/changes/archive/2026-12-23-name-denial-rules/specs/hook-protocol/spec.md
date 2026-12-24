## ADDED Requirements

### Requirement: Denial rows name their rule
Each `denials.jsonl` row SHALL have a `rule` field holding the name of the rule that produced its `decision`, or null when the hook names none. A name SHALL be short kebab-case, unique within its hook, and a fixed string in the source; it MUST NOT be built from the payload. `git-safety` and `warn-overshare` SHALL name a rule on every block and nudge.

#### Scenario: Block by a named rule
- **WHEN** `cadence git-safety` blocks `git push --force origin main` or `git push origin +main`
- **THEN** the row has `"decision":"deny"` and `"rule":"force-push-protected"`

#### Scenario: Several rules in one command
- **WHEN** `cadence git-safety` judges `git rebase main && git reset --hard`
- **THEN** the row has the block's rule, `reset-hard`

#### Scenario: Several targets
- **WHEN** one call has several targets and they get different decisions
- **THEN** the row has the rule of the decision that won

#### Scenario: Hook that names no rules
- **WHEN** `cadence prevent-secret-leaks` blocks `cat .env`
- **THEN** the row has `"rule":null`
