## ADDED Requirements

### Requirement: Session-start tick advice follows git
The `session start` plans block SHALL close by telling the reader to tick the plan in the commit that lands the work. When a listed plan sits in a configured plans folder that git ignores, the block MUST NOT give that folder's plans the commit advice, and SHALL name the folder as gitignored. `docs/plans/` is not probed, so a repo with no configured folder spawns no extra git process.

#### Scenario: Plans folder is gitignored
- **WHEN** `CADENCE_PLANS_DIR` is a gitignored `.claude/plans` holding the only in-flight plan
- **THEN** the start nudge contains `.claude/plans/ is gitignored` and not `in the commit`

#### Scenario: Gitignored folder beside docs/plans
- **WHEN** a gitignored `.claude/plans` and `docs/plans/` each hold an in-flight plan
- **THEN** the start nudge keeps `Tick the plan in the commit that lands the work.` and adds `Plans in .claude/plans/ are gitignored`
