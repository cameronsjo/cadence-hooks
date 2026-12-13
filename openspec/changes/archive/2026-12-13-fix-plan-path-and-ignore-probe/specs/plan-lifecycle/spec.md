## MODIFIED Requirements

### Requirement: Session-start tick advice follows git
The `session start` plans block SHALL close by telling the reader to tick the plan in the commit that lands the work. One `git check-ignore` call SHALL ask about every listed plan in a configured plans folder. An ignored plan MUST NOT get the commit advice: the block SHALL name its folder as gitignored when every listed plan there is ignored, and its path otherwise. `docs/plans/` is never probed.

#### Scenario: Plans folder is gitignored
- **WHEN** `CADENCE_PLANS_DIR` is a gitignored `.claude/plans` holding the only in-flight plan
- **THEN** the start nudge contains `.claude/plans/ is gitignored` and not `in the commit`

#### Scenario: Gitignored folder beside docs/plans
- **WHEN** a gitignored `.claude/plans` and `docs/plans/` each hold an in-flight plan
- **THEN** the start nudge keeps `Tick the plan in the commit that lands the work.` and adds `Plans in .claude/plans/ are gitignored`

#### Scenario: Tracked plan beside an ignored one
- **WHEN** a gitignored `.claude/plans` holds a force-added, tracked in-flight plan that sorts first and an ignored in-flight plan `2026-11-02-b-local.md`
- **THEN** the start nudge keeps `Tick the plan in the commit that lands the work.` and adds `.claude/plans/2026-11-02-b-local.md is gitignored`
