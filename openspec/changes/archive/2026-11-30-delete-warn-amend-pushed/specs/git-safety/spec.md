## REMOVED Requirements

### Requirement: Amend of a published commit
**Reason**: The hook was never wired: the cadence-guardrails wiring PR named in cameronsjo/cadence-hooks#610 did not land, so it has not run in any session.
**Migration**: None. `cadence git-safety` still nudges on every `git commit --amend` ("Milder history edits nudge").

### Requirement: Amend check follows only provable directories
**Reason**: The hook was never wired: the cadence-guardrails wiring PR named in cameronsjo/cadence-hooks#610 did not land, so it has not run in any session.
**Migration**: None. `cadence git-safety` still nudges on every `git commit --amend` ("Milder history edits nudge").
