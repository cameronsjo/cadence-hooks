## ADDED Requirements

### Requirement: Group refuses asyncRewake hooks
A hook listed in `registry::ASYNC_REWAKE_HOOKS` (today `verify-pr-autoclose-wait`) MUST NOT join a group. A group runs its members in the foreground and never renders the exit-2 stderr that wakes Claude, so such a member SHALL be skipped with a notice to wire it on its own with `asyncRewake: true`, while the others run.

#### Scenario: asyncRewake hook in a group
- **WHEN** `group guardrails/verify-pr-autoclose-wait guardrails/verify-pr-autoclose` receives a `gh pr merge 7` payload
- **THEN** only `verify-pr-autoclose` runs, and the notice for `verify-pr-autoclose-wait` says to wire it on its own with `asyncRewake: true`
