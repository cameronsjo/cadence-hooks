## REMOVED Requirements

### Requirement: Retired alias hooks exit silently
**Reason**: No current plugin wiring calls `warn-curl-alias` or `warn-alias-parsing` (cameronsjo/cadence `b9ee4fd`, 2026-11-22), so the silent stubs have no caller left.
**Migration**: Update the cadence-guardrails plugin. An older pin that still calls them prints the version notice and never blocks.
