## Why

#1760: `redact-secret-output` is not in `PROTECTED_GUARDS`, so `CADENCE_DISABLE=redact-secret-output` (settable from a project's checked-in `.claude/settings.json`) turns masking off, and the next secret a command prints lands in the transcript unmasked. `redact-external-content` is protected for the same reason: one environment variable must not silently disarm leak protection.

## What Changes

- Add `redact-secret-output` to `PROTECTED_GUARDS`. `CADENCE_DISABLE` naming it prints the refusal line and masking keeps running. `CADENCE_BYPASS=1` and `CADENCE_ALLOW_SECRET_OUTPUT` still turn it off, as before.
- It stays out of `SECURITY_CRITICAL_HOOKS`: it masks PostToolUse output and blocks nothing, so exit 2 on an unparseable payload would be an error with no tool call left to stop. The divergence is recorded in `bypass_report`'s cross-check.
- MODIFY "Selective disable" in `hook-protocol`: the protected-set scenario names `redact-secret-output`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `hook-protocol`: one scenario widened.

## Impact

- `enforcement-status` now reports `CADENCE_DISABLE=redact-secret-output` as a refused disable of a protected guard.
- No `hooks.json` change in cameronsjo/cadence.
