## Why

The identity tier and the credential tier look for a word boundary beside a match, and both count `_` as part of a word. So a listed term in `ACME_TOKEN` or `my_acme`, and a token in `X_` + token, went out unseen (cameronsjo/cadence-hooks#1774).

## What Changes

- An underscore beside an identity term ends the word. A term whose own edge is `_` keeps the old rule.
- An underscore before a credential token ends the word. The token there must also look real (a digit in an AWS or Slack token, mixed digits and case in the others), because names such as `test_github_pat_rejects_expired_tokens` and `REGION_ASIAPACIFICSOUTHEAST1` spell the same shapes.
- Left alone, for the owner to decide: a term joined by `.` or camelCase.

## Capabilities

### Modified Capabilities
- `external-content`: what counts as a match for a term or a token.
- `secret-push`: the same token rule, through the shared scanner.

## Impact

`crates/cadence/src/redact_external_content/identity.rs` and `crates/cadence/src/credential_scan.rs`. This only adds blocks: text that carries a listed term or a token beside an underscore. `redact-secret-output` has its own boundary rule and does not change.
