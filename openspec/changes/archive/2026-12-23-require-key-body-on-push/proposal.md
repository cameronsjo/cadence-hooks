## Why

`prevent-secret-push` blocked a push whose content holds the text of a private-key header, even when no key follows it: a script that greps for leaked keys, a parser's constant, a doc sample. ADR-0046 rule 2 lets a guard block only a secret it read, and a header is not one. Follows cameronsjo/cadence-hooks#1373, which narrowed what this guard blocks.

## What Changes

- In outbound content, messages and ref names, a private-key header counts only when key material follows it.
- Every other token kind is unchanged, and so are `prevent-secret-writes` and the outgoing-post check.

- The first line of an unencrypted private key also blocks with no header. This is the one new block. Without it, a push that swaps a placeholder for a real key would pass. A key labelled `TESTING KEY` still passes.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-push`: adds "A private-key header counts only with a body" and narrows the token-kind scenario to match.

## Impact

`crates/cadence/src/prevent_secret_push.rs`, `crates/cadence/src/credential_scan.rs`, `crates/cadence/src/secret_patterns.rs`, `changes/`.
