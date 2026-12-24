## Why

A listed term of two words, such as `acme widget`, matched across spaces, `-` and `_` but not a dot. So the same name written as a hostname or package name (`acme.widget`) went out unseen (cameronsjo/cadence-hooks#1774).

## What Changes

- One dot directly between two words of a term joins them. `Acme. Widget` (a sentence break) and `acme...widget` still do not match.
- An edit that replaces `acme.widget` with `acme widget` still blocks, as it did before.
- camelCase (`AcmeWidget`) stays unmatched. An operator who needs it lists `acmewidget` as its own term; matching ignores case.

## Capabilities

### Modified Capabilities
- `external-content`: what counts as a match for a multi-word term.

## Impact

`crates/cadence/src/redact_external_content/identity.rs` and the edit count in `crates/cadence/src/redact_external_content.rs`. This only adds matches: text that carries a listed multi-word term with a dot between its words. Single-word terms do not change.
