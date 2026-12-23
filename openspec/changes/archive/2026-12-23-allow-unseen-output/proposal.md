## Why

`grep FOO .env >/dev/null && echo yes` and `grep FOO .env | wc -l` show nothing of the file, but `prevent-secret-leaks` blocked them like `cat .env`, because it judged each command in a pipeline alone. ADR-0046 rule 2 blocks a secret entering the context, and here none does. Follows cameronsjo/cadence-hooks#1303.

## What Changes

- A plain printer whose standard output goes only to `/dev/null`, or through other plain printers into `wc`, is not a read.
- Any other redirect or stage keeps the block, and so does the same command run a second time in the open.

This only removes blocks; no new case blocks.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-reads`: adds "A print nobody sees is allowed".

## Impact

`crates/cadence/src/prevent_secret_leaks.rs`, `changes/`.
