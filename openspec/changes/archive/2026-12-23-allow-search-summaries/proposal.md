## Why

`grep -c '^FOO=' .env`, `grep -q` and `grep -l` print a count, nothing, or a file name. `prevent-secret-leaks` blocked them like `grep FOO .env`, though no line of the file reaches the conversation. These are the safe ways to ask whether a setting exists, so the block pushed work toward riskier spellings. ADR-0046 rule 2 blocks a secret entering the context, and here none does. Follows cameronsjo/cadence-hooks#1303.

## What Changes

- A `grep` or `rg` that prints only file names, counts or an exit status is not a read.
- A search that prints names keeps the block when the command may open them (`xargs`, `parallel`, a substitution, a `while` loop).
- An option the grammar does not list, or `rg --json`, keeps the block.

This only removes blocks; no new case blocks.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-reads`: adds "A search that prints no line is allowed".

## Impact

`crates/cadence/src/prevent_secret_leaks.rs`, `changes/`.
