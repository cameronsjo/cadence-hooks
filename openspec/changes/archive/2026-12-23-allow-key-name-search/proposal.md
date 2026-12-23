## Why

Listing which settings a dotenv file holds, without their values, had no plain-shell form that `prevent-secret-leaks` allows, and the block message named none. `cut -d= -f1` and `sed 's/=.*//'` look safe but print the later lines of a multi-line value (a private key) whole. A `grep -o` whose pattern stops at the first `=` does not. Follows cameronsjo/cadence-hooks#1303.

## What Changes

- `grep -o` or `rg -o` with a pattern of name characters from `^` to `=`, over a dotenv file, is not a read.
- The Bash block message names that form.
- `cut`, `sed` and `awk` keep the block.

This only removes blocks; no new case blocks. One line can still show: the last line of a base64 body that ends in `=` and holds no `+` or `/`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-reads`: adds "A key-name search is allowed".

## Impact

`crates/cadence/src/prevent_secret_leaks.rs`, `changes/`.
