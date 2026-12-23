# Block posts when the redaction term source does not parse

## Why

`redact-external-content` checks posts for work-identifiable terms listed in `~/.config/cadence/redaction.toml`. When that file exists but cannot be read, the hook blocks posts and commit messages (cameronsjo/cadence-hooks#1617). When it can be read but does not parse, the hook lets everything through. One stray bracket turns the check off, and nothing is said on the post.

Both cases are the same fact: the machine is set up to scan and cannot. The operator chose on 2026-12-22 that a broken file stops the post and says why, and that a machine without the file keeps working.

## What Changes

- A term source that does not parse blocks what an unreadable one blocks: posts, commit messages, and MCP calls that carry text. The message names the path, the line, and the fix.
- `redact-scan` exits 1 in that state, as it does for an unreadable file.
- `redact-scan --status` and `--validate-config` give the line of the error.
- Unchanged: an absent file, and a file that parses and lists no terms, leave the tier inert.

This reverses an earlier choice, held by a unit test, that a broken term source must not stop commits.

## Impact

- Spec: `external-content`
- Code: `crates/cadence/src/redact_external_content.rs`, `crates/cadence/src/redact_external_content/identity.rs`
- A machine whose file is broken today starts blocking at the first post after the upgrade. `cadence-hooks cadence redact-scan --validate-config` shows whether it is.
