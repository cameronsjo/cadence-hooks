## Why

A PreToolUse block stops only the call it blocks; other tool calls in the same assistant message still run. Across local transcripts, 61 of 73 sibling calls placed after a blocked call ran and none was cancelled. Only `redact-external-content`'s identity block says so (cameronsjo/cadence-hooks#1673), so every other block reads as "nothing happened" (cameronsjo/cadence-hooks#1792).

## What Changes

- Design call taken: one shared line, added where core renders a block, rather than one line per guard. It is the text the identity block already uses.
- Only PreToolUse blocks get it. A PostToolUse block's tool already ran.
- A message that already carries it (the identity block) keeps one copy. A group with several blockers says it once, at the end, reserving only its own length from the output budget.
- The blocks dispatch writes itself, for a payload no guard could read, carry it too.

## Impact

- `crates/core/src/lib.rs` (`BATCH_NOTE`, `render_output`), `src/dispatch.rs` (group merge), `crates/cadence/src/redact_external_content.rs` (uses the shared const)
- Spec `hook-protocol`: new requirement
- Every PreToolUse block message gains one line. Guard messages are security-floor text, so this needs a security reviewer's read before merge.
