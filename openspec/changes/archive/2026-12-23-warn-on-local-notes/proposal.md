## Why

Claude can't write a working note that names a work-identifiable term, even in a temp folder that nothing publishes (cameronsjo/cadence-hooks#1673). Writing the file sends nothing, and direct posts of it are scanned.

## What Changes

- A Write or Edit of a prose draft proven local warns on a term instead of blocking.
- A file in a `herdr-worker-*` folder keeps the block, because another vendor's agent may read it (cameronsjo/cadence-hooks#1875). A brief saved elsewhere only warns.
- A `.patch`, `.diff` or `.mbox` file keeps the block, because it is made to enter a repo.

## Capabilities

### Modified Capabilities
- `external-content`: the identity scan of file writes.

## Impact

`crates/cadence/src/redact_external_content.rs`, its `context` module, `docs/hooks.md` and ADR-0003. A note posted by a route the post-time scan does not read (a script, `head`, `xargs`) now has only the warning in front of it.
