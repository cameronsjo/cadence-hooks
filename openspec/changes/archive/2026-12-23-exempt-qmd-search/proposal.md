## Why

`redact-external-content` blocked a `qmd` query holding a redaction term. `qmd` searches a notes index on this machine, so the query reaches no tracker, chat or repo, and a project whose name is a term could not be searched for by name (cameronsjo/cadence-hooks#1896). ADR-0003 puts the term boundary at egress.

## What Changes

- The five `qmd` MCP tools join the local tools that skip the identity tier. The credential tier still runs.
- Accepted cost: `qmd` can be configured to send queries to a remote embedder or reranker, and the guard cannot see that. ADR-0003 already places a deliberate remote setup outside the accident model.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `external-content`: "Local MCP tools skip the identity tier" lists `qmd`.

## Impact

`crates/cadence/src/redact_external_content.rs`, `docs/hooks.md`, `docs/adr/0003-identity-terms-boundary-is-egress.md`, `changes/`.
