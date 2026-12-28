## Why

A Write or Edit that adds a work-identifiable term blocks with "work-identifiable terms in outgoing content", though nothing was posted. On an edit of a settings file that reads as a misfire (cameronsjo/cadence-hooks#1673).

## What Changes

- The block on a Write or Edit says the terms are in a file write, that the call posts nothing, and why file writes are checked.
- No verdict changes. Posts, commit messages and MCP calls keep their message. Whether such an edit should block at all stays with the owner (ADR-0003).

## Capabilities

### Modified Capabilities
- `external-content`: the wording of the block on a file write.

## Impact

`crates/cadence/src/redact_external_content.rs`.
