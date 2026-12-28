## Why

Nothing checks how a PR or issue body carries its provenance block (cameronsjo/cadence-hooks#1966), so it can show on the page or arrive in the format of another tracker.

## What Changes

- New hook `guardrails warn-post-provenance` (PreToolUse, Bash). It nudges on bare `Session-Id:` lines and on `>>> Provenance` in a body `gh` posts to an owned repo, and prints the right block filled in.
- Bare lines draw no nudge in a PR whose repo squashes with the PR body (`PR_BODY`), or when GitHub does not say.
- The provenance lines come from the code `session warn-commit-provenance` uses.

## Capabilities

### Modified Capabilities
- `pr-workflow`: one advisory hook for the body's provenance format.

## Impact

`crates/guardrails/src/warn_post_provenance.rs`, `crates/session/src/warn_commit_provenance.rs`, `src/main.rs` and `src/registry.rs`. The hook does nothing until a `hooks.json` entry in the cadence-guardrails plugin runs it.
