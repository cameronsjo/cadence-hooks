## Why

Twelve hooks almost never fired. The 90-day work-machine census (2026-07-23 to 2026-10-21) recorded zero fires for most of them and at most six for any. Each one still costs a module, tests, a registry row, docs and spec text. Their wiring is removed in cameronsjo/cadence#2388, which must merge first. Part of cameronsjo/cadence-hooks#1699.

## What Changes

- Delete `cadence orphaned-todos`, `env-vars`, `line-endings`, `markdown-lint`, `warn-instruction-narrative`, `warn-plugin-root-cruft`, `audit-runner-pool` and `model-posture`.
- Delete `guardrails warn-going-public`, `warn-stacked-base-delete`, `warn-inline-body` and `nudge-upgrade-after-push`.
- Delete code that only these hooks used: the multi-event dispatch (`CheckPlan::payload_event`), `doctor`'s missing-CLI note for hook dependencies, `capability::resolve_on_path`, and `identity_matches` in `redact-external-content`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `content-checks`: nine requirements for the deleted cadence hooks are removed, and "Advisory nudges can be silenced per repo" becomes "Live-memory nudge can be silenced per repo", naming only the hook left.
- `issue-guards`: "Long inline bodies" is removed.
- `pr-workflow`: "Deleting a stacked base" and "Upgrade after a cadence-hooks release push" are removed.
- `repo-ownership`: the two going-public requirements are removed, and "Protected ownership guards" stops naming `warn-going-public`.
- `tool-nudges`: "Fable posture line on entering Fable" is removed.

## Impact

A binary with this change answers the deleted names as unknown subcommands (exit 1, never a block). Plugin wiring older than cameronsjo/cadence#2388 shows a hook-error notice on each call until the plugin updates.
