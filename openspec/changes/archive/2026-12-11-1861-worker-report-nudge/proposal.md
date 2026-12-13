## Why

`redact-external-content` blocks a Write or Edit that puts an identity term into a prose draft, even in a temp dir, because a later `--body "$(cat F)"` or `cat F |` post is not scanned. A chief-of-staff worker writes its report into its own temp dir, and the orchestrator reads it with `Read`, so the block cost an operator ask on every report that named a product, with no leak to prevent (cameronsjo/cadence-hooks#1861).

## What Changes

- An identity hit in a worker report (`report.md` or `report-<name>.md`, provably local, directly in a `herdr-worker-*` dir that sits directly in a system temp root, judged on the resolved path) nudges instead of blocking. The nudge says the file must be posted only through `--body-file`.
- Each such nudge records a `worker-scratch` bypass row with the matched term ids and hit count, never the matched text or a path.
- `CADENCE_ALLOW_SENSITIVE_TERMS` wins over the worker-report nudge.
- Briefs and every other file name in a worker dir keep the block: a Codex worker sends its brief to its own provider.
- A block on a file inside a work tree names the operator's term-source `path` allow for a never-published repo.

## Impact

- `crates/cadence/src/redact_external_content.rs`, `crates/cadence/src/redact_external_content/context.rs`, `crates/core/src/lib.rs` (new `worker_scratch` bypass kind), `docs/configuration.md`, `CHANGELOG.md`.
- A write with no identity hit does no extra work; the worker-report lookups run only when a hit would block.
