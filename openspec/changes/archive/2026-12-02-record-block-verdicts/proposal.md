## Why

`denials.jsonl` records that a guard blocked, not whether the block was right, so "the guards saved me N times" cannot be told honestly and false-block rates per guard stay invisible (cameronsjo/cadence-hooks#1737).

## What Changes

- A block or ask leaves a pending marker per session and hook in local state: a digest of the tool name and input, and the first block's time. A repeat block keeps it.
- The hook's next allowed or nudged run in that session settles it and appends a row to `block-verdicts.jsonl`: `false-alarm` (same input, rode a bypass), `changed` (input changed), or `unclear` (same input, no bypass), with `afterMs`.
- The digest never reaches a ledger. Markers are removed on a verdict or at `SessionEnd`.
- A filed false-positive report as a third signal is left out; so are bypasses that skip the hook entirely.

## Impact

- `crates/metrics/src/block_verdict.rs` (new), `src/dispatch.rs` (one call after `log_denial`), `log_session.rs` (cleanup).
- Hot path: an allowed run with a session id tries to read one small file; absent is the common case.
