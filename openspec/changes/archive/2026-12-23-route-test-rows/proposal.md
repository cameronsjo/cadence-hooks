## Why

A payload piped into the binary by hand writes its rows into the live ledgers (cameronsjo/cadence-hooks#1751). Its made-up session id (`s`, `probe-1`) is the only sign, so those rows skewed the denial counts and produced slow-run reports for hooks that were never slow.

## What Changes

- A row whose `sessionId` is present but not a UUID goes to `<ledger>.testrows.jsonl`. The rule lives in the one helper every such writer uses.
- A row with a null or absent `sessionId` stays in the live ledger: it can come from a payload that never had an id.
- `metrics cat <ledger> --include-test-rows` prints the side file, its segments and its archives, for every ledger.

A harness whose real session ids are not UUIDs lands in the side file too. The owner accepted that on the issue. `failopen.jsonl` is written outside that helper and keeps every row.

## Capabilities

### Modified Capabilities
- `metrics`: the side file, and what `cat --include-test-rows` prints.
- `hook-protocol`: where an audit row with a non-UUID id lands.

## Impact

`crates/metrics` (`test_rows.rs`, `common.rs`, `ledger_cat.rs`, `rotate.rs`) and docs. Row formats do not change.
