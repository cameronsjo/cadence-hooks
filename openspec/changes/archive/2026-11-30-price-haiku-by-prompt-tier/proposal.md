## Why

Claude Haiku 5.5 is priced by prompt length: a request whose prompt is over 100,000 tokens, cache reads and writes included, pays 5x the lower rates. `prices.json` carried only the lower tier, so those requests were billed 5x low with nothing on the row to say so (cameronsjo/cadence-hooks#1710).

## What Changes

- `prices.json` gains an optional `overPrompt` object on a model row: the bound as `tokens`, plus the five rates. `scripts/generate-prices.py` writes it from the table's "over" row instead of dropping that row into a note.
- The token scan puts a message over the bound in a `<model>@over-<bound>` `byModel` bucket, and `Prices::get` resolves that key to the `overPrompt` rates.
- `TOKEN_RECORD_SCHEMA_VERSION` stays at 3: only Haiku 5.5 requests over the bound change cost, and they are rare.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `metrics`: "A request over a prompt-size bound bills at its tier" is added.

## Impact

- `crates/metrics/src/prices.rs`, `scan_tokens.rs`, `compute_cost.rs` (tests), `crates/metrics/prices.json`, `scripts/generate-prices.py`.
- A reader that groups `byModel` by model name sees a second `claude-haiku-5-5@over-100000` name. Rows already written keep their lower-tier cost.
