## 1. Behavior

- [x] 1.1 `overPrompt` in the price table schema, validated (`crates/metrics/src/prices.rs`)
- [x] 1.2 Tier bucket keys in the token scan, resolved by `Prices::get`
- [x] 1.3 The generator writes, validates, renders and refreshes `overPrompt`

## 2. Tests and docs

- [x] 2.1 Rust: tier key at and over the bound, dated ids, unknown bounds, invalid tiers, the scan's buckets and cost
- [x] 2.2 Python: both tiers parsed, round trip through `--check`, a 10x move and a malformed committed tier refused
- [x] 2.3 Stage the CHANGELOG.md bullet under [Unreleased]
