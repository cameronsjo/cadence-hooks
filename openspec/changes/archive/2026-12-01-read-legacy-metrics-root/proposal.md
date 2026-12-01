## Why

The first write to `<config>/cadence/metrics/` hid every row under the legacy `<config>/metrics/` root from `metrics cat`, so the tend digest and the metrics story read one week of history instead of five months, with no warning (cameronsjo/cadence-hooks#1735). The changelog for #626 promised "write-new, read-both".

## What Changes

- `metrics cat` prints the legacy root's history for the ledger first, then the current root's, when both roots exist, they are different directories, and `CADENCE_METRICS_DIR` is unset.
- `--since` applies to both. A failure reading the legacy root is reported on stderr, the current root still prints, and the command exits 1.
- Writes are unchanged: they go to the current root. Nothing is written under the legacy root.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `metrics`: "Ledger cat reads the legacy root too" is added.

## Impact

- `crates/metrics/src/common.rs` (`legacy_metrics_dir`), `crates/metrics/src/ledger_cat.rs` (`run_cat_cli`), `src/main.rs`.
- Readers built on `metrics cat` see the full history again. A machine whose legacy rows were already copied into the new root by hand (the recovery in #1735) prints those rows twice until the copy or the legacy root is removed.
