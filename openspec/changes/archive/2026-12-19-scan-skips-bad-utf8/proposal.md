## Why

The token scan and the session grade read a transcript with `read_line`, which fails on a line that is not valid UTF-8. One such line anywhere drops the commit row or the session grade instead of skipping that line (cameronsjo/cadence-hooks#1758, the second half). The writer emits JSON, so how a bad line appears is unknown, but the fix costs nothing.

## What Changes

- Both loops read raw bytes with `read_until` and skip a line that does not decode.
- Offsets still count the skipped bytes, so a later resume lands on the right line.
- The per-message map cap (the first half of #1758) is left alone: no harm was measured, and the issue says closing it is reasonable.

## Impact

- `crates/metrics/src/scan_tokens.rs`, `crates/metrics/src/session_grade.rs`
- Spec `metrics`: new requirement
