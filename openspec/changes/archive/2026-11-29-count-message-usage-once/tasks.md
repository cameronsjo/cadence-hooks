## 1. Behavior

- [x] 1.1 Count usage once per message id (`crates/metrics/src/scan_tokens.rs`)
- [x] 1.2 Keep the marker on the byte-offset resume path
- [x] 1.3 Bump the token record version and stamp it on `SubagentStop` rows

## 2. Tests and docs

- [x] 2.1 Repeated, interleaved and marker lines, with and without the offset
- [x] 2.2 Stage the CHANGELOG.md bullet under [Unreleased]
