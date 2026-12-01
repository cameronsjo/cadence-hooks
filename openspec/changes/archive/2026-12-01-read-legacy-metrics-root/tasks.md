## 1. Behavior

- [x] 1.1 `legacy_metrics_dir()`: the legacy root when no override is set and both roots exist as different directories
- [x] 1.2 `metrics cat` prints the legacy root's history before the current root's

## 2. Tests and docs

- [x] 2.1 Unit: resolver with both roots, one root, an override, and a legacy root linked to the new one
- [x] 2.2 Integration: row order across both roots, `--since`, and an override reading only its own directory
- [x] 2.3 Stage the CHANGELOG.md bullet under [Unreleased]
