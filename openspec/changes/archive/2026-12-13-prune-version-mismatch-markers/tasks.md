## 1. Behavior

- [x] 1.1 Prune `state/failopen-version-mismatch-<16 hex>` markers older than 7 days in `metrics rotate`
- [x] 1.2 Reword `doctor`'s `version_mismatch` diagnosis to count rows
- [x] 1.3 Pin: rotate removes stale markers and keeps the current one and unrelated files; doctor counts deduplicated rows; stage a break and record red then green

## 2. Docs

- [x] 2.1 Update docs/configuration.md's rotate section
- [x] 2.2 Stage the CHANGELOG.md bullet under [Unreleased]
- [x] 2.3 Archive the change in this PR
