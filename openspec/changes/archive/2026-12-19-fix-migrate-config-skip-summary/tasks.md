## 1. Behavior

- [x] 1.1 Print `nothing to migrate` only when no legacy file exists; count skipped files in the summary; exit 1 on an unreadable legacy file
- [x] 1.2 Pin: an already-present plus an unreadable legacy file are named and exit 1; an already-present one alone exits 0; no legacy file still says `nothing to migrate`; record red then green

## 2. Docs

- [x] 2.1 Stage the CHANGELOG.md bullet under [Unreleased]
- [x] 2.2 Archive the change in this PR
