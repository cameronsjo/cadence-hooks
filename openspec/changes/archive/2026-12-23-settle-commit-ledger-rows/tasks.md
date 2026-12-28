## 1. Behavior

- [x] 1.1 Drop the parent and source agent fields and bump `SKILL_SCHEMA_VERSION` to 2 (#1752)
- [x] 1.2 Resolve `git -C` inside the session's tree; reword the flatline notice (#1767)
- [x] 1.3 Record the directory `snapshot` read and drop cross-repo rows; correct the marker comments (#1768)
- [x] 1.4 Remember billed message ids in the session's commit state (#1786)

## 2. Tests and docs

- [x] 2.1 Rust: each removed key is absent, and each bug has a test that fails without its fix
- [x] 2.2 Changelog files under `changes/`
