## ADDED Requirements

### Requirement: Changelog entry kept as a file
This narrows the root-class case of "Changelog nudge": in a repository where `warn-changelog-entry` owes the root `CHANGELOG.md` and the PR's base also tracks a root `changes/README.md`, a file the branch adds under `changes/` SHALL satisfy the entry, and when the branch has none the nudge SHALL name `changes/`. Edits to `changes/README.md` or to an entry already tracked at the base MUST NOT satisfy it.

#### Scenario: Entries kept as files under changes/
- **WHEN** `gh pr create` runs, the base tracks a root `CHANGELOG.md` and `changes/README.md`, and the branch changed `src/main.rs` and added `changes/print-a-line.md`
- **THEN** `warn-changelog-entry` exits 0 with no output

#### Scenario: Fragment repository without an entry
- **WHEN** `gh pr create` runs, the base tracks a root `CHANGELOG.md` and `changes/README.md`, and the branch changed only `src/main.rs`
- **THEN** `warn-changelog-entry` nudges naming `changes/`
