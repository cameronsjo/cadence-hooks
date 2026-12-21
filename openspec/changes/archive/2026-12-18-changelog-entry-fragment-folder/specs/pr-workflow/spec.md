## ADDED Requirements

### Requirement: Changelog entry kept as a file
This narrows "Changelog nudge" when the PR's base tracks a root `changes/README.md`. Where the root `CHANGELOG.md` is owed, a file the branch adds under `changes/` SHALL satisfy it; where `plugins/<name>/CHANGELOG.md` is owed, a file added under `changes/<name>/` SHALL satisfy it. When neither is present, the nudge SHALL name that folder. Edits to `changes/README.md` or to an entry already tracked at the base MUST NOT satisfy it.

#### Scenario: Entries kept as files under changes/
- **WHEN** `gh pr create` runs, the base tracks a root `CHANGELOG.md` and `changes/README.md`, and the branch changed `src/main.rs` and added `changes/print-a-line.md`
- **THEN** `warn-changelog-entry` exits 0 with no output

#### Scenario: Fragment repository without an entry
- **WHEN** `gh pr create` runs, the base tracks a root `CHANGELOG.md` and `changes/README.md`, and the branch changed only `src/main.rs`
- **THEN** `warn-changelog-entry` nudges naming `changes/`

#### Scenario: Monorepo entry kept under changes/<plugin>/
- **WHEN** `gh pr ready` runs, the base tracks `plugins/a/CHANGELOG.md` and `changes/README.md`, and the branch changed `plugins/a/skills/s/SKILL.md` only
- **THEN** `warn-changelog-entry` nudges naming `changes/a/`, and adding `changes/a/note.md` to the branch silences it
