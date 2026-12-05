## MODIFIED Requirements

### Requirement: Path and repo carve-outs
`enforce-worktree` SHALL allow when the repo root is under a temp directory (`/tmp`, `/private/tmp`, `$TMPDIR`); the edited file is inside a `.claude/` directory, under `docs/plans/` or the repo's `CADENCE_PLANS_DIR` folder, or untracked and gitignored; the repository has no commit on any ref; or the edited file is in a different repository than the session's.

#### Scenario: Plan doc on main
- **WHEN** an Edit writes `docs/plans/2026-10-20-x.md` in the primary checkout
- **THEN** the hook exits 0

#### Scenario: Plan in the configured plans folder on main
- **WHEN** the repo settings set `CADENCE_PLANS_DIR` to `Meta/plans` and an Edit writes `Meta/plans/2026-12-01-x.md` in the primary checkout
- **THEN** the hook exits 0

#### Scenario: Configured plans folder that links to the checkout root
- **WHEN** `CADENCE_PLANS_DIR` names an in-repo symlink to `.` or to `.git`, and an Edit writes `src/x.rs` in the primary checkout
- **THEN** the hook exits 2: the value names no plans folder, so nothing is exempt

#### Scenario: Foreign artifact drop
- **WHEN** a session in repo A writes a note into a vault repo's primary checkout
- **THEN** the hook exits 0

#### Scenario: Bootstrap commit
- **WHEN** a fresh `git init` repo with no commits runs `git commit -m init` in its primary
- **THEN** the hook exits 0

### Requirement: Main-branch nudge
`warn-main-branch` SHALL nudge (exit 0, never block) once per session per repo on a file edit while the repo's branch is `main` or `master`, with a message beginning `You're editing files directly on '<branch>'.` that names the dismiss command and `CADENCE_ALLOW_MAIN`. It MUST stay silent for edits inside a `.claude/` directory, under `docs/plans/` or under the repo's `CADENCE_PLANS_DIR` folder, on other branches, outside a repository, when `CADENCE_ALLOW_MAIN` is truthy, and while snoozed.

#### Scenario: First edit on main
- **WHEN** a session's first Edit lands in a repo on `main`
- **THEN** the hook exits 0 with the main-branch nudge

#### Scenario: Second edit in the same session
- **WHEN** the same session edits another file in that repo
- **THEN** the hook exits 0 with no message
