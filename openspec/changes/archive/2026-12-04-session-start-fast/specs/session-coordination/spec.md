## ADDED Requirements

### Requirement: Start-time repo and branch read in process
`session start` SHALL read the repo root and the checked-out branch from the checkout's git files, not from a `git` subprocess, and use git only where those files cannot place the working directory. A detached HEAD MUST record no branch.

#### Scenario: Symlinked working directory
- **WHEN** `session start` runs from a symlink to a repository
- **THEN** it registers under the real repository's `.claude/sessions`

#### Scenario: Linked worktree
- **WHEN** `session start` runs in a linked worktree
- **THEN** it registers in that worktree's own registry with that worktree's branch

### Requirement: Stale-worktree merge check in one call
The stale-worktree line SHALL decide which linked branches are merged into `origin/<default>` with one git call over at most 16 branches, and MUST report the counts one probe per branch would.

#### Scenario: More worktrees than the cap
- **WHEN** 18 linked worktrees hold branches merged into `origin/main`
- **THEN** the line reports `16 merged` and `18 linked total`

### Requirement: Bounded fail-open disclosure read
The guard fail-open disclosure SHALL NOT read `failopen.jsonl` when today's `not-enforcing` marker is claimed, and otherwise SHALL read the live ledger from its end back to the start of its 24-hour window. Its tiers, thresholds and once-per-day claims MUST be unchanged.

#### Scenario: Top tier already claimed
- **WHEN** the day's marker reads `not-enforcing` and the ledger holds three recent `deadline` rows
- **THEN** `session start` adds no fail-open line

#### Scenario: Large ledger
- **WHEN** a 16 MiB `failopen.jsonl` holds three recent `deadline` rows after older rows
- **THEN** the `degraded` line is shown with count 3, from a read the size of the window

#### Scenario: Suppressed rows age out the same day
- **WHEN** the day's marker reads `not-enforcing` and only `deadline` rows remain in the window
- **THEN** no `degraded` line follows it that day
