## ADDED Requirements

### Requirement: Forced branch switch nudges
`git-safety` SHALL nudge with the history nudge when no segment blocks and some segment runs `git checkout` with `-f`, `--force` or a short flag cluster carrying `f`, or `git switch` with `-f`, `--force` or `--discard-changes`. Only flags before `--` count. The nudge MUST say to run `git stash` first to keep the edits.

#### Scenario: Forced branch switch
- **WHEN** a Bash command is `git switch --discard-changes feature`
- **THEN** the hook exits 0 with the history nudge, and the nudge says to run `git stash` first

#### Scenario: Force flag after the separator
- **WHEN** a Bash command is `git checkout -- -f`
- **THEN** the nudge does not mention `git stash`
