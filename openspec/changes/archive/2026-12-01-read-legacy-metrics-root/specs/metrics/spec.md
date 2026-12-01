## ADDED Requirements

### Requirement: Ledger cat reads the legacy root too
When `CADENCE_METRICS_DIR` is unset and both `<config_dir>/cadence/metrics` and `<config_dir>/metrics` exist as different directories, `metrics cat <ledger>` SHALL print the legacy root's history for that ledger first, in the order "Ledger cat" gives, then the current root's. `--since` MUST apply to both. A failure reading the legacy root MUST be reported on stderr, MUST NOT stop the current root from printing, and MUST make the command exit 1. Nothing SHALL be written under the legacy root.

#### Scenario: Both roots hold rows
- **WHEN** `~/.claude/metrics/commits.jsonl` holds older rows and `~/.claude/cadence/metrics/commits.jsonl` newer ones
- **THEN** `metrics cat commits` prints the older rows, then the newer ones

#### Scenario: An override names one directory
- **WHEN** `CADENCE_METRICS_DIR` is set and the legacy root exists
- **THEN** `metrics cat` prints only the override directory's rows

#### Scenario: The legacy root is the new root
- **WHEN** `~/.claude/metrics` is a symlink to `~/.claude/cadence/metrics`
- **THEN** each row prints once
