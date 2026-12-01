## ADDED Requirements

### Requirement: Hidden legacy root alarm
With `CADENCE_METRICS_DIR` unset or empty, `warn-stale` SHALL nudge at SessionStart when both metrics roots exist and do not resolve to the same directory, the new root holds no `.legacy-merge.json`, and the legacy root holds a non-empty top-level `*.jsonl` file. The nudge MUST give that file count, name `python3 scripts/migrate-config-dir.py --merge --apply`, and name no path read from disk.

#### Scenario: Legacy history hidden
- **WHEN** both roots exist and the legacy root holds a non-empty `denials.jsonl`
- **THEN** the hook nudges that 1 ledger file is hidden and names the `--merge --apply` command

#### Scenario: History already merged
- **WHEN** both roots exist and the new root holds `.legacy-merge.json`
- **THEN** the hook is silent

#### Scenario: Migration compat symlink
- **WHEN** `<config_dir>/metrics` is a symlink to `<config_dir>/cadence/metrics`
- **THEN** the hook is silent

#### Scenario: Explicit metrics directory
- **WHEN** `CADENCE_METRICS_DIR` is set and non-empty
- **THEN** the hook is silent about the legacy root

### Requirement: Hidden legacy alarm fires once a day on its own marker
The hidden-legacy alarm SHALL fire at most once per UTC day, recorded in `state/legacy_root_warn.date`, apart from the staleness marker. When both alarms fire, one nudge MUST carry both messages. Every read error MUST be silent, and the alarm MUST NOT block.

#### Scenario: Repeat the same day
- **WHEN** the hidden-legacy nudge already fired today
- **THEN** the hook is silent about the legacy root

#### Scenario: Both alarms fire
- **WHEN** telemetry is stale and legacy history is hidden
- **THEN** one nudge carries the staleness message and the hidden-legacy message
