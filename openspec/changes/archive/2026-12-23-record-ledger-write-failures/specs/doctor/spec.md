## ADDED Requirements

### Requirement: Lost metrics rows
In default mode without `--root`, `doctor` SHALL warn when `failopen.jsonl` holds a `ledger_write_failed` row from the last 7 days, quoting the last error, and when the metrics directory (or its nearest existing parent) or `failopen.jsonl` cannot be written, naming the path and the reason. Neither SHALL block or show under `--quiet`. The check MUST create nothing. It does not detect a full disk.

#### Scenario: Metrics path is a file
- **WHEN** `CADENCE_METRICS_DIR` names a regular file
- **THEN** `doctor` warns that hooks cannot write metrics and says the path is not a directory

#### Scenario: Metrics directory not created yet
- **WHEN** the metrics directory does not exist and its nearest existing parent is writable
- **THEN** `doctor` reports nothing about it and does not create it
