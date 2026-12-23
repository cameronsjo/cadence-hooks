## ADDED Requirements

### Requirement: Failed ledger writes are recorded
When a row cannot be appended to a ledger in the metrics directory, the writer SHALL append a `ledger_write_failed` row to `failopen.jsonl` with the ledger's file name in `subcommand` and the system error in `error`, about once per ledger per UTC day. It MUST NOT print anything or change the hook's result. The day is claimed under `state/` only after that row lands. When `failopen.jsonl` cannot be written either, nothing is recorded and `doctor` reports it.

#### Scenario: Ledger is a directory
- **WHEN** `skills.jsonl` is a directory and `metrics log-skill` runs three times on one day
- **THEN** each run exits 0 with no output, and `failopen.jsonl` gains one `ledger_write_failed` row with `"subcommand":"skills.jsonl"`

#### Scenario: Guard blocks with a broken ledger
- **WHEN** `denials.jsonl` is a symlink and `cadence git-safety` blocks `git reset --hard`
- **THEN** it exits 2 with its unchanged stderr, nothing is written through the link, and `failopen.jsonl` gains a row naming `denials.jsonl`
