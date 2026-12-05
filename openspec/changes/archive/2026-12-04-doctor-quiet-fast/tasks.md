## 1. Implementation

- [x] 1.1 Add `CADENCE_DOCTOR_TIMINGS` per-check timing to stderr
- [x] 1.2 Skip advisory checks under `--quiet` inside marked regions; read health ledgers only when the snapshot is due
- [x] 1.3 Parse `failopen.jsonl` once, skip out-of-window lines before parsing, and read only `version_mismatch` rows under `--quiet`
- [x] 1.4 Parse each marketplace file once per run; remember `PATH` lookups, command parses and pin-dir checks; compute line numbers only for findings
- [x] 1.5 Source test that a skipped region calls no blocker-building function; unit tests for the pre-parse filters
- [x] 1.6 `scripts/doctor-quiet-diff.py` old-vs-new differential over every blocker kind and both enforcement switches
