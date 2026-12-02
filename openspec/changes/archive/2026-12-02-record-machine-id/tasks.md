## 1. Implementation

- [x] 1.1 Add `common::machine_id` (label, else `h-` + 12 hex of SHA-256 of the host name, else null)
- [x] 1.2 Write `machineId` on `sessions.jsonl` and `commits.jsonl` rows
- [x] 1.3 Unit tests for the label, the hash and the empty host
