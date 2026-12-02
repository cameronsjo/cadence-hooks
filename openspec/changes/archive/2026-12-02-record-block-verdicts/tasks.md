## 1. Implementation

- [x] 1.1 Add `block_verdict` with the marker, digest and verdict table
- [x] 1.2 Observe every hook decision at the dispatch seam, after `log_denial`
- [x] 1.3 Clear pending markers at `SessionEnd`
- [x] 1.4 Unit tests for the verdict table, retry and unsafe names; integration test from a block to a `changed` row
