## 1. Implementation

- [x] 1.1 Find where the synthetic `hooks.jsonl` rows came from (all before 2026-10-18; the #1586 fixes cover the leaking paths)
- [x] 1.2 Rate-limit `version_mismatch` rows to one per version pair per UTC day
- [x] 1.3 Document `hooks.jsonl` as a slow-run list in `log_timing.rs` and the metrics spec
- [x] 1.4 Unit tests for the daily claim; integration test through the binary
