## 1. Parser

- [x] 1.1 `drop_foreign_args` in `crates/core/src/lib.rs`, before `schema_drift` on both parse paths.
- [x] 1.2 Unit tests: a Workflow object `args` is not drift, not mistyped, and kept nowhere; a Skill object, array or number `args` is still drift.
- [x] 1.3 Integration test in `tests/failopen_telemetry.rs`: a Workflow payload with object `args` writes no `schema_drift` row; a Skill payload with object `args` writes one naming `args`, without the value.

## 2. Docs

- [x] 2.1 CHANGELOG bullet under `[Unreleased]`.
