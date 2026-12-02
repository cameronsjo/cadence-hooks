## 1. Behavior

- [x] 1.1 Drop `agentId`, `parentSessionId` and `durationApproxMs` from the `log-session` row
- [x] 1.2 Drop `model` from both `log-ask-user-question` phases and bump `ASKUSERQUESTION_SCHEMA_VERSION` to 2

## 2. Tests and docs

- [x] 2.1 Rust: each removed key is absent even when the input carries a value
- [x] 2.2 Stage the CHANGELOG.md bullet under [Unreleased]
