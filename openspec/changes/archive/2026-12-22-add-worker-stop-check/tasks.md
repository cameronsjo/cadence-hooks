## 1. Hook

- [x] 1.1 Model the Stop event, `stop_hook_active`, and a `systemMessage` on an allow
- [x] 1.2 `stop-check`: worker signals, per-repo opt-in, script checks, bounded run in its own process group, retry count, record, coordinator mail
- [x] 1.3 Tests through the binary, and a staged break of the send-back, the retry cap and the opt-in

## 2. Registration and docs

- [x] 2.1 clap variant, `HOOKS` entry, `PENDING_WIRING_HOOKS` entry
- [x] 2.2 `docs/hooks.md`, `docs/configuration.md`, README counts
- [x] 2.3 CHANGELOG.md bullet under [Unreleased]
