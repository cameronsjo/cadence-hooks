## MODIFIED Requirements

### Requirement: Selective disable
`CADENCE_DISABLE` SHALL be read per invocation as a comma-separated list of exact hook names. A named hook that is not protected MUST exit 0 before reading stdin, print `'<hook>' disabled via CADENCE_DISABLE` to stderr, and append a `global_disable` row to `bypasses.jsonl`. A named protected guard MUST still run and SHALL print `refusing to disable protected guard '<hook>'` to stderr.

#### Scenario: Protected guard keeps running
- **WHEN** `CADENCE_DISABLE=git-safety` and `cadence git-safety` receives `git reset --hard`
- **THEN** stderr carries the refusal line and the exit status is 2

#### Scenario: Advisory hook switched off
- **WHEN** `CADENCE_DISABLE=warn-main-branch` and `guardrails warn-main-branch` runs
- **THEN** it exits 0 without reading stdin and `bypasses.jsonl` gains a `global_disable` row

#### Scenario: The protected set
- **WHEN** `CADENCE_DISABLE` names `prevent-secret-leaks`, `prevent-secret-writes`, `prevent-secret-push`, `redact-external-content`, `git-safety`, `guard-gh-dangerous`, `guard-gh-write`, `redact-secret-output`, `guard-op-vault-scan`, `guard-sops-decrypt`, `guard-runbook-scrub`, `guard-browser-device`, `guard-dotfiles`, `guard-read-model`, `trash-guard` or `enforcement-status`
- **THEN** that hook still runs


#### Scenario: Masking survives a disable
- **WHEN** `CADENCE_DISABLE=redact-secret-output`, neither `CADENCE_ALLOW_SECRET_OUTPUT` nor `CADENCE_BYPASS=1` is set, and a Bash result prints a credential token
- **THEN** `cadence redact-secret-output` still returns the output with the token masked

### Requirement: Session-start enforcement report
`cadence-hooks guardrails enforcement-status` SHALL run at SessionStart, MUST NOT block, and neither switch can silence it. It SHALL nudge with a report prefixed `[cadence-hooks enforcement-status]` when `CADENCE_BYPASS=1` is set, when `CADENCE_DISABLE` names a protected guard, or when an armed allow-switch is non-empty, and SHALL stay silent otherwise. It MUST print the `CADENCE_DISABLE` value only when it is a plain hook-name list of at most 120 characters, else `(value withheld)`.

#### Scenario: Bypass is reported
- **WHEN** a session starts with `CADENCE_BYPASS=1`
- **THEN** the context names every protected guard as switched off and says to check `.claude/settings.json`

#### Scenario: Armed allow-switches
- **WHEN** any of `CADENCE_ALLOW_SENSITIVE_TERMS`, `CADENCE_ALLOW_SECRET_OUTPUT`, `CADENCE_ALLOW_MAIN`, `CADENCE_NO_ENFORCE_WORKTREE`, `CADENCE_BYPASS`, `CADENCE_DISABLE`, `CADENCE_MARKER_DIR` or `CADENCE_METRICS_DIR` is non-empty
- **THEN** one line names each armed switch

#### Scenario: Normal session
- **WHEN** a session starts with no `CADENCE_*` switch set, outside a cloud session
- **THEN** it exits 0 with no output
