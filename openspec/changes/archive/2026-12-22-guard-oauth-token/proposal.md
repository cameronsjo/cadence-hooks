## Why

The rule "never set `CLAUDE_CODE_OAUTH_TOKEN`" exists only as prose, in the user-level instructions and one skill. A `claude` started with the variable can delete the profile's login from the macOS Keychain when it exits (anthropics/claude-code#37512). Every other session on that profile is then signed out, and only the operator can sign back in.

The 2026-12-22 audit of the cadence rules found that nothing checks it, and the operator chose to add a guard.

## What Changes

- **New guard `guardrails guard-oauth-token`** (PreToolUse Bash). On macOS it blocks a command that sets the variable for a `claude` or `claunch` run, or exports it. It judges command text only.
- It enters `PENDING_WIRING_HOOKS` until the cadence-guardrails `hooks.json` entry lands in the cadence monorepo.

Policy: ADR-0046 rule 2 asks for a line per new kind of block. The amendment is a cadence-ecosystem PR.

Not covered, on purpose: a file edit or a script that sets the variable, and a program that sets it for a child process itself (the cadence eval runner does, inside a throwaway config folder).

## Capabilities

### New Capabilities

- `claude-login`: commands that can cost the operator a Claude login.

## Impact

`crates/guardrails/src/guard_oauth_token.rs`, registration in `src/`, `docs/hooks.md`, `README.md`, `CHANGELOG.md`. No new spawns, files or variables.
