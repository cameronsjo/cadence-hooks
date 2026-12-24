## Why

`guard-sops-decrypt` read only the Bash command text, so a decrypt it refuses when typed passed in silence when the same pipe sat in a script file (cameronsjo/cadence-hooks#1639). Agents move multi-stage shell into scripts routinely.

## What Changes

- A script file run by a literal path is read (up to 64 KiB). When a plain top-level command in it prints a decrypt, the hook nudges, names the script and line, and lets the command run.
- A decrypt inside a script file never blocks. Following a script's functions, branches and redirects cannot be done exactly, and an earlier blocking version of this change kept producing false blocks (ADR-0046 rule 2).
- Anything less plain (a function, loop, branch, substitution, redirect or unknown consumer) stays silent, as does a script on the repo's committed `.cadence/sops-consumers` list.
- The verdict and message for a typed decrypt do not change.

## Impact

- `crates/guardrails/src/guard_sops_decrypt.rs`, `docs/hooks.md`.
- Wiring: the hook starts only for commands its `if:` filter matches. A filter that needs `sops` in the command text never starts it for `bash probe.sh`, so the plugin's `hooks.json` must also match script runs.
