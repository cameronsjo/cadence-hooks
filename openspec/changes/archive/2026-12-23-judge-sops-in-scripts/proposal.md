## Why

`guard-sops-decrypt` read only the Bash command text, so a decrypt it refuses when typed passed when the same pipe sat in a script file (cameronsjo/cadence-hooks#1639). Agents move multi-stage shell into scripts routinely, so one action got two answers.

## What Changes

- A script file run by a literal path is read (up to 64 KiB, four per command) and blocks when a decrypt in it certainly prints: bare, piped to a command that prints its input (`cat`, `grep`, `jq .path`), or handed to one through a function, `echo "$(…)"` or `cat <(…)`. The block names the script and line, never the script's text.
- Everything else keeps the verdict it had: a store, a redirect, an unknown consumer (`kubectl apply`, `docker login`, `ssh`), a `case` or `then` branch, and a script whose own output the command stores, redirects or pipes away. Several of these block when typed.
- A run script on its own repo's committed `.cadence/sops-consumers` list, tracked and clean, passes, whichever directory it is run from.
- Unreadable, oversized, non-shell and expansion-named files are not judged, a script the same command writes first is not judged on its older text, and a script run by the script is not followed (ADR-0046 rule 3).
- The block message says a script file is read too.

## Impact

- `crates/guardrails/src/guard_sops_decrypt.rs`.
- Wiring: the hook starts only for commands its `if:` filter matches. A filter that needs `sops` in the command text never starts it for `bash probe.sh`, so the plugin's `hooks.json` must also match script runs.
