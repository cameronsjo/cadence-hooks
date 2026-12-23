## Why

`guard-sops-decrypt` read only the Bash command text, so a decrypt it refuses when typed passed when the same pipe sat in a script file (cameronsjo/cadence-hooks#1639). Agents move multi-stage shell into scripts routinely, so one action got two answers.

## What Changes

- A script file run by a literal path is read (up to 64 KiB, four per command) and judged by the typed-form rule. The block names the script and line, never the script's text.
- A decrypt the script only stores passes: `x=$(sops -d …)`, and the body of a function it never calls as a plain command, even when that function also writes a file. Typed, that form still blocks.
- A run script on its own repo's committed `.cadence/sops-consumers` list, tracked and clean, passes, whichever directory it is run from.
- Unreadable, oversized, non-shell and expansion-named files are not judged, a script the same command writes first is not judged on its older text, and a script run by the script is not followed (ADR-0046 rule 3).
- The block message says a script file gets the same check.

## Impact

- `crates/guardrails/src/guard_sops_decrypt.rs`.
- Wiring: the hook starts only for commands its `if:` filter matches. A filter that needs `sops` in the command text never starts it for `bash probe.sh`, so the plugin's `hooks.json` must also match script runs.
