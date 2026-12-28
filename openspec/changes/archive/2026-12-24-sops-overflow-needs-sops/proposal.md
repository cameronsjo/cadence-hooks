## Why

`guard-sops-decrypt` refused any command whose brace expansion passes the tokenizer's limit (about 4,096 words), even one that has nothing to do with sops. `./x.sh {1..5000}` and `touch {a..z}{a..z}{0..9}.sh` blocked with a message about decrypted secrets. The plugin's hook filter hides this while it needs `sops` in the command text; the script nudge needs the hook to run on commands that name a `.sh` file, which would expose it.

## What Changes

- The oversized-expansion refusal applies only when the command text contains `sops`, in any letter case.
- Any other command past the limit is judged like the rest: it passes, or gets the script nudge.
- A typed decrypt, and an oversized expansion beside `sops`, still block.

## Impact

- `crates/guardrails/src/guard_sops_decrypt.rs`. No linked issue: the maintainer requested the change directly.
- A command that spells `sops` only through an oversized expansion (`{s,x}{o,x}ps…`) now passes. No honest command does that (ADR-0046 rule 1).
