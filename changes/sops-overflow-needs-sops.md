---
section: Fixed
---

- **`guard-sops-decrypt` no longer blocks a large brace range that has nothing to do with sops.** `./x.sh {1..5000}` and `touch {a..z}{a..z}{0..9}.sh` blocked with a message about decrypted secrets. A range past about 4,096 words now blocks only when the command text contains `sops`.
