---
section: Fixed
---

- **`guard-sops-decrypt` reads a script file the command runs.** `sops -d s.yaml | grep token` blocked when typed but passed as `bash probe.sh`. A script run by a literal path (`bash F`, `./F`, `source F`) now blocks when it certainly prints the decrypted text, and the block names the script and line. A script that stores the value, redirects it, or pipes it to a command that may not print it (`kubectl apply`, `docker login`, `ssh`) still passes, as does one on its repo's committed `.cadence/sops-consumers` list. (#1639)
