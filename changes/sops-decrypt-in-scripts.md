---
section: Fixed
---

- **`guard-sops-decrypt` reads a script file the command runs.** `sops -d s.yaml | ssh host …` blocked when typed but passed as `bash probe.sh`. A script run by a literal path (`bash F`, `./F`, `source F`) now gets the same verdict, and the block names the script and line. A script that only stores the value (`x=$(sops -d …)`, or a function used only as `$(name)`) still passes, as does one on its repo's committed `.cadence/sops-consumers` list. (#1639)
