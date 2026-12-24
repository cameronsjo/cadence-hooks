---
section: Fixed
---

- **`guard-sops-decrypt` nudges on a script file that prints a decrypt.** `sops -d s.yaml | grep token` blocks when typed but passed in silence as `bash probe.sh`. Running such a script by a literal path (`bash F`, `./F`, `source F`) now gets a nudge that names the script and line, and the command still runs. Only plain top-level commands in the script are read, and a decrypt inside a script never blocks. The nudge waits on a filter change in the plugin: until then the hook starts only when the typed command contains `sops` (#1639).
