---
section: Fixed
---

- **`trash-guard` allows scripts that fill, use and delete a fresh `mktemp` file.** From inside the vault, `t=$(mktemp); git diff > "$t"; rm -f "$t"` and the `gh pr create --body-file "$body"` form blocked. When every deletion is of a path `mktemp` just made, `gh`, `curl`, `jq`, `date`, `du`, text filters and `git` subcommands that read, commit, clone or send now pass beside it. So do a `/` in the call (`mktemp /tmp/x.XXXX`), `-pVault`, and a `trap` action with a `/dev/null` redirect or a `[ … ]` test. `mv`, `tee`, an interpreter, or any other deletion in the command keeps the block. (#1536)
