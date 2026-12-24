## Why

From a cwd inside the vault, `trash-guard` blocks everyday scripts that make a temp file, fill it, use it and delete it, because a command beside the deletion is not on its inert list (cameronsjo/cadence-hooks#1536). None of them deletes a vault file.

## What Changes

- When every deletion is of a fresh `mktemp` path, `gh`, `curl`, `jq`, `date`, `du`, text filters and `git` subcommands that read, commit, clone or send no longer keep the block.
- A `mktemp` call may hold a `/`, and `-pVault` is read as `-p Vault`.
- A `trap` action may hold a `/dev/null` redirect and a `[ … ]` test.
- `echo 'a=*'` counts as an assignment only when the command mentions `trap`.

## Capabilities

### Modified Capabilities
- `obsidian-vault`: deleting a fresh `mktemp` path.

## Impact

`crates/obsidian/src/trash_guard.rs`. Still blocked: a sibling that is not listed (`mv`, `tee`, `python3`), an unrelated assignment (`u=$(date)`), a `cd` or `[[ … ]]` beside the deletion, `&>`, a quoted template (`mktemp "/tmp/x.XXXX"`), a trap action with a literal argument (`exit 1`), a literal path deleted beside a listed sibling, and `rm -rf $(mktemp -d) # $(mktemp; ls)`.
