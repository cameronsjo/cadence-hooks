## Why

#1904: `git-safety` blocks `git filter-branch` typed on the command line, but `bash rewrite.sh` running the same command passes unseen. A subagent rewrote unpushed commits this way. A cooperative agent writing its steps into a script is the accident case ADR-0046 covers, not evasion.

## What Changes

- When a Bash segment runs a script file by a literal name (`bash F`, `sh F`, `zsh F`, `dash F`, `ksh F`, `source F`, `. F`, or a `*.sh`/`*.bash` path as the command word), `git-safety` reads the file. When it holds a git operation that blocks or nudges when typed, the hook nudges, naming the script, the operation and an action that keeps what it destroys (one per kind of operation). The script's text is never echoed.
- A nudge, never a block. The guard reads the script's text, not what it will do: test and probe scripts quote `git reset --hard` as data or run it against a scratch repo, so a block would fail ADR-0046 rule 2 ("read the command exactly"). Review found two such scripts in the estate (`scripts/consumer-differential.sh` here, `scripts/test-git-hooks.sh` in dotfiles-core).
- At most 4 distinct scripts per command, and the read itself is bounded.
- Read only: a regular, UTF-8 file of at most 64 KiB, resolved against the segment's directory. Anything else (a variable or glob operand, `~`, `-c`, `-s`, stdin, a missing or oversized file) is skipped and the typed text is judged alone (ADR-0046 rule 3).
- One level only: a script run from the script is not followed.
- ADD "Script files a command runs" to `git-safety`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `git-safety`: one requirement added.

## Impact

- `crates/cadence/src/git_safety.rs`. A command that runs a script now costs one file read.
- No new blocks, so no ALLOW→BLOCK row (ADR-0046 rule 4). A command that runs a script holding a risky git operation gains a nudge.
- No `hooks.json` change in cameronsjo/cadence: git-safety already runs on every Bash call.
