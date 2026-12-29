## Why

cameronsjo/cadence-hooks#2064: `prevent-secret-leaks` warns when a command prints a secret-named variable with `echo` or `printenv`, but says nothing when `declare -p API_TOKEN`, zsh's `print`, `launchctl getenv` or a bare `set` prints the same value. It also warns on `declare -x NAME=value`, which prints nothing.

## What Changes

- `declare -p NAME`, `typeset -p NAME` and `launchctl getenv NAME` nudge when the name is secret-shaped. zsh's `print` nudges like `echo` when it expands one.
- A bare `set`, and an `export`, `declare` or `typeset` that lists every variable, nudge like `printenv`.
- `declare -p NAME` stays silent when its output goes to `/dev/null` (`>`, `1>`, `&>` or `>&`), because a script uses that to test whether a variable is set.
- `declare -x NAME=value` no longer nudges.
- `set; git commit …` now nudges, because the bare `set` lists every variable.
- Nothing new blocks.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-reads`: the environment-dump requirement, and one added for printing a secret variable. The `echo`/`printf` rule and its scenario move from the first to the second.

## Impact

- One file of guard code, `crates/cadence/src/prevent_secret_leaks.rs`. No `hooks.json` change in cameronsjo/cadence.
- Not covered: `cat <<< "$API_TOKEN"`, `readonly -p`, and any of these forms inside `bash -c '…'`.
