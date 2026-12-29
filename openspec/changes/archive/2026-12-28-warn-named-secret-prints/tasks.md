## 1. Behavior

- [x] 1.1 Nudge on `declare -p`, `typeset -p` and `launchctl getenv` naming a secret-shaped variable, and on `print` expanding one
- [x] 1.2 Nudge on a bare `set`, and on an `export`, `declare` or `typeset` that lists every variable
- [x] 1.3 Stay silent on `declare -x NAME=value` and on a `declare -p` sent to `/dev/null`, `>&/dev/null` included
- [x] 1.4 Pin the forms that nudge and the forms that stay silent

## 2. Docs

- [x] 2.1 Add the `changes/` entry
- [x] 2.2 Archive the change in this PR
