---
section: Fixed
---

- **`prevent-secret-leaks` warns on every common way to print a variable.** `declare -p API_TOKEN`, `typeset -p`, zsh's `print` and `launchctl getenv` now warn like `echo` and `printenv` do, and so do a bare `set`, `export`, `declare` or `typeset`, which list everything. `declare -x NAME=value` no longer warns, because it only sets the variable.
