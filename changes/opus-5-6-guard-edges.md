---
section: Fixed
---

- **Four small misreads in the newest guards.** `guard-gh-merge` no longer blocks a command that holds both a `gh pr merge` and a `gh api` merge: two merges name two pull requests, so neither is judged. `guard-oauth-token` allows `declare -xp` and `typeset -xp`, which only print the variable. `warn-plugin-cache-delete` and `warn-hc-send` no longer read a redirection such as `2> file` as something `rm` deletes or as message text.
