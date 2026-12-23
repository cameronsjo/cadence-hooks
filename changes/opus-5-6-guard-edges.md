---
section: Fixed
---

- **Four small misreads in the newest guards.** `guard-gh-merge` no longer blocks a command that merges one pull request with `gh pr merge` and another with `gh api`: that is two targets, so neither is judged. The same pull request named both ways is still judged. `guard-oauth-token` allows `declare -xp` and `typeset -xp`, which only print the variable. `warn-plugin-cache-delete` and `warn-hc-send` no longer read a redirection such as `2> file` as something `rm` deletes or as message text.
