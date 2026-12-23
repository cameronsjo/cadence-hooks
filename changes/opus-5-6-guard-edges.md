---
section: Fixed
---

- **Three small misreads in the newest guards.** `guard-oauth-token` allows `declare -xp` and `typeset -xp`, which only print the variable. `warn-plugin-cache-delete` and `warn-hc-send` no longer read a redirection such as `2> file` as something `rm` deletes or as message text.
