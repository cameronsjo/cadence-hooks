---
section: Added
---

- **`guardrails guard-oauth-token` blocks setting `CLAUDE_CODE_OAUTH_TOKEN` on a Mac.** A `claude` started with that variable can delete the profile's login from the macOS Keychain when it exits (anthropics/claude-code#37512), which signs out every other session on the profile. The guard blocks the variable set for one `claude` or `claunch` run, and an `export`, `declare -x`, `typeset -x` or `launchctl setenv` of it. Clearing it, naming it (`gh secret set`, a search, a commit message), setting it for another program, and every system but macOS are allowed. The hook runs once the plugin wires it.
