---
section: Added
---

- **`guardrails warn-plugin-cache-delete` nudges when a recursive `rm` hits the plugin cache.** A session runs every hook and skill from the version folder it picked at start, so deleting that folder makes its later hooks fail with `Plugin directory does not exist` until `/reload-plugins`. The nudge says so and names `claude plugin update`, which adds a folder and leaves the one in use. It reads the literal path (`plugins/cache` in a `.claude…` folder or under `$CLAUDE_CONFIG_DIR`) and never blocks. The hook runs once the plugin wires it.
