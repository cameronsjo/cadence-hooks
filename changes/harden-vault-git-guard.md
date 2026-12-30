---
section: Fixed
---

- **`obsidian vault-git-guard` blocks `git archive` and fails closed when configured.** `git archive` inside the vault now blocks because `-o` writes archive files to disk, `--vault <PATH>` and `obsidian/vault-git-guard=<PATH>` configure an explicit vault root alongside `settings.json` fallback, and malformed hook JSON fails closed when a vault root is configured.
