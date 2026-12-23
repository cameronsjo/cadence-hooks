---
section: Fixed
---

- `verify-pr-autoclose-wait` now says which issues it did not check when it cannot read the repo's default branch. It still closes nothing there; before, it stayed silent, so a real straggler could stay open unnoticed. (#1923 review)
- `memory-guard` says `was N` instead of `down from N` when an edit leaves an over-limit `MEMORY.md` at the same length. (#1922 review)
- `warn-shell-gate-traps` reads `CLAUDE_CODE_SHELL` before `SHELL` to decide whether the Bash tool runs zsh, so a zsh login shell with `CLAUDE_CODE_SHELL` naming bash no longer gets the zsh advice. (#1936 review)
- `vault-git-guard` no longer blocks `git config get <key>`, `git config list` or `git archive` in a vault. None of them changes the repository. `git difftool` still blocks: `--dir-diff` can copy edits back into the work tree. (#1921)
