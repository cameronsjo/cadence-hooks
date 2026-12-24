## RENAMED Requirements

- FROM: `### Requirement: Opt-in block on direct dotfile edits`
- TO: `### Requirement: Opt-in nudge on direct dotfile edits`

## MODIFIED Requirements

### Requirement: Opt-in nudge on direct dotfile edits
`guard-dotfiles` SHALL do nothing unless `CADENCE_GUARD_DOTFILES` is exactly `1`. When enabled, it SHALL nudge, never block, on an `Edit` or `Write` whose path is exactly `$HOME/` plus `.zshrc`, `.zprofile`, `.zshenv`, `.aliases`, `.functions`, `.gitconfig`, or `.tmux.conf`, naming the source file `~/.dotfiles/dot_<name>` and `chezmoi apply`. A longer name, an unexpanded `~/` path, and every other tool, Bash included, MUST be allowed.

#### Scenario: Enabled edit of a protected dotfile
- **WHEN** `CADENCE_GUARD_DOTFILES=1` and an `Edit` targets `$HOME/.zshrc`
- **THEN** the hook exits 0 with a nudge containing `direct edit to a production dotfile`, `~/.dotfiles/dot_zshrc`, and `chezmoi apply`

#### Scenario: Ordinary file edit is allowed
- **WHEN** `CADENCE_GUARD_DOTFILES=1` and an `Edit` targets `$HOME/project/foo.py`
- **THEN** the hook allows silently

#### Scenario: Near-miss name is allowed
- **WHEN** `CADENCE_GUARD_DOTFILES=1` and a `Write` targets `$HOME/.zshrc.local`
- **THEN** the hook allows silently

#### Scenario: Guard not enabled
- **WHEN** `CADENCE_GUARD_DOTFILES` is unset and an `Edit` targets `$HOME/.zshrc`
- **THEN** the hook allows silently
