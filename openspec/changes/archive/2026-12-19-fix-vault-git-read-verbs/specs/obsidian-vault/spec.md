## ADDED Requirements

### Requirement: Read-only config, archive and difftool
`obsidian vault-git-guard` SHALL read `git config get …` and `git config list …` (after any options) as reads, and `git archive` and `git difftool` as read-only verbs. Other `git config` writes MUST still block.

#### Scenario: Read-only git in the vault
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `git config get user.name`, `git archive HEAD -o /tmp/x.tar` or `git difftool HEAD~1`
- **THEN** the hook exits 0

#### Scenario: Config write in the vault
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `git config set user.name x`
- **THEN** the hook exits 2
