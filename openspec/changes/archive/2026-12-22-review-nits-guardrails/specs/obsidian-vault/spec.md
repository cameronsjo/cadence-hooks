## RENAMED Requirements

- FROM: `### Requirement: Read-only config, archive and difftool`
- TO: `### Requirement: Read-only config and archive`

## MODIFIED Requirements

### Requirement: Read-only config and archive
`obsidian vault-git-guard` SHALL read `git config get …` and `git config list …` (after any options) as reads, and `git archive` as a read-only verb. Other `git config` writes, behind any options, MUST still block, and so MUST `git difftool`, whose `--dir-diff` can copy edits back into the work tree.

#### Scenario: Read-only git in the vault
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `git config get user.name` or `git archive HEAD -o /tmp/x.tar`
- **THEN** the hook exits 0

#### Scenario: Config write in the vault
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `git config set user.name x`, `git config --global unset user.name`, `git config -- set user.name x` or `git difftool HEAD~1`
- **THEN** the hook exits 2
