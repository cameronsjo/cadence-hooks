## ADDED Requirements

### Requirement: Git counts only where it runs
`obsidian vault-git-guard` SHALL judge a `git` word only where it runs. Inside a quoted string it SHALL count only when the command holding the quote runs it as shell code (such as `sh -c`, `bash -c` or `eval`). A `git` spelled with a directory (`/usr/bin/git`) SHALL count only in command position. A mention in quoted text and a `<dir>/git` operand MUST be allowed.

#### Scenario: Git named only in quoted text or as an operand
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `grep -rn "git commit" notes/`, `git log --grep="git reset"` or `ls Tech/git`
- **THEN** the hook exits 0

#### Scenario: Quoted git run by a shell
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `bash -c "git add ."`
- **THEN** the hook exits 2
