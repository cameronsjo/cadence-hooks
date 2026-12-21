## ADDED Requirements

### Requirement: Git counts only where it runs
`obsidian vault-git-guard` SHALL judge a `git` word only where it runs. Inside a quoted string it SHALL count only when the command holding the quote runs it as shell code (such as `sh -c`, `bash -c` or `eval`). An absolute `/…/git` SHALL count anywhere outside quotes; a relative `<dir>/git` only in command position. Text in a `#` comment or a terminated heredoc body MUST be allowed; a quote that never closes is judged.

#### Scenario: Git named only in quoted text or as an operand
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `grep -rn "git commit" notes/`, `git log --grep="git reset"` or `ls Tech/git`
- **THEN** the hook exits 0

#### Scenario: Quoted git run by a shell
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `bash -c "git add ."`
- **THEN** the hook exits 2

#### Scenario: Git named in a heredoc commit message
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `git commit -m "$(cat <<'EOF' ... EOF)" .claude/x.md` whose body mentions `git add notes.md`
- **THEN** the hook exits 0

#### Scenario: Git between two heredocs with one marker
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call writes a file from a heredoc ending in `EOF`, then runs `git add .`, then `git commit` with a second `EOF` heredoc message
- **THEN** the hook exits 2 for the `git add .`
