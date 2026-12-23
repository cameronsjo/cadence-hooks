## ADDED Requirements

### Requirement: A key-name search is allowed
`prevent-secret-leaks` MUST allow `grep -o` or `rg -o` over a dotenv-family file when its one pattern starts at `^`, holds only name characters or classes of them, and ends at `=`. It SHALL keep the block for any other pattern, an option that could print more (`-z`, `-U`, `-r`), another kind of secret file, and `cut`, `sed` or `awk`. The Bash block message SHALL name the allowed form.

#### Scenario: Names only
- **WHEN** a Bash command runs `grep -oE '^[A-Za-z0-9_]+=' .env`
- **THEN** the hook allows

#### Scenario: A value may print
- **WHEN** a Bash command runs `grep -oE '^[A-Z_]+=.*' .env`, `grep -o '^[^=]*=' .env` or `cut -d= -f1 .env`
- **THEN** the hook blocks and stderr names `grep -oE '^[A-Za-z0-9_]+='`

#### Scenario: Not a dotenv file
- **WHEN** a Bash command runs `grep -oE '^[A-Z]+=' ~/.ssh/id_rsa`
- **THEN** the hook blocks
