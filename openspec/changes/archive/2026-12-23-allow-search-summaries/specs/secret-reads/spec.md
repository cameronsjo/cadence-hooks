## ADDED Requirements

### Requirement: A search that prints no line is allowed
`prevent-secret-leaks` MUST allow a `grep` or `rg` over a secret file when its options make it print only file names (`-l`, `grep -L`), counts (`-c`) or an exit status (`-q`), long forms included. It SHALL keep the block when an option is not in the tool's grammar, with `rg --json`, behind `xargs`, and for a file-name search in a command holding `xargs`, `parallel`, a substitution or a `while` loop, which may open the file named.

#### Scenario: Count, status and names
- **WHEN** a Bash command runs `grep -c '^FOO=' .env`, `grep -q FOO .env`, `grep -l FOO .env` or `rg -c FOO .env`
- **THEN** the hook allows

#### Scenario: Lines are printed
- **WHEN** a Bash command runs `grep FOO .env`, `rg -L FOO .env` or `grep -e -c .env`
- **THEN** the hook blocks

#### Scenario: The named file is opened
- **WHEN** a Bash command runs `grep -l FOO .env | xargs cat` or `cat $(grep -l FOO .env)`
- **THEN** the hook blocks
