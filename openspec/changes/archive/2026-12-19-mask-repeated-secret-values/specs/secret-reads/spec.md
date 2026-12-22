## ADDED Requirements

### Requirement: Output masking covers repeated values
Once `redact-secret-output` masks a value anywhere in stdout or stderr, it SHALL mask every other whole-word occurrence of that value in both streams with the same marker, matched trimmed and out of one pair of quotes. It SHALL NOT match elsewhere a value under 6 or over 4096 bytes, spanning lines, holding a control byte or backslash, a non-value, unquoted source code (a type or a secret-named identifier), or past the first 512 distinct values or 64 KiB.

#### Scenario: The same secret under two keys
- **WHEN** a Bash command prints `{"api_token": "<secret>", "config": "<secret>"}`
- **THEN** the hook masks `<secret>` at both keys

#### Scenario: The same secret on stdout and stderr
- **WHEN** a Bash command prints `password=<secret>` on stdout and `retrying with <secret>` on stderr
- **THEN** the hook masks `<secret>` in both streams

#### Scenario: A short value
- **WHEN** a Bash command prints `password=abc12` and `label: abc12`
- **THEN** the hook masks the password and leaves `label: abc12` readable

#### Scenario: A password nested in a masked value
- **WHEN** a Bash command prints `DB_PASSWORD=postgres://app:<secret>@db/x` on stdout and `config: <secret>` on stderr
- **THEN** the hook masks `<secret>` on stderr too

#### Scenario: A value inside a longer word
- **WHEN** a Bash command prints `DB_PASSWORD=postgres`, `psql postgres` and `postgresql://h/db`
- **THEN** the hook masks `postgres` in the first two and leaves `postgresql://h/db` readable

#### Scenario: Source code
- **WHEN** a Bash command prints a Go struct with `Secret []byte` and later `func open(a []byte)`, or an object literal ending `password: password` and later `function login(password)`
- **THEN** the hook leaves the later `[]byte` and `password` readable

#### Scenario: A quoted or assigned value shaped like code
- **WHEN** a Bash command prints `DB_PASSWORD=Salt&Pepper` or `{"password": "number"}` on stdout and the same value on stderr
- **THEN** the hook masks the stderr copy

#### Scenario: Many distinct values
- **WHEN** a Bash command prints more than 512 distinct secret-named values
- **THEN** the hook masks each where it was found, and looks for other copies of only the first 512
