## MODIFIED Requirements

### Requirement: Environment dumps only nudge
`prevent-secret-leaks` SHALL nudge, never block, when a Bash segment lists the environment (`env` or `printenv` with no command, `export -p`, a bare `set`, or `export`, `declare` or `typeset` with no argument or only `-` option words, one containing `p` or `x` and none containing `f`) or reads `/proc/<pid>/environ`. A command that only mentions such a word, or runs a program through `env`, MUST be allowed silently.

#### Scenario: printenv
- **WHEN** a Bash command runs `printenv`
- **THEN** the hook allows with a nudge that the command would dump environment variables

#### Scenario: Setting a variable
- **WHEN** a Bash command runs `declare -x API_TOKEN=abc`, `gh env list`, or `direnv allow`
- **THEN** the hook allows silently

#### Scenario: Subcommand named env
- **WHEN** a Bash command runs `gh env list` or `direnv allow`
- **THEN** the hook allows silently

## ADDED Requirements

### Requirement: Printing a secret variable only nudges
`prevent-secret-leaks` SHALL nudge, never block, when a Bash segment prints a variable whose name contains `key`, `secret`, `token`, `password`, `credential`, or `auth`: `echo`, `printf` or `print` expanding it, `declare -p` or `typeset -p` naming it, or `launchctl getenv`. A `declare -p` whose output goes to `/dev/null` only tests the variable and MUST be allowed silently.

#### Scenario: Echoing a token variable
- **WHEN** a Bash command runs `echo $SECRET_TOKEN` or `declare -p API_TOKEN`
- **THEN** the hook allows with a nudge that the command may print a secret environment variable

#### Scenario: Testing whether a token variable is set
- **WHEN** a Bash command runs `declare -p API_TOKEN >/dev/null 2>&1`
- **THEN** the hook allows silently
