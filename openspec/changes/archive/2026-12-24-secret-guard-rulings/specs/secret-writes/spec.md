## MODIFIED Requirements

### Requirement: Writer verbs targeting a secret file block
`prevent-secret-writes` SHALL block a Bash command whose writer verb would create, overwrite, or delete a secret file (but see "A git rm that leaves the file on disk is allowed" and "A template copy onto a missing .env is allowed"), after peeling command runners (`sudo`, `env`, `nice`, `timeout`, `xargs`, `command`, `exec`, `time`). A copy from a secret file to a non-secret destination SHALL be allowed by this guard, since the read is `prevent-secret-leaks`' concern, and a quoted filename that only mentions a secret word MUST be allowed.

#### Scenario: Deleting, truncating, and teeing
- **WHEN** a Bash command runs `sudo rm ~/.ssh/id_rsa`, `truncate -s0 .env`, `tee .pgpass`, `shred .env`, or `git rm .env`
- **THEN** the hook blocks each one

#### Scenario: Copy and move destinations
- **WHEN** a Bash command runs `cp x .env`, `mv x .env`, `install x .env`, `dd of=.env`, or `rsync x .env`
- **THEN** the hook blocks each one

#### Scenario: In-place editors, downloaders, and find
- **WHEN** a Bash command runs `sed -i s/a/b/ .env`, `curl -o .env https://x`, `find . -name .env -delete`, or `find . -name .env -exec rm {} \;`
- **THEN** the hook blocks each one

#### Scenario: Copying out and prose
- **WHEN** a Bash command runs `cp .env /tmp/notes.txt` or `rm "notes about .env stuff.txt"`
- **THEN** `prevent-secret-writes` allows

## ADDED Requirements

### Requirement: A template copy onto a missing .env is allowed
`prevent-secret-writes` SHALL allow a Bash `cp` from a safe template to a file named `.env` or `.env.<name>` when the guard confirms, in every directory the command may run in, that the template is a regular file and the target does not exist. The `cp` MUST be a plain command with no runner, exactly two operands, and only the options `-a`, `-f`, `-i`, `-n`, `-p`, `-v`, `-T` or their long forms. A symlink at the target counts as existing. A template that the same command also writes, a copy that also appears in a nested script, a payload with no working directory, and any path the guard cannot read exactly MUST fall back to the block. Every other write in the command SHALL still be judged.

#### Scenario: First-time setup
- **WHEN** a Bash command runs `cp .env.example .env` or `cp -n .env.example .env.local` in a directory that holds the template and not the target
- **THEN** the hook allows

#### Scenario: Overwrite
- **WHEN** a Bash command runs `cp .env.example .env` or `cp -n .env.example .env` and `.env` exists
- **THEN** the hook blocks

#### Scenario: Values typed into the command
- **WHEN** a Bash command runs `echo KEY=x > .env.local`, `cp .env.example .env && echo KEY=x >> .env`, or `echo KEY=x > .env.example && cp .env.example .env`
- **THEN** the hook blocks

#### Scenario: Another verb or source
- **WHEN** a Bash command runs `mv .env.example .env`, `install .env.example .env`, or `cp notes.txt .env` and `.env` does not exist
- **THEN** the hook blocks
