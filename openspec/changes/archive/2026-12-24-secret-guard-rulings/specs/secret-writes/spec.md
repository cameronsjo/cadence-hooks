## MODIFIED Requirements

### Requirement: Writer verbs targeting a secret file block
`prevent-secret-writes` SHALL block a Bash command whose writer verb would create, overwrite, or delete a secret file (but see the `git rm` and template copy exemptions), after peeling command runners (`sudo`, `env`, `nice`, `timeout`, `xargs`, `command`, `exec`, `time`). A copy from a secret file to a non-secret destination SHALL be allowed by this guard, since the read is `prevent-secret-leaks`' concern, and a quoted filename that only mentions a secret word MUST be allowed.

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
`prevent-secret-writes` SHALL allow a Bash `cp` from a safe template to a file named `.env` or `.env.<name>` when it confirms, in every directory the command may run in, that the template is a regular file and the target does not exist. A symlink at the target counts as existing. Every other write in the command SHALL still be judged.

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

### Requirement: The template copy exemption applies only to a plain cp
The template copy exemption SHALL apply only to a plain `cp` with no runner, exactly two operands, and no option but `-a`, `-f`, `-i`, `-n`, `-p`, `-v`, `-T` or its long form. It MUST NOT apply when the payload has no working directory, when a path cannot be read exactly, or when the command writes the template, repeats the copy in a nested script, or holds a substitution, heredoc, function or loop.

#### Scenario: Shapes that still block
- **WHEN** a Bash command runs `cp .env.example $D/.env`, `cp .env.example .env 2>/dev/null`, `env -C app cp .env.example .env`, `sh -c 'cp .env.example .env'`, `out=$(cd app && cp .env.example .env)` or `for d in a b; do cp .env.example .env; cd ../$d; done`, and `.env` does not exist
- **THEN** the hook blocks

### Requirement: Other steps around a template copy
The template copy exemption SHALL apply only when every earlier step of the command is one that cannot create the target: a `test`, `[` or `[[` check, an `echo` or `printf` with no redirect, a `cd` to a literal directory, `ls`, `pwd`, `true`, `mkdir`, or another exempt copy to a different target. Such a step MUST NOT redirect output to a file other than `/dev/null`. An `echo` or `printf` that names the template, with no redirect and no pipe in the command, SHALL NOT cancel the exemption.

#### Scenario: A file placed on the target first
- **WHEN** a Bash command runs `mv ../other/.env . && cp .env.example .env`, `mv ../other/.env* . ; cp .env.example .env`, `rsync -a ../other/ . && cp .env.example .env` or `git stash pop && cp .env.example .env`, and `.env` does not exist before it
- **THEN** the hook blocks

#### Scenario: Harmless steps first
- **WHEN** a Bash command runs `[ -f .env ] || cp .env.example .env` or `mkdir -p data && cp .env.example .env` and `.env` does not exist
- **THEN** the hook allows

#### Scenario: A message that names the template
- **WHEN** a Bash command runs `[ ! -f .env ] && cp .env.example .env && echo 'created .env from .env.example'` and `.env` does not exist
- **THEN** the hook allows
