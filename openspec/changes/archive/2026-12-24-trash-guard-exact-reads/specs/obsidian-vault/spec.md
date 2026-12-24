## MODIFIED Requirements

### Requirement: Ordinary commands are allowed
`trash-guard` is wired with no prefilter, so it SHALL stay a silent allow on ordinary commands. A deleting word used as an argument, a word that merely contains `rm`, a non-deleting command naming a vault path, `mv` into `.trash/`, `find` without `-delete`, and a delete whose every operand resolves outside the vault MUST all be allowed, from a cwd inside the vault too and whatever else the command runs.

#### Scenario: Look-alike commands in the vault
- **WHEN** the cwd is the vault and a Bash call runs `npm run format`, `terraform destroy` or `echo RM note.md`
- **THEN** the hook exits 0 with no output

#### Scenario: Moving to the trash
- **WHEN** the cwd is the vault and a Bash call runs `mv old.md .trash/`
- **THEN** the hook exits 0

#### Scenario: Delete outside the vault from inside it
- **WHEN** the cwd is the vault and a Bash call runs `rm /tmp/scratch.txt`
- **THEN** the hook exits 0

#### Scenario: Delete outside the vault beside another command
- **WHEN** the cwd is the vault and a Bash call runs `npm test && rm -rf /tmp/out`, `rm -rf /tmp/build-*`, `find /tmp/x -name "*.log" -delete`, `find /tmp/x -name '*.log' -exec rm {} \;`, `git -C /tmp/repo rm -r old` or `mv note.md .trash/ && rm /tmp/scratch`
- **THEN** the hook exits 0

### Requirement: What the guard cannot read is allowed
`trash-guard` SHALL block only on a verb and operand it read exactly: a literal path in the vault or a parent of it, a relative glob or a `find` start path in the vault, or a word whose literal part is already in the vault. A variable, `xargs` input, what a substitution prints, a verb or runner option it cannot read, a deleting binary outside its verb list (`srm`), a link another command makes, and a nest too deep to expand MUST be passed over.

#### Scenario: Unlisted deleting binary
- **WHEN** the cwd is the vault and a Bash call runs `srm note.md`
- **THEN** the hook exits 0

#### Scenario: Plain cd moves the operand
- **WHEN** the cwd is `/home/me` and a Bash call runs `cd /vault && rm note.md` or `cd /vault && find -L . -name x.md -delete`
- **THEN** the hook exits 2, judging the relative path inside the vault

#### Scenario: Unknown operand
- **WHEN** the cwd is the vault and a Bash call runs `rm -rf "$B"`, `ls | xargs rm`, `for f in *.md; do rm "$f"; done`, `rm -f $(cat list)` or `ln -s /vault /tmp/l; rm -rf /tmp/l/`
- **THEN** the hook exits 0

#### Scenario: Temp path from mktemp
- **WHEN** the cwd is the vault and a Bash call runs `t=$(mktemp); git diff > "$t"; rm -f "$t"` or `t=$(mktemp -d); trap 'rm -rf "$t"' EXIT; cp -r . "$t"`
- **THEN** the hook exits 0

#### Scenario: Glob or start path in the vault
- **WHEN** the cwd is the vault and a Bash call runs `rm *.md`, `find . -name "*.tmp" -delete` or `find -name x -delete`
- **THEN** the hook exits 2

#### Scenario: Glob behind a symlink to the vault
- **WHEN** the cwd is the vault, `/link` is a symlink to it, and a Bash call runs `rm /link/*.md`
- **THEN** the hook exits 2

#### Scenario: Glob in a parent of the vault
- **WHEN** the cwd is the vault and a Bash call runs `cd .. && rm -rf *`
- **THEN** the hook exits 2, because the glob matches the vault
- **AND** `cd .. && rm -f *.log` exits 0

#### Scenario: Literal part in the vault
- **WHEN** the cwd is the vault and a Bash call runs `rm "notes/$f"`, `f=note.md; rm "$f"`, `xargs rm note.md` or `ls | xargs -I{} rm /vault/{}`
- **THEN** the hook exits 2

### Requirement: The --cached exemption applies only to a plain command
`trash-guard` SHALL honor `--cached` and `-n`/`--dry-run` only when every word of the `git rm` command is plain text (letters, digits, `._/@:+=,%-` and a leading `~/`, optionally quoted or backslash-escaped) and no `xargs` runs it, so any path such a command names is judged. A `find -exec` action or any other shell syntax MUST be read as a deletion.

#### Scenario: Plain command behind a runner or from outside the vault
- **WHEN** a Bash call runs `sudo git rm --cached note.md` in the vault, or `git rm -r --cached ~/Documents` from `/home/me`
- **THEN** the hook exits 0

#### Scenario: Shell syntax or xargs around a --cached
- **WHEN** the cwd is the vault and a Bash call runs `git rm --cached --ignore-unmatch note.md '>' --no-cached`, `git rm --ignore-unmatch '\--cached' note.md`, `git ls-files | xargs git rm --cached note.md` or `find . -exec git rm --cached {} \;`
- **THEN** the hook exits 2

#### Scenario: xargs git rm that names no path
- **WHEN** the cwd is the vault and a Bash call runs `git ls-files -z | xargs -0 git rm --cached`
- **THEN** the hook exits 0

## ADDED Requirements

### Requirement: A relative deletion is judged where a directory change puts it
`trash-guard` SHALL read a relative operand from the directory a literal `cd` or `pushd` earlier in the command puts it in, also inside a subshell, a substitution or, from a cwd in the vault, a wrapper's script. After a change it cannot follow (`cd "$D"`, `cd -`, a `cd` in an `if`, `env -C`), the operand MUST be passed over, unless every directory it may run in is in the vault. A `cd` into a missing directory that no earlier command could have made leaves it where the shell started.

#### Scenario: Plain cd out of the vault
- **WHEN** the cwd is the vault, `/tmp` exists, and a Bash call runs `cd /tmp || exit 1; rm -rf build`, `bash -c 'cd /tmp && rm -rf build'` or `mkdir -p /tmp/w && cd /tmp/w && rm -rf build`
- **THEN** the hook exits 0

#### Scenario: A cd the guard cannot follow
- **WHEN** the cwd is the vault and a Bash call runs `cd "$D" && rm -rf build` or `cd /tmp && cd - && rm -rf build`
- **THEN** the hook exits 0

#### Scenario: A cd that fails
- **WHEN** the cwd is the vault, `/gone` does not exist, and a Bash call runs `cd /gone; rm note.md`
- **THEN** the hook exits 2

#### Scenario: Deletion inside an assigned value
- **WHEN** the cwd is the vault, `/tmp` exists, and a Bash call runs `cd /tmp && out=$(rm -rfv build 2>&1); echo "$out"`
- **THEN** the hook exits 0

### Requirement: Which directory changes reach a later deletion
For `trash-guard`, a directory change inside a substitution, a `( … )` subshell, a pipeline stage or a background job SHALL NOT move a deletion after it.

#### Scenario: A cd in a shell of its own
- **WHEN** the cwd is the vault and a Bash call runs `D=$(cd "$(dirname "$0")" && pwd); rm note.md` or `ls | while read d; do cd "$d"; done; rm note.md`
- **THEN** the hook exits 2

### Requirement: How much of a command is placed
From a cwd in the vault, when a command changes directory and is longer than 64 KiB, or has more than 256 segments that may delete or redirect (repeats in a row count once), `trash-guard` SHALL pass over every relative operand.

#### Scenario: More segments than the guard places
- **WHEN** the cwd is the vault and a Bash call runs `echo "cd x"`, 260 lines `git status > /tmp/o1` to `git status > /tmp/o260`, then `rm note.md`
- **THEN** the hook exits 0

## REMOVED Requirements

### Requirement: A fresh mktemp path holds no vault file
**Reason**: What a substitution prints no longer blocks, so a `mktemp` operand needs no rule of its own (cameronsjo/cadence-hooks#1638).
**Migration**: None. "What the guard cannot read is allowed" replaces it.

### Requirement: Commands that use a fresh mktemp path
**Reason**: What runs beside a deletion is no longer judged (cameronsjo/cadence-hooks#1638).
**Migration**: None. "Ordinary commands are allowed" replaces it.

### Requirement: What a wrapper does not hand to the operand walk
**Reason**: A wrapped deletion the guard cannot place or read is passed over, like a bare one (cameronsjo/cadence-hooks#1638).
**Migration**: None. "A relative deletion is judged where a directory change puts it" replaces it.
