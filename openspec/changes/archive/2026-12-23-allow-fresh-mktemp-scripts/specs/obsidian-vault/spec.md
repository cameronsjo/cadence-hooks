## MODIFIED Requirements

### Requirement: A fresh mktemp path holds no vault file
From a cwd inside the vault, `trash-guard` SHALL read a bare `$(mktemp …)` operand, or a variable the command assigned from one or a backtick `mktemp`, quoted or not, as a fresh path holding no vault file, whatever its options, template or `TMPDIR`, and allow deleting it and what makes or fills it. A call it does not read, a reassignment, an assignment that may be skipped, a suffix, an operand that may be a vault file and any sibling not inert or listed below MUST keep the block.

#### Scenario: Fresh path made, filled and deleted
- **WHEN** the cwd is the vault and a Bash call runs `t=$(mktemp); echo x > "$t"; rm -f "$t"`, `tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT`, `t=$(mktemp); rm -f $t`, `t=$(mktemp /tmp/x.XXXX); rm "$t"`, `tmp=$(mktemp -d); trap '[ -n "$tmp" ] && rm -rf "$tmp" 2>/dev/null' EXIT` or `t=$(mktemp -p .); rm "$t"`
- **THEN** the hook exits 0

#### Scenario: A call the guard does not read
- **WHEN** the cwd is the vault and a Bash call runs `rm -f $(mktemp $opts)` (a `$` in the call), `t=$(TMPDIR=. mktemp); rm "$t"` (a word before `mktemp`) or `rm -f $(mktemp --help)` (the call prints text, not a path)
- **THEN** the hook exits 2

#### Scenario: A variable that may not hold the fresh path
- **WHEN** the cwd is the vault and a Bash call runs `t=$(mktemp); t=note.md; rm "$t"`, `t=$(mktemp -d); trap 'rm -rf $t' EXIT; t=*` or `tmp=$(mktemp -d); mv note.md "$tmp"; rm -rf "$tmp"`
- **THEN** the hook exits 2

## ADDED Requirements

### Requirement: Commands that use a fresh mktemp path
When every deletion in a command is of a fresh `mktemp` path, `trash-guard` SHALL also pass a sibling that cannot move a file into it: `gh`, `curl`, `jq`, `yq`, `date`, `stat`, `du`, text filters (`grep`, `sed`, `sort`), and `git` where the subcommand reads, commits, clones, sends or lists refs. Each output redirect of such a sibling MUST be to a fresh `mktemp` path or `/dev/null`. Any other sibling MUST keep the block.

#### Scenario: A temp file filled by git or sent by gh
- **WHEN** the cwd is the vault and a Bash call runs `t=$(mktemp); git diff > "$t"; wc -l "$t"; rm -f "$t"` or `body=$(mktemp); printf hi > "$body"; gh pr create --body-file "$body"; rm -f "$body"`
- **THEN** the hook exits 0

#### Scenario: The same sibling beside another deletion
- **WHEN** the cwd is the vault and a Bash call runs `t=$(mktemp); git diff > "$t"; rm -f "$t" note.md` or `t=$(mktemp); git diff > "$t"; rm -f "$t" /tmp/a`
- **THEN** the hook exits 2

#### Scenario: A mktemp call assigned for one command only
- **WHEN** the cwd is the vault and a Bash call runs `HOME=$(mktemp -d) git status; rm -rf "$HOME"`
- **THEN** the hook exits 2, because the deletion gets the shell's own `$HOME`

#### Scenario: A sibling that can move a note or set the variable
- **WHEN** the cwd is the vault and a Bash call runs `d=$(mktemp -d); mv note.md "$d"; rm -rf "$d"`, `t=$(mktemp); git clean -fd; rm -f "$t"` or `t=$(mktemp); ls | while read t; do rm "$t"; done`
- **THEN** the hook exits 2
