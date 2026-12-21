## ADDED Requirements

### Requirement: Script files a command runs
When a Bash segment runs a script file by a literal name (`bash F`, `sh F`, `source F`, `. F`, or a `*.sh`/`*.bash` path), `git-safety` SHALL read that file from the segment's directory and, when its text holds a git operation that would block or nudge if typed, nudge naming the script, that operation, a wip commit, then `git stash`. It MUST NOT block on or echo script text, MUST skip a file that is not regular UTF-8 of at most 64 KiB, and MUST NOT follow a script run from the script.

#### Scenario: History rewrite in a script
- **WHEN** a Bash command is `bash rewrite.sh` and `rewrite.sh` holds `git filter-branch -f --msg-filter cat HEAD~2..HEAD`
- **THEN** the hook exits 0 with a nudge naming script `rewrite.sh`, `git filter-branch`, a wip commit and `git stash`

#### Scenario: Script that cannot be read
- **WHEN** a Bash command is `bash missing.sh` and no such file exists
- **THEN** the hook judges only the typed text and allows it

## MODIFIED Requirements

### Requirement: Commands the guard cannot read are allowed silently
When a command runs text `git-safety` cannot read (a script file it cannot read under the next requirement, an `eval` of text built at run time, or a command named by a substitution) and no segment it does read blocks or nudges, the hook SHALL exit 0 with no output. A block or nudge from a segment it reads MUST still apply.

#### Scenario: Script run
- **WHEN** a Bash command is `bash missing.sh` (no such file) or `eval "$CMD"`
- **THEN** the hook exits 0 with no output

#### Scenario: Script beside a destructive git command
- **WHEN** a Bash command is `bash x.sh && git reset --hard`
- **THEN** the hook blocks
