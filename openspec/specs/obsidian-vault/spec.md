# obsidian-vault Specification

## Purpose
Protection for an Obsidian vault's recoverability: `cadence-hooks obsidian trash-guard`, a PreToolUse guard that blocks deleting or truncating vault files and points to the vault's `.trash/` folder instead, and `cadence-hooks obsidian trash-guard-liveness`, a SessionStart check that the guard's routes still judge as contracted.

## Requirements

### Requirement: Scoped to a configured vault
`trash-guard` SHALL judge nothing and allow every call when `OBSIDIAN_VAULT` is unset or empty. With a vault set, it SHALL compare paths after normalizing separators and trailing slashes on both sides, so a vault spelled with backslashes matches a forward-slash path. It runs unchanged in a cloud session.

#### Scenario: No vault configured
- **WHEN** `OBSIDIAN_VAULT` is unset and a Bash call runs `rm -rf notes/`
- **THEN** the hook exits 0 with no output

#### Scenario: Vault name as a prefix of another directory
- **WHEN** `OBSIDIAN_VAULT=/vault` and a Bash call runs `rm /vault-old/x.md` from `/home/me`
- **THEN** the hook exits 0

### Requirement: Deleting commands in the vault block
`trash-guard` SHALL block (exit 2) a Bash command running `rm`, `git rm` (without `--cached` or `-n`/`--dry-run`), `unlink`, `shred`, `truncate`, `find ... -delete` or `find ... -exec rm` on a vault file: a relative operand from inside the vault, a vault path (quoted or not), an ancestor, or a path reaching the vault through `..` or a symlinked parent. The message MUST contain `Obsidian vault detected` and suggest `mkdir -p <vault>/.trash && mv <file> <vault>/.trash/`.

#### Scenario: Relative delete inside the vault
- **WHEN** the cwd is `/vault/notes` and a Bash call runs `rm old.md`
- **THEN** the hook exits 2 and stderr names `.trash`

#### Scenario: Absolute vault path from outside
- **WHEN** the cwd is `/home/me` and a Bash call runs `rm "/vault/Field Reports/old.md"`
- **THEN** the hook exits 2

#### Scenario: Ancestor of the vault
- **WHEN** the vault is `/home/me/Documents/vault` and a Bash call runs `rm -rf ~/Documents`
- **THEN** the hook exits 2

### Requirement: Where a deleting verb is read
A verb SHALL count only where the shell runs it: at the head of a segment or as a `find` exec action, read past compound scaffolding (`if`, `for`, `while`, groups, `case` arms), runner prefixes and their flags (`sudo`, `xargs`, `nice`, `stdbuf`, `timeout`, `env`) and git's global options, with the verb matched case-insensitively. A re-executed operand (`eval`, `sh -c`, `bash -c`, `find -exec sh -c`) and a command or process substitution body SHALL be scanned as commands in their own right.

#### Scenario: Wrapped in a shell and a loop
- **WHEN** the cwd is the vault and a Bash call runs `for f in a; do sh -c 'rm x.md'; done`
- **THEN** the hook exits 2

#### Scenario: git global option before rm
- **WHEN** the cwd is the vault and a Bash call runs `git -C . rm note.md`
- **THEN** the hook exits 2

#### Scenario: Process substitution
- **WHEN** the cwd is the vault and a Bash call runs `cat <(rm note.md)`
- **THEN** the hook exits 2

### Requirement: Ordinary commands are allowed
`trash-guard` is wired with no prefilter, so it SHALL stay a silent allow on ordinary commands. A deleting word used as an argument, a word that merely contains `rm`, a non-deleting command naming a vault path, `mv` into `.trash/`, `find` without `-delete`, and a delete whose every operand resolves outside the vault MUST all be allowed, even from a cwd inside the vault.

#### Scenario: Look-alike commands in the vault
- **WHEN** the cwd is the vault and a Bash call runs `npm run format`, `terraform destroy` or `echo RM note.md`
- **THEN** the hook exits 0 with no output

#### Scenario: Moving to the trash
- **WHEN** the cwd is the vault and a Bash call runs `mv old.md .trash/`
- **THEN** the hook exits 0

#### Scenario: Delete outside the vault from inside it
- **WHEN** the cwd is the vault and a Bash call runs `rm /tmp/scratch.txt`
- **THEN** the hook exits 0

### Requirement: What the guard cannot read is allowed
`trash-guard` SHALL block only on a verb and operand it read exactly. A verb built by a substitution the guard cannot read (`$(which rm) x`), a body bash does not run (`trap 'rm x'` with no signal, which installs nothing), a deleting binary outside its verb list (`srm`), a runner option it cannot classify (`nice --bogus rm x`), and a relative delete after a `cd` it cannot place (`cd "$D"`, `cd -`) MUST be judged on what was read and otherwise allowed.

#### Scenario: Unlisted deleting binary
- **WHEN** the cwd is the vault and a Bash call runs `srm note.md`
- **THEN** the hook exits 0

#### Scenario: Plain cd moves the operand
- **WHEN** the cwd is `/home/me` and a Bash call runs `cd /vault && rm note.md`
- **THEN** the hook exits 2, judging `note.md` inside the vault

### Requirement: Clobbering redirects over vault files
`trash-guard` SHALL block a `>` or `>|` redirect (including `: > file`, inside `sh -c` or a substitution, and after brace expansion of the target) whose target resolves to an existing file in the vault, with a message suggesting a move to `.trash/` and `>>` or a new filename. An append (`>>`), a redirect creating a new file, and a redirect outside the vault MUST be allowed.

#### Scenario: Truncating an existing note
- **WHEN** the cwd is the vault, `note.md` exists, and a Bash call runs `: > note.md`
- **THEN** the hook exits 2

#### Scenario: Appending is allowed
- **WHEN** the cwd is the vault and a Bash call runs `echo hi >> note.md`
- **THEN** the hook exits 0

### Requirement: Empty writes and harness deletes
`trash-guard` SHALL block a Write whose content is empty or only Unicode whitespace when the target, read lexically or through a symlinked parent, is an existing vault file. A Write with real content, or to a file that does not exist yet, MUST be allowed. It SHALL block an `mcp__` tool whose name contains `delete` or `remove` when it names a vault path. An `mcp__` `move` or `rename` tool, which the matcher also reaches, and another tool's `operation: "delete"` MUST be allowed.

#### Scenario: Empty Write over a note
- **WHEN** a Write of `""` targets an existing `/vault/note.md`
- **THEN** the hook exits 2

#### Scenario: MCP delete of a note
- **WHEN** an `mcp__obsidian__delete_note` call names `/vault/note.md`
- **THEN** the hook exits 2

#### Scenario: MCP rename into the trash
- **WHEN** an `mcp__obsidian__move_note` call moves `/vault/note.md` to `/vault/.trash/note.md`
- **THEN** the hook exits 0

#### Scenario: Patch delete is not trash-guard's
- **WHEN** an `apply_patch` `*** Delete File: /vault/note.md` reaches the hook (no trash-guard matcher fires on `apply_patch`)
- **THEN** the hook exits 0

#### Scenario: Patch rename into the trash
- **WHEN** an `apply_patch` moves `/vault/note.md` to `/vault/.trash/note.md`
- **THEN** the hook exits 0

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

### Requirement: Protected guard
`trash-guard` is a protected, security-critical guard: `CADENCE_DISABLE` MUST NOT turn it off. `CADENCE_BYPASS=1` keeps its general meaning.

#### Scenario: Disable request refused
- **WHEN** `CADENCE_DISABLE=trash-guard` is set and a Bash call runs `rm note.md` from the vault
- **THEN** the hook still exits 2

### Requirement: Liveness probe at session start
`obsidian trash-guard-liveness` SHALL, at SessionStart with `OBSIDIAN_VAULT` set, run the guard's own judgement against the vault with an in-memory existence view and nudge when a probe returns the wrong verdict, naming each diverged route. The probes MUST cover `rm` from inside, `rm` of an absolute vault path from outside, `: >` over an existing file, a harness delete, an empty Write, and two controls that must allow. It MUST touch no file on disk.

#### Scenario: Healthy vault
- **WHEN** `OBSIDIAN_VAULT` names an existing directory and every route judges as contracted
- **THEN** the hook exits 0 with no output

#### Scenario: Diverged route
- **WHEN** the empty-Write route returns Allow
- **THEN** the hook exits 0 with a nudge starting `trash-guard is not judging vault deletions as contracted` that names that route

### Requirement: Liveness reporting limits
`trash-guard-liveness` SHALL be silent when `OBSIDIAN_VAULT` is unset or empty, SHALL nudge when it is set but not a directory, and MUST never block. The nudge MUST NOT echo the vault path. A vault path with characters needing shell quoting MUST skip the absolute-path probe rather than report a divergence. In a cloud session it MUST exit 0 silently.

#### Scenario: Vault is not a directory
- **WHEN** `OBSIDIAN_VAULT=/nonexistent/vault` at SessionStart
- **THEN** the hook exits 0 with a nudge saying `OBSIDIAN_VAULT` is not a directory, without printing the path

#### Scenario: Cloud session
- **WHEN** `CLAUDE_CODE_REMOTE=true` at SessionStart
- **THEN** the hook exits 0 with no output

### Requirement: A deletion behind a wrapper is judged like a bare one
From a cwd inside the vault, `trash-guard` SHALL judge a deletion that a script wrapper runs by its operands, as it judges the bare deletion. The wrappers are a shell's `-c` (`sh`, `bash`, `zsh`, `dash`), `env -S`, `script -c`, `flock`, `watch` and `su`/`runuser`, behind a runner prefix such as `sudo` or nested in one another. A wrapped deletion whose every operand is an absolute path outside the vault MUST be allowed, and one read as aimed into the vault SHALL block.

#### Scenario: Wrapped delete outside the vault
- **WHEN** the cwd is the vault and a Bash call runs `flock /tmp/l rm -f /tmp/x`, `sh -c 'rm -f /tmp/x'` or `watch -x rm -f /tmp/x`
- **THEN** the hook exits 0

#### Scenario: Wrapped delete of a vault file
- **WHEN** the cwd is the vault and a Bash call runs `sh -c 'rm -f note.md'` or `runuser -u app -- rm -f /vault/note.md`
- **THEN** the hook exits 2

#### Scenario: Wrapped delete after a plain cd
- **WHEN** the cwd is the vault, `/tmp` exists, and a Bash call runs `cd /tmp && sh -c 'rm -rf build'`
- **THEN** the hook exits 0

### Requirement: What a wrapper does not hand to the operand walk
A deletion the guard reads behind a wrapper SHALL keep the cwd verdict, a block, when the wrapper sits behind `xargs`, runs `find`, `git rm` or `eval`, runs `cd`, `pushd` or `popd` in its script, follows `ln`, `mv`, or a `cd` the walk cannot place, or has a script too deep to read in full beside a deletion the guard read. After a `cd`, so SHALL one where the wrapper has a directory or login option (`env -C`, `sudo -i`), and one with such an option inside or beside a wrapper.

#### Scenario: Wrapper changes directory itself
- **WHEN** the cwd is the vault and a Bash call runs `cd /tmp && sh -c 'cd /vault; rm x.md'`
- **THEN** the hook exits 2

#### Scenario: Wrapper moves by its own option
- **WHEN** the cwd is the vault, `/tmp` exists, and a Bash call runs `cd /tmp && env -C /vault sh -c 'rm x.md'`
- **THEN** the hook exits 2

#### Scenario: Wrapper runs find
- **WHEN** the cwd is the vault and a Bash call runs `runuser -u root find . -exec rm {} +`
- **THEN** the hook exits 2

#### Scenario: Deletion moves by its own option beside a wrapper
- **WHEN** the cwd is the vault, `/tmp` exists, and a Bash call runs `cd /tmp && flock /tmp/l echo hi; env -C /vault rm x.md`
- **THEN** the hook exits 2

#### Scenario: Sibling re-points an operand
- **WHEN** the cwd is the vault and a Bash call runs `ln -s /vault /tmp/l; sh -c 'rm -rf /tmp/l/note.md'`
- **THEN** the hook exits 2

#### Scenario: Wrapped delete behind xargs
- **WHEN** the cwd is the vault and a Bash call runs `echo note.md | xargs flock /tmp/l rm`
- **THEN** the hook exits 2

### Requirement: A git rm that leaves the file on disk is allowed
A `git rm` with `--cached` or a dry-run flag (`-n`, `--dry-run`, or a combined short flag such as `-rn`) among its options leaves the file on disk, so `trash-guard` SHALL allow it. Git reads those flags in any order with `-r`, `-q` and `-f`, ahead of any `--` or `--end-of-options`, and as unambiguous prefixes (`--cach`, `--dry`); a later `--no-cached` or `--no-dry-run` undoes its flag.

#### Scenario: Index-only git rm in the vault
- **WHEN** the cwd is the vault and a Bash call runs `git rm --cached note.md`, `git rm -r --cached sub/` or `git -C . rm --cached note.md`
- **THEN** the hook exits 0

#### Scenario: Dry-run git rm in the vault
- **WHEN** the cwd is the vault and a Bash call runs `git rm -n note.md`, `git rm --dry-run note.md`, `git rm -rn sub/` or `git -C . rm -n note.md`
- **THEN** the hook exits 0

#### Scenario: git rm that deletes the file
- **WHEN** the cwd is the vault and a Bash call runs `git rm note.md`, `git rm -- --cached`, `git rm -- -n note.md`, `git rm --cached --no-cached note.md` or `git rm -n --no-dry-run note.md`
- **THEN** the hook exits 2

#### Scenario: An option word with a backslash
- **WHEN** the cwd is the vault and a Bash call runs `git rm note.md \-- --cached`, where the shell drops the backslash and git reads `--` as the end of its options
- **THEN** the hook exits 2
- **AND** `git rm \--cached note.md` exits 0

#### Scenario: A deleting command beside it
- **WHEN** the cwd is the vault and a Bash call runs `git rm --cached note.md; rm note.md`
- **THEN** the hook exits 2

#### Scenario: A --cached inside a command substitution
- **WHEN** the cwd is the vault and a Bash call runs `git rm -f note.md $(git diff --name-only --cached)`
- **THEN** the hook exits 2

#### Scenario: A command substitution beside a --cached
- **WHEN** the cwd is the vault and a Bash call runs `git rm --cached note.md $(git ls-files -d)`
- **THEN** the hook exits 2, because the command is not plain

### Requirement: The --cached exemption applies only to a plain command
`trash-guard` SHALL honor `--cached` and `-n`/`--dry-run` only when every word of the `git rm` command is plain text (letters, digits, `._/@:+=,%-` and a leading `~/`, optionally quoted or backslash-escaped) and no `xargs` runs it. A `find -exec` action or any other shell syntax MUST be read as a deletion.

#### Scenario: Plain command behind a runner or from outside the vault
- **WHEN** a Bash call runs `sudo git rm --cached note.md` in the vault, or `git rm -r --cached ~/Documents` from `/home/me`
- **THEN** the hook exits 0

#### Scenario: Shell syntax or xargs around a --cached
- **WHEN** the cwd is the vault and a Bash call runs `git rm --cached --ignore-unmatch note.md '>' --no-cached`, `git rm --ignore-unmatch '\--cached' note.md`, `git ls-files -z | xargs -0 git rm --cached` or `find . -exec git rm --cached {} \;`
- **THEN** the hook exits 2

### Requirement: Single-writer git guard for vault working tree
`obsidian vault-git-guard` SHALL, when `OBSIDIAN_VAULT` is non-empty, block (exit 2) Bash `git` writes or unrecognised verbs targeting the vault unless every target path resolves under `<vault>/.claude/`. Read-only verbs, `git pull --ff-only`, non-destructive `git push`, and leading `CLAUDE_VAULT_GIT_OVERRIDE=1` MUST be allowed; `CADENCE_DISABLE` MUST NOT turn it off.

#### Scenario: In-vault git write blocked, .claude-scoped write allowed
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `git add .`
- **THEN** the hook exits 2
- **AND** `git add .claude/memory/note.md` exits 0

#### Scenario: Vault redirect from outside the vault
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/tmp`, and a Bash call runs `git -C /vault commit -am wip`
- **THEN** the hook exits 2

#### Scenario: Read-only git command and non-git command allowed
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `git status` or `ls -la`
- **THEN** the hook exits 0 with no output

### Requirement: Read-only config and archive
`obsidian vault-git-guard` SHALL read `git config get …` and `git config list …` (after any options) as reads, and `git archive` as a read-only verb. Other `git config` writes, behind any options, MUST still block, and so MUST `git difftool`, whose `--dir-diff` can copy edits back into the work tree.

#### Scenario: Read-only git in the vault
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `git config get user.name` or `git archive HEAD -o /tmp/x.tar`
- **THEN** the hook exits 0

#### Scenario: Config write in the vault
- **WHEN** `OBSIDIAN_VAULT=/vault`, cwd is `/vault`, and a Bash call runs `git config set user.name x`, `git config --global unset user.name`, `git config -- set user.name x` or `git difftool HEAD~1`
- **THEN** the hook exits 2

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
