# secret-push Specification

## Purpose
Secret push stops a `git push` from publishing a secret: `cadence-hooks cadence prevent-secret-push` reads what the push would send, before it runs, and blocks when a commit adds a secret-named file or a credential token, or when a commit message, tag object, or pushed ref name carries one.

## Requirements

### Requirement: Every push the command runs is judged
On PreToolUse for Bash, `prevent-secret-push` SHALL find every `git push` the command would run, including behind command runners, `git -C <dir>`, `cd` to a literal directory, chains, substitutions, and `sh -c` scripts, and judge each one in the directory it runs in. A command that runs no push, and a push whose outbound range holds nothing new, MUST be allowed silently.

#### Scenario: Ordinary push is allowed
- **WHEN** a Bash command runs `git push origin main` and the outbound commits carry no secret
- **THEN** the hook allows silently

#### Scenario: Non-push commands
- **WHEN** a Bash command runs `git status` or `echo git push`
- **THEN** the hook allows

#### Scenario: Push in another directory
- **WHEN** a Bash command runs `git -C /repo push origin main` from an unrelated directory and `/repo` has an outbound commit carrying a token
- **THEN** the hook blocks

#### Scenario: Git Bash drive path on Windows
- **WHEN** on Windows a Bash command runs `git -C /c/work/repo push origin main` and `C:/work/repo` has an outbound commit carrying a token
- **THEN** the hook blocks, as it does for `git -C C:/work/repo push origin main`

### Requirement: The outbound range is what no remote has
For each named source the guard SHALL scan the commits reachable from it and not reachable from any remote-tracking ref, so a commit already on any remote reads as published and a first push to an empty remote scans the whole history. `tag <name>` SHALL mean `refs/tags/<name>` and `@` SHALL mean `HEAD`.

#### Scenario: Already published secret
- **WHEN** a commit carrying a token was pushed earlier and a new clean commit is pushed now
- **THEN** the hook allows

#### Scenario: Pushing another branch
- **WHEN** branch `branchB` carries a token, `main` does not, and the command is `git push origin branchB`
- **THEN** the hook blocks, while `git push origin main` allows

#### Scenario: First push
- **WHEN** no remote-tracking refs exist and an old commit in history carries a token
- **THEN** the hook blocks

### Requirement: Widening flags widen the range
`--all` and `--branches` SHALL widen the range to every local branch and `--mirror` (flag or `remote.<name>.mirror`) to every ref. `--tags`, `--follow-tags`, and `push.followTags` MUST add the tag objects they would publish, re-reading tags the remote may already have.

#### Scenario: Tags push
- **WHEN** an annotated tag's message carries a token and the command is `git push --tags`
- **THEN** the hook blocks

#### Scenario: All branches
- **WHEN** a branch other than the current one carries a token and the command is `git push --all`
- **THEN** the hook blocks

### Requirement: Credential tokens in outbound content block
The guard SHALL scan every outbound commit's added lines, including the root commit and what a merge introduces, so a secret added then removed inside the range is still caught. Content MUST be matched by token grammar (known prefix, charset, length), never a list of values. The message SHALL list findings as short sha, path, and kind, at most five then `...and more`, MUST NOT contain the value, and SHALL say to rotate the secret and rewrite the commit.

#### Scenario: AWS key in a committed file
- **WHEN** an outbound commit adds `key=AKIA…` to `src/cfg.txt`
- **THEN** the hook exits 2 and stderr contains `src/cfg.txt` and `AWS access key id` but not the key

#### Scenario: Token kinds
- **WHEN** outbound content holds a GitHub, GitLab, npm, Slack, Stripe live, Google API, or `sk-` key, or a PEM private key
- **THEN** the hook blocks naming the kind

#### Scenario: Added then removed
- **WHEN** one outbound commit adds a token and a later outbound commit deletes it
- **THEN** the hook blocks

### Requirement: The scan reads what the push sends
Every git process the guard runs SHALL read the objects the push would send: replace refs MUST be off, and config that can hide content (root-commit display, relative diffs, external diff drivers, textconv, renames, binary attributes, path quoting) MUST be neutralized.

#### Scenario: Binary attribute
- **WHEN** `.gitattributes` marks a file binary and an outbound commit adds a token to it
- **THEN** the hook blocks

#### Scenario: Replace ref
- **WHEN** a replace ref maps an outbound commit carrying a token to a clean one
- **THEN** the hook blocks

### Requirement: Secret-named files block by name
An outbound commit that adds or modifies a file whose name is in the shared secret deny set SHALL block as a `secret-named file` even when its content matches no pattern. A name with a safe-template suffix (`.example`, `.template`, `.sample`, `.defaults`, `.test`, `.ci`, `.pub`) MUST skip the name check and still have its content scanned. Deleting a secret-named file SHALL be allowed.

#### Scenario: Committed dotenv file
- **WHEN** an outbound commit adds `.env` containing `FOO=bar`
- **THEN** the hook blocks naming `.env` and `secret-named file`

#### Scenario: Template with a real key
- **WHEN** an outbound commit adds `.env.example` containing a GitHub token
- **THEN** the hook blocks on the content

#### Scenario: Deleting a secret file
- **WHEN** the only outbound commit removes `.env`
- **THEN** the hook allows

### Requirement: Messages, tags, and ref names are scanned
The guard SHALL scan each outbound commit's raw header and message, each annotated tag object the push would publish, and every ref name the push writes (both sides of each refspec, the current branch of a bare push, every ref a widening flag enumerates). A finding in a ref name MUST block without echoing the ref name.

#### Scenario: Token in a commit message
- **WHEN** an outbound commit's message contains a GitHub token
- **THEN** the hook blocks

#### Scenario: Token in a branch name
- **WHEN** the pushed refspec's destination name contains a token
- **THEN** the hook blocks and stderr does not contain that name

### Requirement: Dry runs and deletions are allowed
A push with `--dry-run` or `-n`, and a push that only deletes remote refs, MUST be allowed, because nothing is published. A push that deletes one ref and publishes another SHALL still scan what it publishes.

#### Scenario: Dry run
- **WHEN** an outbound commit carries a token and the command is `git push --dry-run origin main`
- **THEN** the hook allows

#### Scenario: Delete plus publish
- **WHEN** the command deletes one remote branch and pushes a branch carrying a token
- **THEN** the hook blocks

### Requirement: A detected push it cannot fully scan warns
Once a push is detected and the guard cannot scan it completely, it SHALL let the push go ahead with a warning, and only a secret it found SHALL block (cameronsjo/cadence-hooks#1373). The warning MUST begin `prevent-secret-push: this push goes ahead without a full secret scan`, say why, and name the fix when one exists. A genuinely empty range SHALL allow silently.

#### Scenario: Limits
- **WHEN** a push would publish more than 2000 new commits, a patch over 32 MiB, or more than 16 refspec sources
- **THEN** the hook warns, for the commit cap with `the range is too large to fully scan` even when the newest 2000 are clean

#### Scenario: Unresolvable or non-commit sources
- **WHEN** a push names a source it cannot resolve, a tag or ref pointing at a tree or blob, a nested tag, or a full-length hex source that a ref is also named like
- **THEN** the hook warns

#### Scenario: Broken git
- **WHEN** a git process the guard runs fails, is missing, or times out
- **THEN** the hook warns

#### Scenario: Unscannable encoding
- **WHEN** an outbound commit's `encoding` header is not UTF-8, US-ASCII, or ISO-8859
- **THEN** the hook warns

### Requirement: A warning does not end the scan
When part of a push cannot be scanned, the parts it could read, and every later push in the same command, SHALL still be scanned, and a secret found in any of them SHALL block.

#### Scenario: A later push still blocks
- **WHEN** a Bash command runs a push the guard cannot scan, then a second push whose outbound commit carries a token
- **THEN** the hook blocks on the second push

### Requirement: Pushes outside the model warn
The guard SHALL warn on `git send-pack`, `git http-push`, `git remote-<transport>` (never the builtin `git remote`), a dashed `git-push`, and `exec -a` naming a git argv[0], read from the command text only. It SHALL warn on a submodule-recursing push only in a repository that has submodules. A value git runs as a command, set on the git command's own line, SHALL be read as a nested script when fully literal, and MUST warn when it is not literal or cannot be read.

#### Scenario: Unscannable transport
- **WHEN** a Bash command runs `git send-pack origin main`
- **THEN** the hook warns, while `git remote -v` allows

#### Scenario: Command-valued config
- **WHEN** a Bash command runs `git -c core.sshCommand="$S" push origin main` or `GIT_PAGER="$P" git log`
- **THEN** the hook warns, while `GIT_SSH_COMMAND='ssh -i key' git push` of a clean range allows

#### Scenario: Submodule push without submodules
- **WHEN** a Bash command runs `git push --recurse-submodules=on-demand` in a repository with no `.gitmodules` and no gitlinks
- **THEN** the hook judges it as an ordinary push

### Requirement: A commit made in the same call names the split
Because the guard reads the repository before the command runs, a push whose source a same-call `git commit` or `git switch -c` has not created yet SHALL warn with advice that names that command, says it `has not run`, and says to push in the next call. A push of an unborn branch with no writer in the command SHALL say it `has no commit yet`. Split into two calls, the commit MUST be scanned like any other.

#### Scenario: Commit and push together
- **WHEN** a Bash command runs `git add f; git commit -m first; git push origin HEAD:refs/heads/main2` on an orphan branch
- **THEN** the hook warns naming `git commit` and the next call

### Requirement: Aliases are not probed
The guard SHALL NOT look up a `git <sub>` in the repository's config to prove it is not an alias that pushes. A push run through a config alias MUST go ahead unscanned and without a warning: it needs deliberate setup and is not the slip this guard is for.

#### Scenario: Alias that pushes
- **WHEN** the repository config sets `alias.pp = push` and the command is `git pp origin main`
- **THEN** the hook allows

#### Scenario: Builtin is not probed
- **WHEN** the command is `git status`
- **THEN** the hook allows without probing an alias

### Requirement: The acknowledgement escape
When `CADENCE_ALLOW_SECRET_PUSH` is truthy (`1`, `true`, `yes`) in the hook's environment, a push carrying a secret the guard found SHALL be allowed and a bypass row recorded. The escape MUST be read only once a block is decided, so a clean push and a push that only warns record no row, and falsy values MUST NOT open it. An inline `CADENCE_ALLOW_SECRET_PUSH=1 git push` prefix MUST NOT count, and every block message SHALL say where to set it.

#### Scenario: Acknowledged push
- **WHEN** `CADENCE_ALLOW_SECRET_PUSH=1` is in the hook's environment and the outbound commit carries a token
- **THEN** the hook allows and records a bypass row naming `CADENCE_ALLOW_SECRET_PUSH`

#### Scenario: Falsy values
- **WHEN** the variable is `0`, `no`, or empty and the outbound commit carries a token
- **THEN** the hook blocks

#### Scenario: Escape set with nothing to block
- **WHEN** the escape is set and the push is clean
- **THEN** the hook allows and records no bypass row

#### Scenario: Escape set with only a warning
- **WHEN** the escape is set and the guard cannot fully scan a push that carries no found secret
- **THEN** the hook warns and records no bypass row

### Requirement: Documented allowances
The guard SHALL exempt from the content scan every file of a repository whose top-level path has a `cadence-hooks` component, still checking names and messages, and MUST NOT exempt a `cadence-hooks/` directory inside another repository. It SHALL trust any remote-tracking ref as published and SHALL NOT scan Git LFS object content. Pushes it does not detect (`gh repo create --push`, `git subtree push`, a push inside a script file) MUST be allowed.

#### Scenario: This repository's fixtures
- **WHEN** a commit in a repository at `/src/cadence-hooks` adds a test file holding a fake AWS key
- **THEN** the hook allows the push

#### Scenario: Push inside a script
- **WHEN** a Bash command runs `bash scripts/release.sh` and the script pushes
- **THEN** the hook allows

### Requirement: Read-only, protected, and remote-armed
The guard MUST NOT change the repository or the remote while scanning, and every git process it runs SHALL be bounded by the shared hook deadline. It SHALL be a protected guard: naming it in `CADENCE_DISABLE` MUST NOT switch it off, and only `CADENCE_BYPASS=1` does. It SHALL run in remote (cloud) sessions.

#### Scenario: Remote untouched
- **WHEN** the guard blocks a push
- **THEN** the remote repository has the same commits as before

#### Scenario: Disable refused
- **WHEN** `CADENCE_DISABLE=prevent-secret-push` is set and an outbound commit carries a token
- **THEN** the hook still blocks

### Requirement: A committed list spares reviewed secret-named paths
A repository MAY list exact repo-relative paths, one per line, in `.cadence/secret-name-exceptions`, read from the commit tree carrying the file. A leading UTF-8 BOM SHALL be stripped; whole-line `#` comments are ignored, and absolute, `..`, `.`, empty, backslash, or glob (`* ? [ ] { }`) entries MUST be dropped. The block message SHALL note these limits. Added lines are still scanned, and a silently spared push SHALL record an `exception_list` bypass row.

#### Scenario: Listed pins file
- **WHEN** a published list names `k8s/deploy-pins.env` and a commit edits it, holding only versions
- **THEN** the push is allowed and records a bypass provenance row naming `.cadence/secret-name-exceptions`

#### Scenario: BOM-prefixed exceptions list
- **WHEN** a published `.cadence/secret-name-exceptions` begins with a UTF-8 BOM before `k8s/deploy-pins.env`
- **THEN** the BOM is stripped and the listed path is spared

#### Scenario: Entry added after the file
- **WHEN** the file's commit carries no entry and a later commit adds one
- **THEN** the push blocks on the earlier commit

### Requirement: Only a benign env-stem name can be listed
Only a `<stem>.env` name whose stem names no secret SHALL be listable. Canonical dotenv files, stems naming a secret (with token-aware matching for `pass`, `pw`, `salt`, and `dsn`), key material, and credential stores MUST block even when listed. In a content-exempt repository the list MUST be ignored, so no path skips both checks.

#### Scenario: Key material cannot be listed
- **WHEN** `certs/client.p12` is listed
- **THEN** the push blocks as a `secret-named file`

#### Scenario: Benign stems containing short fragments
- **WHEN** a published list names `k8s/compass.env`, `k8s/pwa-pins.env`, or `k8s/passthrough.env` and a commit edits it without tokens
- **THEN** the push is allowed

#### Scenario: Secret stems remain unlistable
- **WHEN** `k8s/dbpass.env`, `k8s/user_pw.env`, `k8s/auth-salt.env`, or `k8s/pg_dsn.env` is listed
- **THEN** the push blocks as a `secret-named file`

### Requirement: A listed environment-named file asks
A listed name whose stem is only an environment (`production`, `prod`, `staging`, `stage`, `development`, `dev`, `local`, `test`, `qa`, `uat`), or whose entry is in no boundary commit's list (including when the range has more than 32 boundary commits), SHALL ask the operator instead of allowing, naming each path. A blocking finding in the same push MUST still block, and asks MUST NOT count toward the five-hit cap.

#### Scenario: Listed environment file asks
- **WHEN** a listed `deploy/production.env` carries no credential token
- **THEN** the guard asks the operator, naming the path

#### Scenario: Entry new to every remote
- **WHEN** a push adds `k8s/deploy-pins.env` and its list entry together, and no remote has the entry
- **THEN** the guard asks the operator, naming the path

#### Scenario: Boundary commit cap exceeded
- **WHEN** a push editing a published listed `k8s/deploy-pins.env` has more than 32 boundary commits
- **THEN** the guard fails closed to asking the operator, naming the path

#### Scenario: Listed environment file with a token
- **WHEN** a listed `deploy/production.env` carries an AWS access key
- **THEN** the push blocks

### Requirement: A private-key header counts only with a body
The guard SHALL treat a private-key header as a secret only when key material follows it: an unbroken run of at least 40 base64 characters, within 600 characters and before the next `BEGIN` or `END` line. When the scan stopped at its finding cap, a header alone SHALL still block, since the rest was not read. The first line of an unencrypted private key SHALL also count with no header beside it, since a push can add it under a header already there. A body labelled `TESTING KEY` MUST NOT count.

#### Scenario: Placeholder replaced by a real key
- **WHEN** a pushed file holds a private-key header with placeholder text, and an outbound commit replaces only that text with a real key body
- **THEN** the hook blocks

#### Scenario: Search pattern
- **WHEN** an outbound commit adds a script that greps for `-----BEGIN RSA PRIVATE KEY-----` and holds no key body
- **THEN** the hook allows

#### Scenario: Real key
- **WHEN** an outbound commit adds a private key, plain, encrypted, indented, or as one line with `\n` escapes
- **THEN** the hook exits 2

### Requirement: An underscore does not hide a token from the push scan
`prevent-secret-push` SHALL find a credential token written directly after an underscore. A body there that reads as the rest of an identifier or as a placeholder MUST NOT count.

#### Scenario: Token after an underscore in a pushed file
- **WHEN** an outbound commit adds a line with `X_` directly followed by a GitHub token
- **THEN** the push blocks

### Requirement: An unreadable diff header warns
When a `diff --git` header in the outbound patches cannot be read, `prevent-secret-push` SHALL let the push go ahead with the unscanned-push warning, naming the commit and saying that the file's name was not checked. The content added under that header SHALL still be scanned, and a secret found there, or anywhere else in the push, MUST block. When the push also carries a listed file the operator has to confirm, the question SHALL name the commit and the unchecked name too.

#### Scenario: Header alone
- **WHEN** an outbound commit's patch carries a `diff --git` header the guard cannot read, over ordinary content
- **THEN** the hook warns and exits 0

#### Scenario: Secret under the header
- **WHEN** the content added under that header holds a credential token
- **THEN** the hook blocks

#### Scenario: A file to confirm beside the header
- **WHEN** a push has such a header over ordinary content and also a listed file that asks
- **THEN** the question names the file and the commit with the unreadable header
