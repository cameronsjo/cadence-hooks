## MODIFIED Requirements

### Requirement: Posting commands and their bodies
`redact-external-content` SHALL judge a Bash command one segment at a time and treat a segment as a post when it runs `gh pr|issue|release|gist|discussion create|comment|edit|review|reopen`, `gh pr merge`, `gh repo|label create|edit`, a `gh api` write, `git commit`, or `tea pr|issue create|comment|edit`. It SHALL scan only the flag values that segment posts, reading a `--body-file` it names. It SHALL also read the files the segment posts through `$(cat F …)`, `$(cat -- F)`, `$(< F)` or `` `cat F` `` in a value, a `< F` input redirect, or a `cat F …` stage piped straight into it, resolving a relative `F` after a leading `cd`. Text in single quotes or a quoted heredoc's body MUST NOT be read as a substitution. A file the same command writes first SHALL also be judged by the text feeding that writing segment; when every such writer's text is in view and every writer replaces the file, the file's older content on disk MUST NOT be read. A file read this way that cannot be read MUST NOT block the post; where the tier is armed it is named on stderr. A quoted mention of a posting command MUST NOT count as a post.

#### Scenario: Sibling segment is not read
- **WHEN** the command is `gh secret set N --body-file f && gh pr comment 5 -b hi`
- **THEN** the hook scans only `hi` and never opens `f`

#### Scenario: Ordinary command is allowed
- **WHEN** a Bash call runs `ls -la` or `gh pr view 5`
- **THEN** the hook exits 0 with no output and does not load the term source

#### Scenario: Heredoc in a commit message
- **WHEN** `git commit -m "$(cat <<'EOF' ... EOF)"` carries body lines
- **THEN** those body lines are scanned as the commit message

#### Scenario: Body read from a file through a substitution
- **WHEN** `draft.md` holds an identity term and the command is `gh issue create --body "$(cat draft.md)"`, `gh pr create --body-file - < draft.md` or `cat draft.md | gh pr create --body-file -`
- **THEN** the hook exits 2

#### Scenario: Substituted file the scan cannot read
- **WHEN** the term source is armed and the command is `gh issue create --body "$(cat missing.md)"` or `gh issue create --body "$(cat $F)"`
- **THEN** the hook exits 0 and stderr names the file it could not read

#### Scenario: A clean rewrite replaces a stale draft
- **WHEN** `draft.md` holds an identity term and the command is `cat > draft.md <<'EOF'` with a clean body, then `gh issue create --body "$(cat draft.md)"`
- **THEN** the hook exits 0; with `cat >> draft.md` instead it exits 2

#### Scenario: A quoted mention of cat is literal
- **WHEN** `notes.md` holds an identity term and the command is `gh pr create --body 'run $(cat notes.md)'`
- **THEN** the hook exits 0 and opens no file

### Requirement: Identity allow entries scope to what they name
A `pattern` allow entry SHALL excuse only term occurrences whose byte span falls inside a match of that pattern, never unrelated occurrences of the same term elsewhere in the text. A `path` allow entry SHALL match on normalized path-segment boundaries (splitting on `/` and `\`, collapsing `.` and `..`, and requiring a following segment when `path` ends with a separator), never as an arbitrary substring. A `scratch_cwd` allow entry SHALL match the session's canonical working directory as an anchored, component-wise prefix of the canonical directory it names (absolute, or under `~/` of the account home), and SHALL excuse nothing when it is mixed with `path`, `pattern` or `destinations`.

#### Scenario: Benign mention does not excuse a second occurrence
- **WHEN** the term source lists `acme` with allow `pattern = "Acme the English word"` and a post reads `Acme the English word. Internal: acme payroll`
- **THEN** the hook exits 2 and reports the second occurrence

#### Scenario: Path allow requires a path-segment boundary
- **WHEN** the term source lists a term with allow `path = "docs"` and a Write targets `mydocsrepo/out.md` or `docs2/out.md`
- **THEN** the hook exits 2, while a Write to `foo/docs/out.md` is allowed

#### Scenario: Scratch working-directory allow requires a component boundary
- **WHEN** the term source lists a term with allow `scratch_cwd = "/w/team"` and a scratch-tree draft is written from `/w/team2`
- **THEN** the hook exits 2, while the same draft written from `/w/team/repo` is allowed

### Requirement: Identity scan of file writes
On Write and Edit calls, `redact-external-content` SHALL run the identity tier only, over introduced text, blocking only on occurrences beyond those already in the edit's `old_string`. It MUST skip a code or config file proven local (a home dotfile, `~/.ssh/config`, `~/.config`, `~/.local`, `~/.cache` or a temp dir, outside any repo, sync tree or remote mount). A prose draft MUST still be scanned; a `scratch_cwd` allow MAY excuse one only when it is proven local and inside the per-user scratch tree (`/private/tmp/claude-<uid>` or `/tmp/claude-<uid>`, a directory the account owns with mode `0700`).

#### Scenario: Prose draft in a temp directory
- **WHEN** a Write to `/tmp/pr-body.md` introduces an identity term
- **THEN** the hook exits 2

#### Scenario: Term carried through an edit
- **WHEN** an Edit's `old_string` holds an identity term once and its `new_string` holds it once
- **THEN** the hook exits 0

#### Scenario: Scratch draft from an allowed working directory
- **WHEN** the term source allows a term with `scratch_cwd = "~/work/team"` and a session working in `~/work/team/repo` writes `/private/tmp/claude-<uid>/s/<id>/issue.md` holding it
- **THEN** the hook exits 0, while the same draft written to `~/.cache/issue.md` exits 2
