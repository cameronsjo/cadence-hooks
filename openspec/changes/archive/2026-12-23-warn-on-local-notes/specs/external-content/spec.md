## MODIFIED Requirements

### Requirement: Identity scan of file writes
On Write and Edit calls, `redact-external-content` SHALL run the identity tier only, over introduced text, blocking only on occurrences beyond those already in the edit's `old_string`. It MUST skip a code or config file proven local (a home dotfile, `~/.ssh/config`, `~/.config`, `~/.local`, `~/.cache` or a temp dir, outside any repo, sync tree or remote mount). A prose draft MUST still be scanned.

#### Scenario: Prose draft in a temp directory
- **WHEN** a Write to `/tmp/pr-body.md` introduces an identity term
- **THEN** the hook exits 0 with a warning

#### Scenario: Term carried through an edit
- **WHEN** an Edit's `old_string` holds an identity term once and its `new_string` holds it once
- **THEN** the hook exits 0

### Requirement: Scratch working-directory allow entries
A `scratch_cwd` allow entry SHALL match the session's canonical working directory as an anchored, component-wise prefix of the canonical directory it names (absolute, or under `~/` of the account home), and SHALL excuse nothing when it is mixed with `path`, `pattern` or `destinations`.

#### Scenario: Scratch working-directory allow requires a component boundary
- **WHEN** the term source lists a term with allow `scratch_cwd = "/w/team"` and a scratch-tree draft is written from `/w/team2`
- **THEN** the hook exits 0 with a warning, while the same draft written from `/w/team/repo` exits 0 with no message

### Requirement: Scratch drafts excused by working directory
A `scratch_cwd` allow SHALL excuse a prose draft on Write or Edit only when the draft is proven local and inside the per-user scratch tree (`/private/tmp/claude-<uid>` or `/tmp/claude-<uid>`, a directory the account owns with mode `0700`).

#### Scenario: Scratch draft from an allowed working directory
- **WHEN** the term source allows a term with `scratch_cwd = "~/work/team"` and a session working in `~/work/team/repo` writes `/private/tmp/claude-<uid>/s/<id>/issue.md` holding it
- **THEN** the hook exits 0 with no message, while the same draft written to `~/.cache/issue.md` exits 0 with a warning

## ADDED Requirements

### Requirement: Local notes warn
On a term in a prose draft proven local, `redact-external-content` SHALL exit 0 with a warning that names the term and says the write was not blocked. A draft with a `herdr-worker-*` folder in its given or resolved path, and a `.patch`, `.diff` or `.mbox` file, MUST still block.

#### Scenario: Worker brief
- **WHEN** a Write to `/tmp/herdr-worker-a1/brief.md` introduces an identity term
- **THEN** the hook exits 2

#### Scenario: Post of a local note
- **WHEN** `/tmp/n.md` holds an identity term and the command is `gh issue create --title t --body-file /tmp/n.md`
- **THEN** the hook exits 2
