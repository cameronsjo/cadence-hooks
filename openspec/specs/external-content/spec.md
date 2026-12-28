# external-content Specification

## Purpose
Checks on text about to leave the machine in an external post: `cadence-hooks cadence redact-external-content` (a PreToolUse hook on Bash, Write, Edit and every MCP tool), the `cadence-hooks cadence redact-scan` CLI action that runs the same engine on stdin or a file, and `cadence-hooks cadence warn-overshare`, a PreToolUse nudge to audit about-to-ship content for personal context. All three run unchanged in a cloud session.

## Requirements

### Requirement: Posting commands and their bodies
`redact-external-content` SHALL judge a Bash command one segment at a time and treat a segment as a post when it runs `gh pr|issue|release|gist|discussion create|comment|edit|review|reopen`, `gh pr merge`, `gh repo|label create|edit`, a `gh api` write, `git commit`, or `tea pr|issue create|comment|edit`. It SHALL scan only the flag values that segment posts, reading a `--body-file` it names. A quoted mention of a posting command MUST NOT count as a post.

#### Scenario: Sibling segment is not read
- **WHEN** the command is `gh secret set N --body-file f && gh pr comment 5 -b hi`
- **THEN** the hook scans only `hi` and never opens `f`

#### Scenario: Ordinary command is allowed
- **WHEN** a Bash call runs `ls -la` or `gh pr view 5`
- **THEN** the hook exits 0 with no output and does not load the term source

#### Scenario: Heredoc in a commit message
- **WHEN** `git commit -m "$(cat <<'EOF' ... EOF)"` carries body lines
- **THEN** those body lines are scanned as the commit message

### Requirement: Files a post reads
`redact-external-content` SHALL read the files a posting segment takes through `$(cat F …)`, `$(cat -- F)`, `$(< F)` or `` `cat F` `` in a value, a `< F` input redirect, or a `cat F …` stage piped straight into it, resolving a relative `F` after a leading `cd`. Text in single quotes or a quoted heredoc's body MUST NOT be read as a substitution. A file read this way that cannot be read MUST NOT block the post; where the tier is armed it is named on stderr.

#### Scenario: Body read from a file through a substitution
- **WHEN** `draft.md` holds an identity term and the command is `gh issue create --body "$(cat draft.md)"`, `gh pr create --body-file - < draft.md` or `cat draft.md | gh pr create --body-file -`
- **THEN** the hook exits 2

#### Scenario: Substituted file the scan cannot read
- **WHEN** the term source is armed and the command is `gh issue create --body "$(cat missing.md)"` or `gh issue create --body "$(cat $F)"`
- **THEN** the hook exits 0 and stderr names the file it could not read

#### Scenario: A quoted mention of cat is literal
- **WHEN** `notes.md` holds an identity term and the command is `gh pr create --body 'run $(cat notes.md)'`
- **THEN** the hook exits 0 and opens no file

### Requirement: Body files over the read cap
When a file a post reads, named by a body flag or read by the shell, is over 1 MiB, `redact-external-content` SHALL scan its first 1 MiB, when that is UTF-8, as posted text and, where the tier is armed, say on stderr that no more than that was checked. An over-long `--input` JSON SHALL be scanned as raw text. Size alone MUST NOT block.

#### Scenario: Body file over the read cap
- **WHEN** a 2 MiB `big.md` holds an identity term in its first 1 MiB and the command is `gh pr create --body-file big.md` or `cat big.md | gh pr create --body-file -`
- **THEN** the hook exits 2; when the term sits only past the first 1 MiB it exits 0 and stderr says at most the first 1048576 bytes are covered

### Requirement: A file the command writes first
A file the same command writes before posting it SHALL also be judged by the text feeding that writing segment. When every such writer's text is in view, every writer replaces the file, and a write surely runs before the post, the file's older content on disk MUST NOT be read; otherwise it SHALL be read as well. A write surely runs first only when it is joined to the post by `;`, `&&`, a newline or a pipe into the post, sits outside any compound command, and has no `cd` after it.

#### Scenario: A clean rewrite replaces a stale draft
- **WHEN** `draft.md` holds an identity term and the command is `cat > draft.md <<'EOF'` with a clean body, then `gh issue create --body "$(cat draft.md)"`
- **THEN** the hook exits 0; with `cat >> draft.md` instead it exits 2

### Requirement: Credential tokens in a post block
`redact-external-content` SHALL block (exit 2) a post whose text, as written, as rendered, or as the shell passes it, carries a credential token. This block MUST hold regardless of the identity tier's mode, `CADENCE_ALLOW_SENSITIVE_TERMS`, or any repo config, and any identity or shaped findings MUST follow it in the same message.

#### Scenario: Token in a PR body
- **WHEN** `gh pr create --body` carries a live-looking access token
- **THEN** the hook exits 2 even with `CADENCE_ALLOW_SENSITIVE_TERMS=1` set

#### Scenario: Token written right after a colour code or a JSON escape
- **WHEN** a posted text carries a credential token right after `ESC[31m` or a literal `\n`
- **THEN** the hook exits 2 and stderr names the token's kind without the token

#### Scenario: Token written right after a non-CSI escape or percent-encoded line break
- **WHEN** a posted text carries a credential token right after a charset-select escape (`ESC(B`), an OSC sequence (`ESC]8;;url BEL`), a 2-byte escape (`ESC=`), or `%0A`, `%0D` or `%09`
- **THEN** the hook exits 2 and stderr names the token's kind without the token

### Requirement: Identity tier blocks work-identifiable terms
`redact-external-content` SHALL load work-identifiable terms from `<account home>/.config/cadence/redaction.toml` only (the account database home, never `HOME` or `USERPROFILE`) and block (exit 2) a post carrying one, with stderr headed `redact-external-content: BLOCKED` and each term named verbatim as `[<id>] <snippet>`. No repo file MUST be able to add, remove or soften a term; only an `allow` entry in the term source (by `path`, `pattern` or `destinations`) MAY excuse a match.

#### Scenario: Term in an issue body
- **WHEN** the term source lists a term and `gh issue create --body` contains it
- **THEN** the hook exits 2 and stderr names the term's id and the matched text

#### Scenario: Repo allowlist cannot excuse it
- **WHEN** `.claude/cadence.json` `redaction.allowlist` names the same term
- **THEN** the hook still exits 2

#### Scenario: HOME set by a repo env block
- **WHEN** the hook's environment sets `HOME` to a directory with no term source and the account home has one
- **THEN** the term source in the account home is loaded and a post carrying one of its terms exits 2

#### Scenario: Term written right after a colour code or a JSON escape
- **WHEN** the term source lists a term and a posted text carries it right after `ESC[31m` or a literal `\n`
- **THEN** the hook exits 2 and stderr names the term's id

#### Scenario: Term written right after a non-CSI escape or percent-encoded line break
- **WHEN** the term source lists a term and a posted text carries it right after `ESC(B`, an OSC sequence, a 2-byte escape, or `%0A`, `%0D` or `%09`
- **THEN** the hook exits 2 and stderr names the term's id

#### Scenario: Multi-word term split by a newline
- **WHEN** the term source lists a two-word term and a posted text carries the two words separated by a newline or several spaces
- **THEN** the hook exits 2

#### Scenario: Allow pattern is written against the text as posted
- **WHEN** a term-source allow `pattern` matches the posted text as written but not its rendered form (`temp.acme` over `C:\temp\acme`, where `\t` renders as a tab)
- **THEN** the match stays excused and the hook allows it

#### Scenario: PR or issue URL selector overrides `-R` for destination allows
- **WHEN** a term-source allow has `destinations = ["me/*"]` and the command is `gh pr review https://github.com/them/other/pull/1 --body <term> -R me/tool --comment`
- **THEN** `redact-external-content` resolves the destination from the URL (`them/other`) rather than `-R` and exits 2

### Requirement: Identity allow entries scope to what they name
A `pattern` allow entry SHALL excuse only term occurrences whose byte span falls inside a match of that pattern, never unrelated occurrences of the same term elsewhere in the text. A `path` allow entry SHALL match on normalized path-segment boundaries (splitting on `/` and `\`, collapsing `.` and `..`, and requiring a following segment when `path` ends with a separator), never as an arbitrary substring.
#### Scenario: Benign mention does not excuse a second occurrence
- **WHEN** the term source lists `acme` with allow `pattern = "Acme the English word"` and a post reads `Acme the English word. Internal: acme payroll`
- **THEN** the hook exits 2 and reports the second occurrence

#### Scenario: Path allow requires a path-segment boundary
- **WHEN** the term source lists a term with allow `path = "docs"` and a Write targets `mydocsrepo/out.md` or `docs2/out.md`
- **THEN** the hook exits 2, while a Write to `foo/docs/out.md` is allowed

### Requirement: Scratch working-directory allow entries
A `scratch_cwd` allow entry SHALL match the session's canonical working directory as an anchored, component-wise prefix of the canonical directory it names (absolute, or under `~/` of the account home), and SHALL excuse nothing when it is mixed with `path`, `pattern` or `destinations`.

#### Scenario: Scratch working-directory allow requires a component boundary
- **WHEN** the term source lists a term with allow `scratch_cwd = "/w/team"` and a scratch-tree draft is written from `/w/team2`
- **THEN** the hook exits 0 with a warning, while the same draft written from `/w/team/repo` exits 0 with no message

### Requirement: Identity tier softening switches
A term source with `mode = "warn"` SHALL turn identity findings into a nudge that says it is not blocking; a term source with no `mode` MUST block, except on a local note, which warns. `CADENCE_ALLOW_SENSITIVE_TERMS` set to any value other than empty or `0` SHALL downgrade an identity block to a nudge and MUST record a bypass row naming the switch. `redact-external-content` is a protected guard, so `CADENCE_DISABLE` MUST NOT turn it off.

#### Scenario: Bypass switch armed
- **WHEN** `CADENCE_ALLOW_SENSITIVE_TERMS=1` is in the hook's environment and a post carries an identity term
- **THEN** the hook exits 0 with a nudge saying the block was suppressed and a bypass row is written

#### Scenario: Disable request refused
- **WHEN** `CADENCE_DISABLE=redact-external-content` is set and a post carries an identity term
- **THEN** the hook still exits 2

### Requirement: Identity tier fails open on its own failure
When the term source is absent or carries zero terms, the identity tier SHALL be inert and the hook MUST allow on its account. The hook MUST NOT announce an inert state per post; `redact-scan --status` and `doctor` report it. When the tier is armed, or its term source is unusable, and a posted text could not be read (an unreadable `--body-file`, stdin), the hook SHALL say so on stderr without changing the verdict.

#### Scenario: Machine without a term source
- **WHEN** no `redaction.toml` exists and a post carries text that would match on another machine
- **THEN** the identity tier contributes nothing and the hook does not block on it

#### Scenario: Term source with no terms
- **WHEN** `redaction.toml` parses and lists no terms
- **THEN** the identity tier contributes nothing and the hook does not block on it

### Requirement: Unreadable term source blocks posts
When the term source exists but cannot be read, `redact-external-content` MUST block (exit 2) every post and commit message, and every `mcp__*` call, other than one to a local tool, that carries any string the identity tier reads, object keys included, naming the path and the fix, and `redact-scan` MUST exit 1 with the same message. An absent file MUST NOT trigger either.

#### Scenario: Term source that cannot be read
- **WHEN** `redaction.toml` exists but is not a readable regular file (permissions on it or its directory, a dangling link, a directory) and a Bash call posts any text or runs `git commit` with a message
- **THEN** the hook exits 2 and stderr names the path and a `Fix:` line

#### Scenario: MCP post with a term source that cannot be read
- **WHEN** `redaction.toml` exists but is not a readable regular file and an `mcp__github__create_issue` call carries a clean `body`
- **THEN** the hook exits 2 and stderr names the path and a `Fix:` line

#### Scenario: Empty MCP call with a term source that cannot be read
- **WHEN** `redaction.toml` exists but is not a readable regular file and an MCP call's input is `{}`
- **THEN** the hook exits 0

#### Scenario: MCP call with only a key and a term source that cannot be read
- **WHEN** `redaction.toml` exists but is not a readable regular file and an MCP call's input is `{"page": 2}`
- **THEN** the hook exits 2

#### Scenario: Local path with a term source that cannot be read
- **WHEN** `redaction.toml` exists but is not a readable regular file and an MCP write names a provably local path and carries a `title` beside its `content`
- **THEN** the hook exits 2

#### Scenario: redact-scan on a term source that cannot be read
- **WHEN** `redaction.toml` exists but is not a readable regular file and `redact-scan` scans a clean body
- **THEN** it exits 1 and stderr carries the same message

### Requirement: Identity scan of file writes
On Write and Edit calls, `redact-external-content` SHALL run the identity tier only, over introduced text, blocking only on occurrences beyond those already in the edit's `old_string`. It MUST skip a code or config file proven local (a home dotfile, `~/.ssh/config`, `~/.config`, `~/.local`, `~/.cache` or a temp dir, outside any repo, sync tree or remote mount). A prose draft MUST still be scanned.

#### Scenario: Prose draft in a temp directory
- **WHEN** a Write to `/tmp/pr-body.md` introduces an identity term
- **THEN** the hook exits 0 with a warning

#### Scenario: Term carried through an edit
- **WHEN** an Edit's `old_string` holds an identity term once and its `new_string` holds it once
- **THEN** the hook exits 0

### Requirement: Scratch drafts excused by working directory
A `scratch_cwd` allow SHALL excuse a prose draft on Write or Edit only when the draft is proven local and inside the per-user scratch tree (`/private/tmp/claude-<uid>` or `/tmp/claude-<uid>`, a directory the account owns with mode `0700`).

#### Scenario: Scratch draft from an allowed working directory
- **WHEN** the term source allows a term with `scratch_cwd = "~/work/team"` and a session working in `~/work/team/repo` writes `/private/tmp/claude-<uid>/s/<id>/issue.md` holding it
- **THEN** the hook exits 0 with no message, while the same draft written to `~/.cache/issue.md` exits 0 with a warning

### Requirement: SSH client config is the one exempt file under ~/.ssh
`~/.ssh/config` SHALL count as a local config file for the file-write exemption only as that exact resolved path under the account home, read as config rather than a prose draft. No other path under `~/.ssh`, no path with a `..` component, and no `~/.ssh/config` that resolves elsewhere MUST be exempt by it; `~/.aws/config` and `~/.kube/config` MUST still be scanned.

#### Scenario: SSH client config
- **WHEN** an Edit to `~/.ssh/config`, a regular file outside any repo or sync tree, introduces an identity term
- **THEN** the hook exits 0

#### Scenario: Cloud and cluster configs stay scanned
- **WHEN** an Edit to `~/.aws/config`, `~/.kube/config`, `~/.ssh/config.d/x` or `~/.ssh/../.aws/config` introduces an identity term
- **THEN** the hook exits 2

### Requirement: Shaped tier nudges on harness vocabulary
`redact-external-content` SHALL scan posted bodies for four categories, `skill-id` (a skill id such as `cadence:attune`), `marketplace` (plugin-cache paths), `local-path` (`/Users/...`, `~/.claude/...`) and `harness-noun` (`tool_input`, `tool_response`), and nudge, never block, on a hit. The shaped tier MUST NOT run on Write or Edit calls, and repeated hits MUST each be listed.

#### Scenario: Skill id in a public PR
- **WHEN** `gh pr create --body` mentions `cadence:attune`, no audience is configured, and the target repo is not an owned repo
- **THEN** the hook exits 0 with a nudge listing the `skill-id` hit

### Requirement: Audience tiers decide which shaped hits report
A shaped hit SHALL report only when the destination tier is wider than its ceiling. Tiers run `owned-internal`, `private-external`, `public`; built-in ceilings are `owned-internal`, and `always` reports everywhere. The destination tier MUST come from `CADENCE_AUDIENCE`, then the config's `originAudience`, then `public`; an unknown value MUST read as `public`. When every post target is owned per `CADENCE_ALLOWED_OWNERS`, `skill-id`, `marketplace` and `harness-noun` hits MUST be dropped.

#### Scenario: Owned-internal audience
- **WHEN** `CADENCE_AUDIENCE=owned-internal` and a commit message mentions `tool_input`
- **THEN** the hook exits 0 with no shaped nudge

#### Scenario: Unknown audience value
- **WHEN** `CADENCE_AUDIENCE=everyone` and a post mentions `~/.claude/settings.json`
- **THEN** the hook nudges as for `public`

### Requirement: Per-repo redaction config
The `redaction` section of `.claude/cadence.json` SHALL tune the shaped tier only: `originAudience`, per-category `ceiling`, `additionalPatterns` and `allowlist`. A malformed key MUST be dropped and named in the nudge. A post to a repo that is none of the checkout's remotes MUST NOT inherit the checkout's allowlist, ceilings or `originAudience`. A post carrying a fenced block over 40 lines to a stated `public` audience SHALL add a pasted-output nudge.

#### Scenario: Post to a foreign repo
- **WHEN** the checkout's allowlist covers a hit and the post runs `gh issue create -R other/repo`
- **THEN** the hit is still reported, with a note naming the foreign destination

### Requirement: redact-scan CLI scan
`cadence-hooks cadence redact-scan` SHALL scan stdin or `--file <path>` with the same credential, identity and shaped tiers, printing shaped hits to stderr as `[<category>]:<line>:<snippet>`. Exit MUST be 0 when clean, 1 on a credential token, a shaped hit, an enforced identity hit or an unusable source, and 2 on usage errors (bad `--audience` or `--repo`, unreadable file). `--repo OWNER/REPO` sets the destination; audience resolves from `--audience`, `CADENCE_AUDIENCE`, config, then `public`.

#### Scenario: Clean body
- **WHEN** `echo "Fixes the parser" | cadence-hooks cadence redact-scan` runs
- **THEN** it exits 0 with no hit lines

#### Scenario: Shaped hit
- **WHEN** the scanned text mentions `tool_response` with no audience set
- **THEN** stderr carries `[harness-noun]:1:tool_response` and the exit status is 1

#### Scenario: Credential token
- **WHEN** the scanned text carries a GitHub token, at any `--audience`, in either identity mode, or with `CADENCE_ALLOW_SENSITIVE_TERMS=1` set
- **THEN** stderr carries the credential block and the exit status is 1

#### Scenario: Unarmed identity tier
- **WHEN** no term source exists
- **THEN** stderr carries one line saying the identity tier is not armed and the exit status is unchanged

### Requirement: redact-scan status, validation and init
`redact-scan --status` SHALL print whether the identity tier is armed, with its mode, `term_count` and `term_digest` when armed, and exit 0 armed or 1 not armed. `--validate-config` SHALL exit 0 for a valid term source and 2 with each problem on stderr. `--init` SHALL add a starter `redaction` section to `<git root>/.claude/cadence.json`, leave an existing section unchanged, and refuse (exit 2) to write through a symlink or into invalid JSON.

#### Scenario: Status without a term source
- **WHEN** `cadence-hooks cadence redact-scan --status` runs with no `redaction.toml`
- **THEN** it prints a line containing `redaction identity tier: NOT ARMED` and exits 1

#### Scenario: Init on an existing section
- **WHEN** `.claude/cadence.json` already has a `redaction` section and `--init` runs
- **THEN** the file is unchanged and the exit status is 0

### Requirement: Overshare audit triggers
`cadence warn-overshare` SHALL nudge, never block, with a `Pre-ship audit:` message to check outgoing content for personal context (health, relationships, non-technical biography). It fires on a Bash command with `git push` or a posting segment as `redact-external-content` defines it (not `git commit`, a `gh api` write with no prose field, or `gh pr merge` with no new text), and on a Write, Edit or MultiEdit to a `/docs/field-reports/` path. Reads, views and listings MUST be allowed.

#### Scenario: Commit with a push nudges
- **WHEN** a Bash call runs `git commit -m 'x' && git push`, which carries a push as well as the commit
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Commit with a post nudges
- **WHEN** a Bash call runs `git commit -m 'x' && gh pr create --title t`
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Push nudges
- **WHEN** a Bash call runs `git push origin main`
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Ordinary command is allowed
- **WHEN** a Bash call runs `gh pr view 5` or `git status`
- **THEN** the hook exits 0 with no output

#### Scenario: Quoted mention
- **WHEN** the command is `echo 'docs: gh pr comment usage'`
- **THEN** the hook exits 0 with no output

#### Scenario: Push or post after a silenced commit
- **WHEN** a commit-only command has run silently in the session, and the session's first `git push`, `gh pr create`, `gh pr comment`, `gh issue create`, `gh release create`, `gh api` write with a prose field or `gh repo edit` follows, or a Write targets `/docs/field-reports/x.md`
- **THEN** that call exits 0 with a nudge

#### Scenario: Post to another repo after a reminder
- **WHEN** a Bash call has run `git push origin feat` and printed the reminder, and later in the same session a call runs `gh pr comment 5 -R someone/other-repo --body hi` or `git -C ../elsewhere push origin main`
- **THEN** that call exits 0 with a nudge containing `overshare`

#### Scenario: Merge with no new text
- **WHEN** a Bash call runs `gh pr merge 5 --squash --delete-branch` or `gh pr merge 5 -R o/r --match-head-commit <sha>`
- **THEN** the hook exits 0 with no output

#### Scenario: Merge that carries text
- **WHEN** a `gh pr merge` has `--body`, `--body-file`, `--subject` or a short form of one, a flag the hook does not know, or a variable after the PR selector
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Merge beside a push or a post
- **WHEN** a Bash call runs `gh pr merge 5 --squash && gh pr comment 5 --body done`
- **THEN** the hook exits 0 with a nudge containing `overshare`

### Requirement: Overshare audit escapes
`warn-overshare` SHALL allow a write whose path starts with a non-empty `OBSIDIAN_VAULT`. With `CADENCE_SKIP_OVERSHARE_AUDIT=1` exactly, it SHALL allow every call and record a bypass row only for a call that would have nudged; any other value MUST NOT silence it. It MAY also be silenced through the `nudges` map of `.claude/cadence.json`.

#### Scenario: Vault write
- **WHEN** `OBSIDIAN_VAULT=/vault` and a Write targets `/vault/docs/field-reports/x.md`
- **THEN** the hook exits 0 with no output

#### Scenario: Skip switch on an unrelated call
- **WHEN** `CADENCE_SKIP_OVERSHARE_AUDIT=1` is set and a Bash call runs `ls`
- **THEN** the hook exits 0 and records no bypass row

### Requirement: Identity scan of MCP calls
On an `mcp__*` call, `redact-external-content` SHALL run the identity tier over every string value in the call's input at any depth, object keys included, read from the payload as sent so a field that fails the typed parse is still read. The top-level `file_path`/`path` SHALL be scanned like any other string. The shaped tier MUST NOT run on MCP calls.

#### Scenario: Issue body through an MCP tool
- **WHEN** an `mcp__github__create_issue` call carries an identity term only in `body`
- **THEN** the hook exits 2

#### Scenario: Term in a nested block array
- **WHEN** an MCP call carries an identity term only in a string nested in an array of objects
- **THEN** the hook exits 2

#### Scenario: Term only in a local-looking path
- **WHEN** an MCP write's `path` is an absolute path in a system temp dir naming a directory that holds an identity term, and its `content` is clean
- **THEN** the hook exits 2

#### Scenario: Term in a repo file path
- **WHEN** an `mcp__github__create_or_update_file` call's `path` is `docs/<term>-notes.md` and its `content` is clean
- **THEN** the hook exits 2

### Requirement: MCP command strings are scanned
On an `mcp__*` call, a `command` or `cmd` string SHALL be scanned like any other string. On a local shell tool (`mcp__iterm__write_to_terminal`), the key the Bash surface reads (`command`, else `cmd`) MUST NOT get the identity tier; the credential tier SHALL still read it. A shell `command` SHALL also get the Bash-surface checks, and a nudge from the string scan SHALL be shown beside their result.

#### Scenario: Command sent to a server
- **WHEN** an `mcp__slack__run_command` call's `command` holds an identity term
- **THEN** the hook exits 2

#### Scenario: Command a local terminal runs
- **WHEN** an `mcp__iterm__write_to_terminal` call's `command` is `cd ~/<term-dir> && ls`
- **THEN** the hook exits 0

#### Scenario: Token in a local terminal command
- **WHEN** an `mcp__iterm__write_to_terminal` call's `command` holds a token
- **THEN** the hook exits 2

#### Scenario: Warn-mode finding beside a command
- **WHEN** the term source is in warn mode and an MCP call carries `command: ls` and an identity term in `body`
- **THEN** the hook exits 0 and shows the finding

### Requirement: Credential scan of MCP calls
On every `mcp__*` call, local tools included, `redact-external-content` SHALL run the credential tier over every string in the input, the top-level `file_path`/`path`, the content beside any path and old-side edit text included, with or without a term source and in every identity mode. A token MUST block, and no bypass applies.

#### Scenario: Token in an MCP issue body
- **WHEN** an `mcp__github__create_issue` call carries a GitHub token only in `body` and no term source exists
- **THEN** the hook exits 2 and the message names the token's kind without the token

#### Scenario: MCP edit removes a token
- **WHEN** an MCP edit's `old_string` holds a token and its `new_string` does not
- **THEN** the hook exits 2, since the server receives the old side too

#### Scenario: Token typed into another agent
- **WHEN** an `mcp__herdr-bridge__send` call's `text` holds a token
- **THEN** the hook exits 2

#### Scenario: Token in a file path
- **WHEN** an MCP write's `path` holds a token, local or not
- **THEN** the hook exits 2

### Requirement: Local MCP tools skip the identity tier
The identity tier MUST NOT run on a call to a local tool: `c3` `compact`, `model` or `rename`, `easel` `chart`, `herdr-bridge` `panes` or `read`, `qmd` `query`, `get`, `multi_get`, `metadata` or `status`, or a `rea` tool on the binary's list of rea tools that neither launch a process, reach the network, nor write files. Server and tool are the text after `mcp__` split at the next `__`, matched exactly. Every other call SHALL get the identity tier, and every call SHALL get the credential tier.

#### Scenario: Local tool call
- **WHEN** an `mcp__herdr-bridge__read` call carries an identity term
- **THEN** the hook exits 0

#### Scenario: Prompt typed into another agent
- **WHEN** an `mcp__herdr-bridge__send` call carries an identity term
- **THEN** the hook exits 2

#### Scenario: Server that only resembles a listed one
- **WHEN** an `mcp__c3x__post` call carries an identity term
- **THEN** the hook exits 2

#### Scenario: rea tool that reaches a process or the network
- **WHEN** an `mcp__rea__gdb_console` call carries an identity term
- **THEN** the hook exits 2

#### Scenario: Tool name holding another separator
- **WHEN** an `mcp__rea__cloud__post` call carries an identity term
- **THEN** the hook exits 2

#### Scenario: Search of local notes
- **WHEN** an `mcp__qmd__query` call carries an identity term
- **THEN** the hook exits 0, and exits 2 when it carries a token

### Requirement: No path exemption on MCP calls
An MCP call's `file_path` or `path` MUST NOT exempt any string from either tier, whatever it names, and a `path`-scoped allow entry MUST NOT apply to an MCP call: whether a path is local is known only for this machine, and the server that receives the call may be remote. The term source, a code or config file proven local and `~/.ssh/config` are exempt on `Write` and `Edit` only.

#### Scenario: Token beside a local-looking path
- **WHEN** an `mcp__sandbox__write_file` call's `path` is `/tmp/notes.json` and its `content` holds a token
- **THEN** the hook exits 2

#### Scenario: Local source and remote destination
- **WHEN** an MCP call's `file_path` is a provably local path and its `path` is `docs/<term>.md`
- **THEN** the hook exits 2

#### Scenario: Path-scoped allow entry on an MCP call
- **WHEN** the term source holds an allow entry scoped to `path = "docs/"` and an `mcp__github__create_or_update_file` call's `path` is `docs/x.md` with an identity term in `content`
- **THEN** the hook exits 2

### Requirement: MCP edits count against their old-side text
In an MCP call, a string under an old-side key (`old_string`, `oldString`, `old_str`, `old_text`, `oldText`) beside a new-side string MUST NOT get the identity tier; with no new-side sibling it SHALL get it. The credential tier reads it either way. A new-side string beside it (`new_string`, `newString`, `new_str`, `new_text`, `newText`, `content`) MUST block only on each term's occurrences beyond that term's occurrences in the old-side text; any other string beside it MUST be scanned in full.

#### Scenario: MCP edit removes a term
- **WHEN** an MCP edit's `oldText` holds an identity term and its `newText` does not
- **THEN** the hook exits 0

#### Scenario: MCP edit adds an occurrence
- **WHEN** an MCP edit's `oldText` holds an identity term once and its `newText` holds it twice
- **THEN** the hook exits 2

### Requirement: Overshare commit exemption
A `git commit` SHALL NOT trigger the overshare reminder when its command text never contains the substring `push`, in any form: plain, after a `cd` or `git add`, with `git -C` or another global option, or with a message built by substitution. A command that also carries a push or a posting segment SHALL still trigger it, for the push or the post.

#### Scenario: Commit alone is silent
- **WHEN** a Bash call runs `git commit -m 'x'`, `cd other && git commit -m 'x'`, `git -C other commit -m 'x'` or `git commit -m "$(cat msg.txt)"`
- **THEN** the hook exits 0 with no output

### Requirement: Overshare push recognition
`warn-overshare` SHALL read a push two ways, and either SHALL trigger it: a `git` invocation whose subcommand is `push`, read past git's global options, before a separator or a `)`, and inside a subshell, group, `sh -c` script, `eval` or command substitution; and the two words `git push` side by side in the whitespace-split command, with no trimming. A word that only starts with `push`, and `push` as another subcommand's argument, MUST NOT trigger it through these two readings.

#### Scenario: Push past a global option
- **WHEN** a Bash call runs `git -C dir push`, `git -c k=v push` or `git --no-pager push`
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Push ended by a separator or inside a group
- **WHEN** a Bash call runs `git push;`, `git push|cat`, `{ git push; }`, `(cd x && git commit -m y && git push)` or `bash -c 'cd x && git push'`
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Wrapped push
- **WHEN** a Bash call runs `time -p git push`, `ssh host git push` or `docker exec c git push`
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Words that spell the pair
- **WHEN** a Bash call runs `echo git push`, which carries the two words side by side but is not a push
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Not a push
- **WHEN** a Bash call runs `git push-something`, `git stash push` or `echo 'git push'`
- **THEN** the hook exits 0 with no output

### Requirement: Overshare commit that spells push
`warn-overshare` SHALL trigger on a commit whose command text contains the substring `push` anywhere, case-sensitive and read as raw text, so a push that reminded through its commit before still reminds in any shape that carries that substring. That raw-text boundary applies only to the commit arm: a push the parsed arm reads (such as one split by a line continuation) still reminds, while an unrecognized push after a commit without that substring stays silent.

#### Scenario: Commit plus a wrapped push
- **WHEN** a Bash call runs `git commit -m x && ssh host 'git push'`, `git commit -m x && docker exec c git -C d push` or `git commit -m x && make push`
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Commit message that spells push
- **WHEN** a Bash call runs `git commit -m "fix: push hangs"`
- **THEN** the hook exits 0 with a nudge containing `overshare`

#### Scenario: Commit plus a target that never spells push
- **WHEN** a Bash call runs `git commit -m x && make deploy`
- **THEN** the hook exits 0 with no output

### Requirement: Agent edits to the term source block
A Write or Edit to the term source by its literal path MUST block (exit 2) whatever the tier's state, with a message naming the operator's terminal and the `~` form of the path. When the term source exists, a path that resolves to it through symlinks MUST block too. A non-literal spelling of a term source that does not exist yet is not recognised: the check cannot resolve it, so it does not block. The block MUST apply before the local-config exemption.

#### Scenario: Agent edit to the term source
- **WHEN** a Write to the term source adds an allow entry
- **THEN** the hook exits 2 and the message names the operator's own terminal

#### Scenario: A file next to the term source
- **WHEN** a Write to `redaction.toml.bak` beside the term source carries the same content
- **THEN** the hook exits 0

#### Scenario: First write through a symlinked spelling
- **WHEN** the term source does not exist and a Write names it through a symlinked parent directory
- **THEN** the hook does not block on the term-source check

### Requirement: Identity block names the rest of the batch
When the identity tier blocks, its message SHALL say that this call did not run and that other tool calls sent in the same message were not stopped by the block and may already have run. A message that does not block (warn mode, or the `CADENCE_ALLOW_SENSITIVE_TERMS` bypass) MUST NOT carry that line.

#### Scenario: Enforce mode block
- **WHEN** the identity tier is in enforce mode and a post or a Write/Edit carries a listed term
- **THEN** the hook exits 2 and stderr says other tool calls sent in the same message were not stopped

#### Scenario: Warn mode
- **WHEN** the identity tier is in warn mode and a post carries a listed term
- **THEN** the hook does not block and stderr carries no line about other tool calls in the same message

### Requirement: Overshare reminder once per destination
Within one session, `warn-overshare` SHALL stay silent on a command when it has already reminded about every destination the command sends to. A push, or a commit that triggers the reminder, goes to the repository its remote names. A `gh pr|issue comment|edit|review|reopen|merge` whose URL, or whose number together with `-R`, follows the verb has that thread. A thread write SHALL remind again when its arguments or a body file's content changed.

#### Scenario: Second commit and push in one repository
- **WHEN** `git commit -m 'one' && git push` has nudged, and the same session runs `git commit -m 'two' && git push` in that repository
- **THEN** the second call exits 0 with no output

#### Scenario: Another repository, thread or session
- **WHEN** a push or a `gh pr edit 12 -R o/r` has nudged, and a later call pushes to another repository, edits pull request 13, or repeats the command in a new session
- **THEN** that call exits 0 with a nudge

#### Scenario: New text on a known thread
- **WHEN** `gh pr comment 12 -R o/r --body one` or `gh pr edit 12 -R o/r --title one` has nudged, and the session runs the same command with `two`
- **THEN** that call exits 0 with a nudge

#### Scenario: Body file unchanged, then edited
- **WHEN** `gh pr edit 12 -R o/r --body-file b.md` has nudged and runs again in the session
- **THEN** it exits 0 with no output while `b.md` is unchanged, and with a nudge once `b.md` has different content

### Requirement: Overshare reminder per agent
`warn-overshare` SHALL record a reminder for the agent that saw it, so a reminder shown to a subagent MUST NOT silence the main thread, and one shown to the main thread MUST NOT silence a subagent.

#### Scenario: Subagent, then main thread
- **WHEN** a subagent's `git push` has nudged, and the main thread of the same session runs `git push` in that repository
- **THEN** the main thread's call exits 0 with a nudge

### Requirement: Overshare reminder without a readable destination
`warn-overshare` SHALL remind every time when it cannot read every destination of the command exactly, when the payload carries no session id or working directory, and when its session state cannot be read or written. A write to `/docs/field-reports/` SHALL remind every time. A call silenced by `CADENCE_SKIP_OVERSHARE_AUDIT=1` MUST NOT count as a reminder.

#### Scenario: Destination not readable
- **WHEN** `gh pr create --title t`, `gh pr comment 12 --body hi` (no `-R`), `gh pr comment 12 -R o/r --body "$MSG"`, `gh api repos/o/r/issues -f body=x`, `ssh host git push`, `git push "$REMOTE"` or `gh pr edit 12 --body-file -` runs twice in a session
- **THEN** each call exits 0 with a nudge

#### Scenario: Session state not readable
- **WHEN** the marker directory cannot be created or the marker for the destination is not a regular file, and `git push` runs twice in a session
- **THEN** each call exits 0 with a nudge

### Requirement: Local notes warn
On a term in a prose draft proven local, `redact-external-content` SHALL exit 0 with a warning that names the term and says the write was not blocked. A draft with a `herdr-worker-*` folder in its given or resolved path, and a `.patch`, `.diff` or `.mbox` file, MUST still block.

#### Scenario: Worker brief
- **WHEN** a Write to `/tmp/herdr-worker-a1/brief.md` introduces an identity term
- **THEN** the hook exits 2

#### Scenario: Post of a local note
- **WHEN** `/tmp/n.md` holds an identity term and the command is `gh issue create --title t --body-file /tmp/n.md`
- **THEN** the hook exits 2

### Requirement: Malformed term source blocks posts
When the term source is read but does not parse as a term list, `redact-external-content` MUST block (exit 2) the same posts, commit messages and `mcp__*` calls that an unreadable one blocks, naming the path, the line of the error when the parser gives one, and the fix. The message MUST NOT carry the parser's own text, which can quote a value from the file. `redact-scan` MUST exit 1 with the same message, and `--validate-config` names the error in full.

#### Scenario: Term source that does not parse
- **WHEN** `redaction.toml` has a syntax error or a value of the wrong type and a Bash call posts any text or runs `git commit` with a message
- **THEN** the hook exits 2 and stderr names the path, the line and a `Fix:` line

#### Scenario: Command that posts nothing
- **WHEN** `redaction.toml` does not parse and a Bash call runs `ls -la`
- **THEN** the hook exits 0

#### Scenario: redact-scan on a term source that does not parse
- **WHEN** `redaction.toml` does not parse and `redact-scan` scans a clean body
- **THEN** it exits 1 and stderr carries the same message

### Requirement: An underscore ends a word beside an identity term
`redact-external-content` and `redact-scan` SHALL match an identity term that has an underscore directly before or after it as they match one beside a space. A letter or digit there MUST still prevent the match. A term whose own first or last character is an underscore MUST NOT match when another word character is beside that underscore.

#### Scenario: Term inside an identifier
- **WHEN** the term source lists `acme` and a posted text carries `ACME_TOKEN` or `my_acme`
- **THEN** the hook exits 2 and stderr names the term's id and the term without the underscore

#### Scenario: Term that is part of a longer word
- **WHEN** the term source lists `acme` and a posted text carries `acmecorp_token`
- **THEN** the hook allows it

### Requirement: A dot joins the words of an identity term
`redact-external-content` and `redact-scan` SHALL match a multi-word identity term whose words are joined by exactly one dot with nothing else beside it, as they match one joined by a space, `-` or `_`. A dot with a space, a newline or another dot beside it MUST NOT join two words, and neither MUST words with nothing between them. On an edit, a dotted spelling in the replaced text SHALL cover only a dotted one in the new text, while any other spelling covers either.

#### Scenario: Term as a hostname or package name
- **WHEN** the term source lists `acme widget` and a posted text carries `com.acme.widget`
- **THEN** the hook exits 2 and stderr names the term's id and `acme.widget`

#### Scenario: Sentence break or camelCase
- **WHEN** the term source lists `acme widget` and a posted text carries `Acme. Widget` or `AcmeWidget`
- **THEN** the hook allows it

#### Scenario: Edit that respells a dotted term
- **WHEN** the term source lists `acme widget` and an Edit to a repo file replaces `acme.widget` with `acme widget`
- **THEN** the hook exits 2, while an Edit that keeps `acme.widget` is allowed

### Requirement: An underscore does not hide a credential token
`redact-external-content` and `redact-scan` SHALL match a credential token that has an underscore directly before it. A body there that reads as the rest of an identifier or as a placeholder (no digit in an AWS or Slack token; no mix of digits, upper and lower case in the others) MUST NOT match.

#### Scenario: Token after an underscore
- **WHEN** a posted text carries `X_` directly followed by a credential token
- **THEN** the hook exits 2

#### Scenario: Identifier that holds a token prefix
- **WHEN** a posted text carries `test_github_pat_rejects_expired_tokens` or `REGION_ASIAPACIFICSOUTHEAST1`
- **THEN** the hook allows it

### Requirement: File write block names the file write
When the identity tier blocks a Write or Edit, `redact-external-content` SHALL say the terms are in a file write, that the call posts nothing, and that the text can leave the machine later without another scan. It MUST NOT call the text outgoing content.

#### Scenario: Edit of a tracked settings file
- **WHEN** an Edit of a `settings.json` inside a repo introduces an identity term
- **THEN** the hook exits 2 and stderr says the term is in a file write and that the call posts nothing

### Requirement: Shell writes to the term source nudge
On PreToolUse for Bash, `warn-term-source-write` SHALL nudge (exit 0) when a redirect, `tee`, `cp`, `mv`, `rm` or `sed -i` writes, moves or deletes the term source by its exact path: absolute, or spelled `~/`, `$HOME/` or `${HOME}/`. The nudge MUST ask for the operator to make the edit in their own terminal and say it is not a block. The hook MUST NOT block, and a per-repo nudge setting MUST NOT silence it.

#### Scenario: Weakening or removing the file
- **WHEN** a Bash command runs `sed -i s/block/warn/ ~/.config/cadence/redaction.toml`, `echo x >> ~/.config/cadence/redaction.toml`, `mv ~/.config/cadence/redaction.toml /tmp/x` or `rm "$HOME/.config/cadence/redaction.toml"`
- **THEN** the hook exits 0 with a nudge naming the operator's own terminal

#### Scenario: Reading or copying the file out
- **WHEN** a Bash command runs `cat ~/.config/cadence/redaction.toml` or `cp -t /tmp ~/.config/cadence/redaction.toml`
- **THEN** the hook allows silently

#### Scenario: Path the hook does not resolve
- **WHEN** a Bash command runs `cd ~/.config/cadence && rm redaction.toml`, `rm -rf ~/.config/cadence` or `rm "$CFG/redaction.toml"` with `CFG` not set in the command
- **THEN** the hook allows silently

### Requirement: Identity scan of MultiEdit and NotebookEdit
`redact-external-content` SHALL scan a MultiEdit and a NotebookEdit as it scans an Edit. Each MultiEdit edit counts against its own `old_string`. A NotebookEdit that replaces a cell counts against that cell's source on disk, found by its `id` or by its `cell-<index>` position; when the cell cannot be read, all of the new source counts as introduced. The `new_source` of a `delete` MUST NOT be scanned.

#### Scenario: A term in a new cell
- **WHEN** a NotebookEdit inserts a cell holding an identity term into a notebook inside a repo
- **THEN** the hook exits 2

#### Scenario: A term the cell already holds
- **WHEN** a NotebookEdit replaces a cell that holds an identity term once with source that holds it once
- **THEN** the hook exits 0

### Requirement: Overshare git commands before a push
`warn-overshare` SHALL still read a push's destination exactly when the git commands before it in the same command are only `add`, `commit`, `diff`, `fetch`, `log`, `ls-remote`, `merge`, `merge-base`, `push`, `rev-list`, `rev-parse`, `show` or `status`. Any other git command there MUST make the destination unreadable, so the push reminds.

#### Scenario: Merge from main, then push
- **WHEN** a push has nudged in a repository, and the session runs `git fetch origin && git merge origin/main && git push` there
- **THEN** that call exits 0 with no output

#### Scenario: Remote changed, then push
- **WHEN** a push has nudged in a repository, and the session runs `git remote set-url origin <url> && git push` there
- **THEN** that call exits 0 with a nudge
