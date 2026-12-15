## Why

`redact-external-content` scans a prose draft on Write even in a temp directory, because the post-time scan does not follow `--body "$(cat F)"`, `git commit -m "$(cat F)"` or `cat F | … --body-file -`. Claude Code writes those drafts in its per-session scratch tree, `/private/tmp/claude-<uid>/…`, whose path carries no project segment, so a term-source `path` allow for the project can never fire there. Over 45 days of one operator's transcripts, 77 of 101 identity blocks on Write/Edit were prose drafts in that tree, and at least 53 of them came from sessions working in a directory the term source already allows those terms in. One of them was an issue draft bound for a repo the term's `destinations` allow covers.

Tracking: Linear CAM-3153.

## What Changes

- A term-source allow entry takes a new clause, `scratch_cwd`: an absolute directory or one under `~/`. A Write/Edit of a file that is provably local AND inside the per-user scratch tree (`/private/tmp/claude-<uid>` or `/tmp/claude-<uid>`: a real directory the account owns, mode `0700`) is excused by it when the session's canonical working directory is that directory or below it (anchored, component-wise). The clause stands alone; `redact-scan --validate-config` names a relative, `..`, root or bare-home value and one mixed with `path`, `pattern` or `destinations`, and such an entry excuses nothing through `scratch_cwd`. Every other surface ignores it.
- The post-time scan reads the files a posting segment's values take through `$(cat F …)`, `$(cat -- F)`, `$(< F)` and `` `cat F` ``, a `< F` input redirect, and a `cat F …` stage piped straight into it, resolving relative paths after a leading `cd`. Only substitutions the shell runs are followed (`substitution_bodies`): single-quoted text and a quoted heredoc's body are literal. As with `--body-file`, a file the scan cannot read (missing, not a regular file, over the cap, not UTF-8, not a literal path, or relative after a `cd` to an expansion) is a stderr note where the tier is armed, never a block (ADR-0046 rule 3: no guard refuses a command for being hard to read). A file the same command writes first through a redirect or `tee` is judged by the text feeding that writing segment (its heredoc or here-string, else its words). When every writer's text is in view and every writer replaces the file (`>`, `tee` without `-a`), that text stands in for the file and the older draft on disk is not read; an append, or a writer whose text is not in view, keeps the disk read too.

Surfaces: `redact-external-content` (PreToolUse, Write/Edit) exit 2 → 0 for a scratch draft from an allowed working directory; (PreToolUse, Bash) exit 0 → 2 for a post whose substituted, redirected or piped file holds a term. `gh pr create --body-file - < missing.md` and `cat missing.md | gh pr create --body-file -` still allow, with a note naming the file instead of the stdin note. No hooks.json change in cameronsjo/cadence.

Residuals, unchanged and accepted (ADR-0003): a filter stage between `cat` and the post (`cat F | sed … | gh`), other readers in a substitution (`head`, `jq`, `envsubst`), `xargs`, a post inside a script file, a file changed between the read and the post in the same command, a replacing writer that runs only on a condition (`test -f F || cat > F <<EOF`), and a scratch draft later copied into a work tree and committed. A substituted file the scan cannot read (a `$F` path, a missing file) is noted, not blocked. The working directory follows the session's `cd`, so a session that moves into an allowed directory gains its scope from then on.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `external-content`: "Identity allow entries scope to what they name" adds `scratch_cwd`; "Identity scan of file writes" lets it excuse a scratch-tree draft; "Posting commands and their bodies" reads substituted, redirected and piped files, failing closed.

## Impact

`crates/cadence/src/redact_external_content.rs`, `crates/cadence/src/redact_external_content/context.rs`, `crates/cadence/src/redact_external_content/identity.rs`, `CHANGELOG.md`.
