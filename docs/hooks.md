# Hook Catalog

The full catalog of hooks shipped by the `cadence-hooks` binary, organized by
the plugin they serve. The binary is the single source of truth — run
`cadence-hooks list` for the live list with disable status, or `cadence-hooks
try <namespace> <hook>` to see any hook run against a sample payload (see
[docs/testing.md](testing.md)).

For how hooks communicate with Claude Code (stdin/stdout/exit codes), see
[Hook Protocol](../README.md#hook-protocol) in the README.

## Remote policy (cloud sessions)

Under `CLAUDE_CODE_REMOTE=true` (Claude Code on the web, routines) every hook
follows the **Remote** column of the tables below: `run` behaves as it does
locally; `self-disable` exits 0 with no output before reading stdin;
`block-with-reason` exits 2 (none use it yet). Declared per hook in
`src/registry.rs`, where each entry carries a one-line rationale; a hook without
one does not compile. `CADENCE_BYPASS` keeps its meaning. Two hooks also adapt
while running: `enforcement-status` emits one `cadence-hooks: ARMED vX.Y.Z` or
`cadence-hooks: INERT (allowed owners not configured)` line at SessionStart
(keyed on `CADENCE_ALLOWED_OWNERS`), and `warn-commit-provenance` stamps
`Machine: cloud`. `manifest --format json` exports the policy as `remote`.

## Wiring prefilters — what a hooks.json `if:` actually does

A plugin's `hooks.json` may gate a hook behind an `if:` filter (`"if": "Bash(*gh pr create*)"`). It is a **cost filter, not a correctness filter**: it decides whether the binary spawns, never what the binary decides. Every precision claim in this catalog belongs to the binary; assume the prefilter is wrong in both directions and write the check so that is safe.

What follows is a measurement of the **platform**, not a record of any plugin's registration: how an `if:` glob matches, with `rm`/`RM` as the illustrative verb because it is short and its two cases differ. The registrations themselves live in the plugin repo. Measured on Claude Code 2.1.273 (2026-09-15) with a throwaway `--settings` file whose hooks only logged which filters matched, against a catch-all hook that refused every command so nothing executed:

| `if:` filter | `echo confirm` | `rm -rf <path>` | `RM -rf <path>` | `chmod 644 <path>` |
|---|---|---|---|---|
| `Bash(*)` — control | fires | fires | fires | fires |
| `Bash(*zzqqxx*)` — control | - | - | - | - |
| `Bash(*rm*)` | **fires** | fires | - | - |
| `Bash(*RM*)` | - | - | fires | - |
| `Bash(*[rR][mM]*)` | - | - | - | - |
| `Bash(rm:*)` | - | fires | - | - |
| `Bash(*rm *)` | - | fires | - | - |

Four properties follow, and each one has burned someone:

1. **An `if:` value is a permission rule, not a raw glob over the command string.** The two forms match by different means, so read the form before predicting the match: `Bash(*x*)` behaves as a substring glob with no word boundary and no notion of a command head, while `Bash(cmd:*)` keys on the command head (property 4) — which is why `Bash(rm:*)` matched `rm -rf <path>`, a string in which the literal `rm:` never appears. In its substring form, `Bash(*rm*)` fires on `echo confirm`, `git format-patch`, `terraform apply`, `npm run warm-cache`, and `./perform-migration.sh` — every one of which contains the letters `rm` inside an ordinary word. (`chmod` does *not*; it has no `rm` in it. The word list in cadence-hooks#597 was partly guessed rather than measured.) Each false match spawns a process that parses the command, finds no deletion, and allows.
2. **Matching is ASCII case-sensitive.** The `*rm*` and `*RM*` rows differ only in case and select disjoint sets of commands, so a filter written in one case does not select the other spelling of the same verb. Any case folding the binary performs on a verb is therefore exercised only on what such a filter passes through — which is what cadence-hooks#577 asked and this table answers. `trash-guard` is registered with no `if:` at all, so nothing narrows what it sees, and its own case-folded verb match is the only filter.
3. **Character classes are not supported.** `Bash(*[rR][mM]*)` matched neither spelling, so case coverage cannot be bought with one cleverer glob. A two-letter verb would need four literal entries; a six-letter verb, sixty-four. The `matcher` field is a regex and does support classes — the two fields are different engines, and the regex spelling in a neighbouring `matcher` is not evidence about `if:`.
4. **`Bash(cmd:*)` keys on the command head**, unlike `Bash(*cmd*)`. It is the precise form, and precisely why it is the wrong tool for a guard: it reads only the leading word, so a verb appearing anywhere else in the command — after a shell operator, or invoked by another program — is not selected by it.

**The rule this leaves.** A guard whose job is to see every spelling of a dangerous command should carry **no `if:` at all** and let the binary filter — the pattern `trash-guard` has always used. A guard's binary must therefore stay a cheap, silent no-op on arbitrary input; `trash-guard` pins that with table tests over ordinary commands. Reserve `if:` for hooks whose subject genuinely is a literal substring (`Bash(*gh pr create*)`), and never read one as a safety boundary.

## Grouped wiring: several checks, one process

Claude Code starts one process per hooks.json entry, and on a Write that used to be a dozen processes. Each check decides in well under a millisecond, so process launch is nearly all the cost. `cadence-hooks group` runs several checks against one payload in one process:

```json
{ "type": "command", "timeout": 10,
  "command": "\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" group cadence/terminology cadence/memory-guard cadence/prevent-secret-writes" }
```

Each member keeps what its own process gave it:

- **Its own thread and git budget.** Members run in parallel, and each has the full `CADENCE_HOOK_DEADLINE_MS` budget. One slow member cannot use up another's budget.
- **Its own audit rows.** Every member writes the same `denials.jsonl`, `bypasses.jsonl`, `hooks.jsonl`, and `block-verdicts.jsonl` rows under its own name. A block is settled by the hook's next allowed run in the session: `changed`, `false-alarm` (same input on a bypass), or `unclear`. A deny, ask or nudge is also followed to the session's next tool call in `guard-outcomes.jsonl` ([what followed a guard](configuration.md#what-followed-a-guard)).
- **Its own switches.** `CADENCE_DISABLE` applies per member, protected guards still refuse it, and a panic is caught for that member alone. `CADENCE_BYPASS=1` still skips everything.

The results merge the way Claude Code combines separate processes:

- **Any block** exits 2 with every blocker's message on stderr, followed by any nudges that fired.
- **Otherwise** one exit-0 envelope carries the ask reasons and the nudges.

The group emits whatever has been decided once the git budget plus one second has passed (4 s by default). A member still running then fails open for that call and is logged as `group_deadline` in `failopen.jsonl`. Set the entry's hooks.json `timeout` above that; 10 is the convention.

Rules for wiring:

- **Members are `<namespace>/<hook>`** and must be PreToolUse or PostToolUse checks. Loggers, CLI actions, and SessionStart hooks are refused, and `doctor` reports them.
- **Only group hooks with the same matcher and no `if:`.** A group entry has one matcher and one `if:`, so a hook whose prefilter differs from the others keeps its own entry.
- **Keep a hook that starts a slow external tool in its own entry.** Grouping saves it nothing, and its own entry keeps its own timeout.
- **A binary older than 0.103.0** does not know the `group` subcommand. The wrapper no longer replays the payload to each member, so upgrade the binary.

## cadence

| Hook | Event | What it does | Remote |
|------|-------|--------------|--------|
| `terminology` | PreToolUse (Write, Edit) | Nudge on inclusive terminology violations | run |
| `prevent-secret-leaks` | PreToolUse (Read, Grep, Bash) | Block reading the dotenv family (`.env`, `.env.*`, minus templates; `<name>.env` too wherever the token is known to be a path, except one in a temp folder outside any repo that holds only plain settings, or one that `.cadence/secret-name-exceptions` on the remote default branch lists and that matches the pushed copy (in a shell, read it by its absolute path in a command of its own); a name that says secret, such as `dbpass.env`, or only names an environment, such as `production.env`, stays blocked even when listed), credentials, private keys (exempt: a **bare** `forgectl env keys\|set\|get\|check` naming its `--file` target — not a path-qualified or wrapped spelling, not another operand, not a redirection whose target is itself a secret file) | run |
| `prevent-secret-writes` | PreToolUse (Write, Edit, MultiEdit, NotebookEdit, Bash) | Block writing/deleting the dotenv family (`.env`, `.env.*`, minus templates; `<name>.env` too wherever the token is known to be a path, except that the Write and Edit tools may change an existing one that `.cadence/secret-name-exceptions` on the remote default branch lists, when they add no secret; the names that stay blocked for reads stay blocked here too) and credential files (MultiEdit and NotebookEdit wait on the plugin matcher). Exempt: a plain `cp` from a safe template to a `.env` or `.env.<name>` that does not exist yet (`cp .env.example .env`) | run |
| `prevent-secret-push` | PreToolUse (Bash) | Block a `git push` that would publish a secret: a commit adding a secret-named file or a credential token, a raw commit or annotated-tag object carrying one, or a pushed ref name carrying one (scans `git log -p` over the range not reachable from any remote-tracking ref, with replace refs off). A push it cannot fully read goes ahead with a warning naming why, never a block (cameronsjo/cadence-hooks#1373): an unresolvable, over-cap or timed-out range, a non-commit source or tag, a submodule push in a repository with submodules, `git send-pack`/`git http-push`, a remote helper (`git remote-<transport>`), a dashed `git-push` or `exec -a git…`, an unreadable `diff --git` header (its content is still scanned), a 40/64-hex source a ref is also named like, or a commit `encoding` other than UTF-8/US-ASCII/ISO-8859-*. Config aliases are not followed. Trusts as published: a commit on ANY remote (a private upstream's history pushed to a public fork), a remote-tracking ref written by an earlier command, and `pushurl`/`pushInsteadOf` redirects. Over-blocks: `--tags`, `--mirror` and `--follow-tags` re-read tags the remote may already have. Git LFS content is not scanned (pointer only). A push nested in another git command's exec string is read: one in `git rebase -x` or `bisect run` is scanned, and one in `submodule foreach` or a `filter-branch` filter warns. Content in a repository whose top-level path has a `cadence-hooks` component is exempt, whole-repo. Escape for a found secret: `CADENCE_ALLOW_SECRET_PUSH=1` | run |
| `memory-guard` | PreToolUse (Write, Edit) | Nudge when a write leaves MEMORY.md at 180 lines or more (limit 200), or a topic file over 300 | run |
| `git-safety` | PreToolUse (Bash) | Block force-push to main, reset --hard, etc. | run |
| `warn-docs-update` | PreToolUse (Bash) | Nudge to review docs when creating a PR (`gh pr create`) | run |
| `warn-changelog-entry` | PreToolUse (Bash) | Nudge to add a CHANGELOG.md entry when shipping code changes. A repo that tracks a root `changes/README.md` keeps entries as files: a file the branch adds under `changes/` (under `changes/<plugin>/` for a plugin in a monorepo) counts, and the nudge names that folder | run |
| `warn-overshare` | PreToolUse (Bash, Write, Edit) | Nudge to audit about-to-ship content for personal-context overshare | run |
| `nudge-polish-before-pr` | PreToolUse (Bash) | Nudge to run `/polish` (cadence-forge:polish) before `gh pr create` | run |
| `guard-held-close` | PreToolUse (Bash) | Nudge on `gh issue close` when a candidate target is on the HELD ledger (`--ledger <file>` of `owner/repo#N` entries; `CADENCE_DRAIN_HELD` overrides). Errs toward nudging: every issue-shaped operand counts, an unreadable repo matches the number anywhere on the ledger. The nudge names the `gh issue reopen` that undoes the close | run |
| `redact-external-content` | PreToolUse (Write, Edit, MultiEdit, NotebookEdit, every `mcp__*` tool, Bash) | Nudge when an external post mentions internal harness vocabulary; block a work-identifiable term in a post, an authored file, or any string of an MCP call (a note in a temp or local config folder outside any repo warns instead), and a credential token in a post or any MCP call. Named local tools (`c3`, `easel`, `herdr-bridge` `panes`/`read`, the `qmd` notes search, `rea` tools that neither launch a process, reach the network, nor write files) skip the identity tier only; no path exempts an MCP call. MultiEdit and NotebookEdit wait on the plugin matcher | run |
| `warn-term-source-write` | PreToolUse (Bash) | Nudge when a command writes, moves or deletes the redaction term source (`~/.config/cadence/redaction.toml`) with a redirect, `tee`, `cp`, `mv`, `rm` or `sed -i`, by its exact path: absolute, `~/`, `$HOME/` or `${HOME}/`. Asks for the operator to make the edit. Never blocks; a path reached by `cd`, a glob, a directory or a variable the command does not set passes (unwired until the plugin entry lands) | run |
| `redact-secret-output` | PostToolUse (Bash) | Mask secret values in Bash output via `updatedToolOutput`: credential tokens, private keys, URL passwords, and values whose name is secret-shaped (env, YAML, JSON, k8s/ECS name/value, flags, headers, tables, `.netrc`), scanned once with CSI codes stripped and once with every ANSI escape (CSI, OSC, charset-select, 2-byte) stripped, each pass also with JSON/C backslash escapes and `%0A`/`%0D`/`%09` decoded. Emits nothing when nothing was masked; `CADENCE_ALLOW_SECRET_OUTPUT` passes output through | run |
| `guard-secret-dump` | PreToolUse (Bash) | Judge a bare-value producer (`security … -w`, `kubectl get secret` jsonpath/template/custom-columns or json/yaml into `jq`/`yq`, `op read`, `op item get --reveal`, `vault … -field`, `aws secretsmanager get-secret-value`, `gcloud secrets versions access`, `pass show`, `op inject` with no output file) by where the value goes: **block** when it would be the command's output (the producer ends its pipeline or pipes only into pass-through commands such as `cat`, `tee`, `base64 -d`, or `jq`/`yq` with any filter, which is never read; `>&2`; `echo "$(…)"`; a printing `sh -c`/`eval`; never confirm-tier); **ask** when it goes to a consumer (a pipe such as `docker login --password-stdin`, a substitution used as an argument or assignment, a here-string or heredoc into a consumer, a clipboard flag) or to default JSON the output redactor masks; silent when the pipeline's last stage is a hash (`sha256sum`-family) or stdout goes to a real file. See `docs/configuration.md` § Secret values in command output | run |
| `platform-drift` | SessionStart | Nudge when cadence-hooks or Claude Code has drifted behind the plugin-shipped platform baseline (`--baseline <file>`) | run |

`warn-overshare` does path triage only — it fires on push/PR/issue/post Bash
commands and on Write/Edit to `docs/field-reports/`, then leaves the content
judgment to the model. It exempts writes under `$OBSIDIAN_VAULT`
(the safe home for personal context), and is silenced session-wide with
`CADENCE_SKIP_OVERSHARE_AUDIT=1`.

It reminds once per session per destination. For a push, or a commit that fires
it, the destination is the repository the remote names. For
`gh pr|issue comment|edit|review|reopen|merge` with a URL, or a number plus
`-R`, right after the verb, it is that thread. A write there reminds again when
anything it sends changed: its arguments (`--title`, `--subject`, `--body`) or a
`--body-file`'s content. The hook reminds every time
when it cannot read the destination exactly: a create, a bare number with no
`-R` (gh may pick another repository via `gh repo set-default` or an upstream
remote), `gh api`, a release, a wrapper (`ssh`, `bash -c`), a variable, a body from
standard input or `$(cat file)`, or a body file an earlier part of the command
may write. It also does when the payload has no session id or the session's
markers cannot be read or written. Field-report edits always remind. A subagent
and the main thread are reminded separately. A reminder that dispatch's fan-out
dedupe swallows (the same payload within 30 seconds) is not recorded, so the
next call reminds.

Git commands before a push in the same command keep its destination readable when
they are only `add`, `commit`, `diff`, `fetch`, `log`, `ls-remote`, `merge`,
`merge-base`, `push`, `rev-list`, `rev-parse`, `show` or `status`; any other
(`checkout`, `remote`, `config`) makes the push remind.

A command fires `warn-overshare` when any of four things holds:

1. It is a `gh` or `tea` post, as above. A `gh pr merge` with no `--body`,
   `--body-file` or `--subject` is not one: the PR's text was checked when it was
   written. A flag the hook does not know, or a variable after the PR selector,
   still fires.
2. The parsed push reader sees a push: a `git` command whose subcommand is
   `push`, past git's global options (so standalone pushes such as
   `git -C dir push`, `git -c k=v push`, and `git --no-pager push` remind on
   their own), before a separator or a `)` (`git push;`, `git push|cat`), and
   inside a subshell, a group, a `sh -c` script, an `eval` or a command
   substitution (`(cd x && git push)`, `bash -c 'git push'`).
3. The two words `git push` stand side by side in the whitespace-split command,
   exactly as the hook always matched them, with no trimming: behind a runner
   the parsed reader does not know (`ssh host git push`, `docker exec c git push`,
   `parallel git push ::: a b`), in a heredoc body, or in an unquoted
   `echo git push`.
4. The command is a commit and its text contains the substring `push` anywhere
   (case-sensitive, raw text, no parsing).

The fourth is the guarantee for the commit arm. A `git commit` leaves the
machine only when it is pushed, so a commit that never contains `push` no
longer fires, in any form (a `cd`, a `git -C`, a chain, a substitution, a
heredoc). Every command that reminded through its commit before and holds a
push in any shape that carries that substring still reminds: `ssh host 'git push'`,
`docker exec c git -C d push`,
`time -p git -C d push`, `make push`. So does a commit whose message or path
contains `push`, as before. The one boundary: a push that never spells the word
(a make target with another name, a script file) after a commit is silent. A
word that only starts with `push` (`git push-hook`) and `push` as an argument to
another subcommand (`git stash push`) do not fire through arms 2 and 3.

The `cadence` plugin starts the hook only for commands that contain `git push`,
`git commit`, `gh ` or `tea ` (its `if:` filters), so a push spelled
`git -C dir push`, with none of those, does not reach the hook until those
filters are widened (cameronsjo/cadence#2211).

## guardrails (git-guardrails)

| Hook | Event | What it does | Remote |
|------|-------|--------------|--------|
| `guard-push-remote` | PreToolUse (Bash) | Nudge when a `git push` goes to a repo you don't own; never blocks, and stays silent when it cannot read the remote exactly | run |
| `guard-gh-write` | PreToolUse (Bash) | Block gh write operations to non-owned repos | run |
| `guard-forge-write` | PreToolUse (Bash) | Block `tea`/`glab` write operations to non-owned repos (unwired until the plugin entry lands) | run |
| `guard-critical-grade` | PreToolUse (Bash) | Block applying a literal `impact:critical` / `likelihood:critical` label without a human ruling; a label the shell computes or a body it cannot read is allowed (unwired until the plugin entry lands) | run |
| `guard-gh-dangerous` | PreToolUse (Bash) | Block irreversible gh operations (repo delete) | run |
| `guard-git-init` | PostToolUse (Bash) | Nudge to scaffold and confirm license after `git init` or `gh repo create` | run |
| `warn-main-branch` | PreToolUse (Write, Edit) | Warn when editing on main/master branch | run |
| `enforce-worktree` | PreToolUse (Write, Edit, Bash) | Block mutations and `git commit` in a primary checkout of a branch-mode repo — work in a worktree instead (exempt: `CADENCE_ALLOW_MAIN` repos, temp/scratch repos, `.claude/` + `docs/plans/` paths, a relative path sent to an MCP server [not known to write local files](configuration.md#snoozing-enforce-worktree)). Confirm tier: a second attempt at the same edit, or the identical Bash command, in the same session passes and arms the 30-minute dismiss snooze ([confirm tier](configuration.md#confirming-a-blocked-action-the-confirm-tier)) | self-disable |
| `warn-branch-base` | PreToolUse (Bash) | Warn when creating a branch from a non-main base | run |
| `warn-cron-datetime` | PreToolUse (CronCreate) | Inject current datetime before scheduling cron jobs | run |
| `warn-shell-gate-traps` | PreToolUse (Bash) | Nudge on Bash shell traps that mask failing gates or fail under zsh/macOS | run |
| `warn-untracked` | PreToolUse (Bash) | Warn about untracked files during git commit | run |
| `guard-dotfiles` | PreToolUse (Edit, Write) | Nudge on direct edits to production dotfiles (opt-in via `CADENCE_GUARD_DOTFILES=1`) | run |
| `warn-pr-issue-link` | PreToolUse (Bash) | Nudge when `gh pr create` has no closing issue keyword (`Closes #N`) in the body | run |
| `warn-issue-tracker` | PreToolUse (Bash) | Nudge when `gh issue create` targets an owned repo that is not a known ecosystem tracker | run |
| `verify-pr-autoclose` | PostToolUse (Bash) | Verify issue auto-close refs after PR create (the merge flow moved to `verify-pr-autoclose-wait`) | run |
| `verify-pr-autoclose-wait` | PostToolUse (Bash), `asyncRewake` | After `gh pr merge` of a PR merged in the last 10 minutes in origin's repo, poll its closing refs every 2 s (one `gh api graphql` call each) up to `GH_AUTOCLOSE_WAIT_SECONDS`, then close any still OPEN with a commit-citing comment. Exit 0 when there is nothing to say; exit 2 with PR and issue numbers on stderr (wakes Claude) when it closed a straggler, could not close or read a ref, or ran out of time. `CADENCE_DISABLE` naming either `verify-pr-autoclose` or `verify-pr-autoclose-wait` stops the close; not suppressible, since its message reports a close already made (unwired until the plugin entry lands) | run |
| `guard-op-vault-scan` | PreToolUse (Bash) | Block 1Password vault enumeration (`op item list`); single-item reads stay allowed. Confirm tier: the same command again in the same session passes once ([confirm tier](configuration.md#confirming-a-blocked-action-the-confirm-tier)) | run |
| `guard-container-rm` | PreToolUse (Bash) | Ask before `docker rm`, `docker container rm` or `docker container remove` removes a container, with or without `-f`; the block names the containers. `stop`, `kill`, `run --rm`, `image rm`, `compose`, `system prune`, volume and network removal pass. Confirm tier: the identical command again in the same session passes once ([confirm tier](configuration.md#confirming-a-blocked-action-the-confirm-tier)). Reads command text only, so a script file, the Docker API socket or `ssh host 'docker rm …'` is not seen | run |
| `guard-oauth-token` | PreToolUse (Bash) | Block `CLAUDE_CODE_OAUTH_TOKEN=… claude` and an exported `CLAUDE_CODE_OAUTH_TOKEN` on macOS: a `claude` that runs with it can delete the profile's Keychain login when it exits. Clearing it, naming it, setting it for another program, and every other system are allowed | run |
| `warn-plugin-cache-delete` | PreToolUse (Bash) | Nudge when a recursive `rm` names a path under `plugins/cache` in a Claude config folder. Running sessions load hooks and skills from there, so their hooks fail until `/reload-plugins`; names `claude plugin update` as the safer way | run |
| `warn-hc-send` | PreToolUse (Bash) | Nudge on herdr's `hc send`, which presses Enter after it pastes: every time on an empty text (it runs whatever is at the prompt) or a slash command (it arrives as chat), and once a session on any other text. Names `hc read` and `hc keys` | run |
| `guard-sops-decrypt` | PreToolUse (Bash) | Block a `sops` decrypt whose plaintext is not consumed by an allowed tool (key-name lister, `curl --config -`); `sops edit`/`set`/`-e` are untouched. A script file the command runs that plainly prints a decrypt gets a nudge naming the script and line, never a block (this nudge waits on a filter change in the plugin: until then the hook starts only when the typed command contains `sops`, so a plain `bash probe.sh` gets none). Escape: `CADENCE_ALLOW_SOPS_DECRYPT=1` | run |
| `guard-runbook-scrub` | PreToolUse (Write, Edit) | When `CADENCE_RUNBOOKS_DIR` is set, block a Write/Edit/MultiEdit (or MCP write) into that directory unless the resulting document's SHA-256 matches a marker from `cadence record-scrub`. Paths are resolved through symlinks and `..`, case-insensitively. An Edit whose result cannot be simulated literally blocks, and so does any write into the scrub-marker directory. Bash is not judged: what a command writes is not knowable before it runs (cameronsjo/cadence-hooks#1442). Inert when the variable is unset. Escape: `CADENCE_ALLOW_UNSCRUBBED_RUNBOOK=1` | run |
| `warn-gh-merge-preflight` | PreToolUse (Bash) | Pre-flight checklist before `gh pr merge` (isDraft, worktree, mergedAt verification), once per session per agent; every time when the session's state cannot be read or written | run |
| `guard-gh-merge` | PreToolUse (Bash) | Block `gh pr merge`, or `gh api -X PUT repos/<owner>/<repo>/pulls/<N>/merge`, on facts forgectl's last snapshot read: checks not green at the head, no cadence-review marker at the head, one with `crit` > 0 or an open important finding, CITL, or a `--match-head-commit` (the REST call's `sha` field) the head does not start with. Confirm tier; allows what it cannot read (no forgectl, a snapshot older than 10 minutes, `--auto`, a bare `gh pr merge` naming no PR, a `--repo` or PR URL naming another repository, or a `gh api` merge whose repo or number is not literal) | run |
| `watch-created-pr` | PostToolUse (Bash) | After `gh pr create`, run `forgectl events watch --session <id>` on the new github.com PR, so c3 hands the session its events once the watch succeeds; a missing forgectl or a failed watch is silent and registers nothing (unwired until the plugin entry lands) | run |
| `warn-unreviewed-ready-flip` | PreToolUse (Bash) | Warn on `gh pr ready`/`gh pr merge` when the PR head has no reviewed signal (non-author human APPROVED, or your own clean `cadence-review` marker from a `pr-reviewer` or `security-reviewer` seat with no reviewer's findings still open), or a reviewer's latest decisive review is still `CHANGES_REQUESTED` (the warning names the dismissal command for the operator) | run |
| `warn-stale-pr-body` | PreToolUse (Bash) | Warn on `gh pr ready`/`gh pr merge` when the PR body was never edited since the PR was opened while the branch has gained commits since — the placeholder body is about to become the squash-merge record | run |
| `warn-post-provenance` | PreToolUse (Bash) | Nudge when `gh pr create`, `gh issue create`, a body edit, or the matching `gh api` call posts a body with bare `Session-Id:` lines or Linear's `>>> Provenance` to a repo in `CADENCE_ALLOWED_OWNERS` or `CADENCE_ALLOWED_REPOS`; prints the right block, filled in. Bare lines are right in a PR whose repo squashes with the PR body (`PR_BODY`), so a PR body with a fault asks GitHub for that setting and stays silent on bare lines if it gets no answer. Silent in a fork checkout with no `-R`, when the command sets `GH_HOST`, `GH_REPO` or `--hostname`, on a `gh api --input` file, and on a body piped to standard input; a literal heredoc on the `gh pr` or `gh issue` command itself is read (unwired until the plugin entry lands) | run |
| `warn-entry-posture` | PreToolUse (Write, Edit) | Once per session per linked worktree, at the first write: warn when the branch is not pushed (`git push -u`) or has no open PR (`gh pr create --draft`). Pushed means its upstream is the same branch on a remote; a branch tracking `origin/main` reads as not pushed. Local git reads only | run |
| `warn-chezmoi-apply` | PreToolUse (Bash) | Warn when `chezmoi apply` would overwrite files `chezmoi status` shows drifted locally (`MM`/`MD`), narrowed to the apply's targets and `--include`/`--exclude`; an unscoped apply gets a scoping clause. Silent on a clean tree, a dry run, a relocated source/config, or no `chezmoi` | run |
| `guard-browser-device` | PreToolUse (Claude-in-Chrome MCP) | Block the first claude-in-chrome action per session until the target device is confirmed | run |
| `inject-gh-write-context` | PreToolUse (Bash) | Re-inject the same allowlist + `-R owner/repo` rule just before a `gh` write that names no target | run |
| `warn-agent-dispatch` | PreToolUse (Agent, Task) | Advisory only. Warn on a non-fork dispatch with no `model`, a `model` on a fork dispatch (ignored by the platform), a brief that asks the subagent to execute commands without naming a scrubbed/isolated HOME, and a non-fork fire-and-collect brief (`review`/`audit`/`scan`/`research`/`verify`/`find`) that names no absolute `.md`/`.json`/`.txt` report path or `Report:` line (adding a teammate note when `name` is set under agent teams). Never echoes the prompt | run |
| `warn-subagent-worktree` | PreToolUse (Agent, Task) | Warn when dispatching a subagent from main while a sibling worktree exists | self-disable |
| `warn-worktree-location` | PreToolUse (Bash) | Advisory only. Warn when `git worktree add` targets a path outside `<primary>/.claude/worktrees/` (primary = parent of the git common dir; target read from the payload `cwd` and `-C` only, canonicalized). Also warns when the target would nest inside an existing worktree in the home. Silent on an add after a `cd`, a `$VAR`, `~`, unknown option, bare repo, or no repo, and when the owning repo sets `CADENCE_ALLOW_WORKTREE_ELSEWHERE` truthy in `.claude/settings.json` or `settings.local.json` env (read by this check only) | run |
| `enforcement-status` | SessionStart | Report when `CADENCE_BYPASS=1` or `CADENCE_DISABLE` names a protected guard, and name every armed allow-switch. `CADENCE_ALLOW_MAIN` is left out in a folder the operator [acknowledged](configuration.md#acknowledging-cadence_allow_main) | run |
| `guard-read-model` | PreToolUse (Read, Grep, read-shaped `mcp__*` tools) | Block a read when the resolved session model is denied by policy (opt-in via `CADENCE_READ_MODEL_GUARD_MODELS`) | run |

`guard-browser-device` is a deliberate block (not a nudge): a nudge is exit 0,
so the browser action would already have hit a device before the context
arrived. It blocks the first claude-in-chrome tool call of a session, writes a
per-session marker, and allows every subsequent call — forcing the
`list_connected_browsers` → `select_browser` handshake the MCP server only
advises.

## rules

| Hook | Event | What it does | Remote |
|------|-------|--------------|--------|
| `validate-frontmatter` | PreToolUse (Write, Edit) | Nudge on invalid SKILL.md, command, living-plan, and plugin-agent frontmatter | run |
| `security-patterns` | PostToolUse (Write, Edit) | Scan for security anti-patterns | run |
| `warn-recommended-option` | PreToolUse (`AskUserQuestion`) | Nudge to label a recommended option "(Recommended)" | run |
| `warn-empty-answers` | PostToolUse (`AskUserQuestion`) | Nudge to re-ask when `AskUserQuestion` returns empty auto-approve answers | run |

`security-patterns` is a **zero-config, no-API baseline** — a per-edit pattern
scan with no setup. For configurable patterns plus model-backed diff and commit
review, install the official `security-guidance` plugin
(`/plugin install security-guidance@claude-plugins-official`).

## obsidian (cadence-obsidian)

| Hook | Event | What it does | Remote |
|------|-------|--------------|--------|
| `trash-guard` | PreToolUse (Bash, Write, destructive `mcp__*` tools) | Block destructive vault operations (`rm`, `git rm` (not `--cached`), `unlink`, `shred`, `truncate`, `find -delete`, `coproc` of any of those, clobber redirects, an `mcp__*delete*`/`*remove*` call naming a vault path, and an empty or whitespace-only `Write` over an existing vault file); use `.trash/` instead. Only a path it read exactly blocks: a variable, `xargs` input or a substitution's output is allowed | run |
| `trash-guard-liveness` | SessionStart | Nudge when `OBSIDIAN_VAULT` is set but is not a directory, or a trash-guard route no longer judges as contracted | self-disable |
| `vault-git-guard` | PreToolUse (Bash) | Block git write operations inside `OBSIDIAN_VAULT` unless every target path resolves inside `.claude/`; allows read-only verbs, `git pull --ff-only`, non-destructive `git push`, and leading `CLAUDE_VAULT_GIT_OVERRIDE=1` | run |

A verb counts only where the shell runs an executable, and there are two such
positions: the head of a segment, and a `find` exec-family action
(`-exec`/`-execdir`/`-ok`/`-okdir`). Both are read the same way — past the
scaffolding of a compound statement (reserved words like `do`/`then`, the `( )`
and `{ }` of a group, a `case` arm's pattern label, a function definition
header), past transparent wrappers, past a command runner's own flags (`sudo`,
`xargs`, `nice`, `stdbuf`, `timeout`, `env`), and past git's global options to
its subcommand — so `git -C . rm x` and `find . -exec nice -n 10 rm {} \;` both
count. An operand a command re-executes (`eval …`, `find … -exec sh -c '…'`) is
scanned as a command in its own right, including behind those same runner flags
— `nice -n 10 sh -c 'rm x'` and `find … -exec env -i sh -c 'rm x' \;` are read,
not just the unflagged spellings. A command substitution runs in the parent
shell before any wrapper is spawned, so `bash -c '…' "$(rm x)"` is scanned on
both halves.

**The two combine.** Scaffolding and a re-executed operand are read by one
model, so `if true; then bash -c 'rm x'; fi`, `for f in a; do sh -c 'rm x'; done`
and `(bash -c 'rm x')` are scanned exactly as `bash -c 'rm x'` is. Until 0.70.0
they were not: the verb gate stripped the keyword and the hunt for a wrapper did
not, so the combination was the one spelling that escaped.

That is narrower than a scan of the whole command line, which is what this guard
used before 0.70.0 — `echo rm` and `npm run format` no longer match, and neither
does a verb reached by a spelling not listed above: one built by substitution
(`` `echo rm` x ``, `$(echo rm) x`), one carried in a body this model does not
treat as executed (a `trap` handler, a `coproc`), a deleting binary outside the
verb list (`srm x`), or one behind a runner option the grammar does not model
(`env -S 'rm x'`). A runner option the grammar cannot classify stops the scan
rather than being guessed past, so an unmodelled spelling costs a block here and
never creates a spurious one.

## metrics (cadence-metrics)

These are **loggers**, not guards: they append JSONL event records and always
exit 0. They never block a tool call (see
[Hook Protocol](../README.md#hook-protocol)).

| Hook | Event | What it does | Remote |
|------|-------|--------------|--------|
| `snapshot` | PreToolUse (Bash, `git commit` or `git -C <dir> commit`) | Snapshot HEAD before a commit, so `log-commit` can tell whether it landed. Follows a leading `cd` or `-C` only into the session's repo or one inside its tree | self-disable |
| `log-commit` | PostToolUse (Bash, `git commit` or `git -C <dir> commit`) | Scan the transcript for tokens since the last commit, compute cost, append to `commits.jsonl` with `machineId`. Commits made by a script are not logged. The session's `sessions.jsonl` row is the authoritative cost | self-disable |
| `log-subagent` | SubagentStart / SubagentStop | Append a subagent lifecycle record to `subagents.jsonl`; a Stop row adds cost and the agent's turn-1 usage (`startupTokens`) | self-disable |
| `log-session` | SessionEnd | Scan the whole session log at session end, compute per-model cost, record `codeMode` (Code Mode session or not) and `outcomes` (tool calls that tried a push, PR open or merge, or issue, and distinct paths given to write tools), the PR links it made, how often the operator interrupted it, `machineId` (`CADENCE_MACHINE_ID`, else the machine digest), the time split (`assistantExecMs`, `humanSteeringMs`), turn 1's usage (`startupTokens`), and every hook's time this session (`hookTime`; off with `CADENCE_HOOK_TIMING_ROLLUP=0`), append to `sessions.jsonl` | self-disable |
| `log-session-start` | SessionStart | Stamp the session start timestamp, so `log-session` can compute `durationMs` at `SessionEnd`; the first SessionStart of each UTC day also runs `metrics rotate` for up to 2 s, failing open | self-disable |
| `log-polish-nudge` | PostToolUse (Bash, `gh pr create`) | Record every nudged PR and whether `/polish` ran earlier this session, append to `polish_nudges.jsonl` | self-disable |
| `log-ask-user-question` | PreToolUse (`AskUserQuestion`) | Record each call's stance (recommended / declared-no-rec / silent) and shape (multiSelect, question/option counts), append to `askuserquestion.jsonl` | self-disable |
| `log-skill` | PostToolUse (`Skill`), UserPromptSubmit | Append each Skill tool call and slash-command skill load (`source: "slash"`) to `skills.jsonl` | self-disable |
| `warn-stale` | SessionStart | Warn when metrics telemetry has gone stale, or when legacy `<config dir>/metrics` history is hidden behind the new root (a nudge, never a block) | self-disable |

`metrics grade` is a **CLI action, not a hook** — it has no `hooks.json` wiring,
reads no stdin payload, and is not subject to `CADENCE_DISABLE`. It grades one
transcript deterministically and prints the JSON:

```bash
cadence-hooks metrics grade --transcript path/to/transcript.jsonl
cadence-hooks metrics grade --session-id <uuid>   # searches every projects/* dir
cadence-hooks metrics grade                        # defaults to $CLAUDE_CODE_SESSION_ID
```

The same grading is written to every `sessions.jsonl` row under a `grading` key.
Unlike a guard, `grade` fails closed: a transcript it cannot identify or read
exits 1 with the reason on stderr rather than printing a partial grading.

`metrics rotate` and `metrics cat` are CLI actions too. `rotate` archives ledger
segments past retention into `archive/*.jsonl.gz` (and, with
`--quarantine-test-rows`, moves non-UUID `denials` rows aside); `cat <ledger>`
prints a ledger's archives, segments and live file in order. Layout and
retention: [Metrics ledgers and archives](configuration.md#metrics-ledgers-and-archives).

`metrics price` is the same kind of CLI action. It scans one transcript with the
scan `log-session` uses, prices it with the same table, and prints one JSON line,
`{"costUsd": …, "byModel": […], "unpricedModels": […]}`. `byModel` is the array a
`sessions.jsonl` row carries, with 5-minute and 1-hour cache writes kept apart:

```bash
cadence-hooks metrics price --transcript path/to/transcript.jsonl --json
```

Exit 0 on a readable transcript (a model missing from the price table appears in
`unpricedModels` and is **not priced**: treat a non-empty list as unknown cost, not `$0`),
1 with the reason on stderr when the file is missing or unreadable or a named
price table is unreadable, over 1 MiB, empty or has a negative rate, or on an unknown flag, 2 on any other usage error. `CADENCE_BYPASS` and
`CADENCE_DISABLE` do not silence it.

`log-commit` and `log-session` both read the price table from the embedded
default, overridable with `--prices <path>` (or `CADENCE_METRICS_PRICES`). Set
`CADENCE_METRICS_DEBUG=1` to add a `_keys` array of raw payload keys to
subagent records — useful for spotting schema additions across Claude Code
releases.

Cost is computed **per model**: when a commit range spans multiple models
(opus → sonnet handoffs, fast-mode toggles), each model's tokens are priced at
its own rates and summed. Records carry the breakdown in a `byModel` array
(`[{model, tokens, costUsd}]`); rows written before this field existed are
single-model by definition.

A model priced by **prompt size** (`claude-haiku-5-5`, whose `prices.json` row
carries an `overPrompt` tier) bills each request at the tier its own prompt
falls in, counting input plus cache reads and writes. A request over the bound
lands in a `<model>@over-<bound>` bucket, such as
`claude-haiku-5-5@over-100000`, priced at the upper rates. The row's `model`
field keeps the plain id.

Cache writes are priced **per TTL**: a 1-hour write costs 2x base input against
1.25x for the 5-minute default, so records carry `cacheCreate1h` alongside
`cacheCreate` and each slice is billed at its own rate. `cacheCreate` stays the
grand total of all cache writes, so a TTL bucket the scanner does not name is
still counted — it simply bills at the 5-minute rate.

## session (cadence)

Multi-session coordination for the **cadence** plugin (issue #54). Concurrent
Claude Code sessions sharing one repo checkout cannot see each other — these hooks
give sessions *identity* within a repo via a registry at `<repo>/.claude/sessions/`
(one `<session-id>.json` per session, mtime is the liveness heartbeat, auto-excluded
from git via `.git/info/exclude`). Sessions are displayed by the first 8 characters
of that id, which is a display convenience — ownership is always decided on the full
id.

| Hook | Event | What it does | Remote |
|------|-------|--------------|--------|
| `start` | SessionStart | Register this session, sweep stale entries, and disclose the live-peer count in one line (`cadence-hooks session status` for the detail) | self-disable |
| `guard` | PreToolUse (Bash, Edit, Write) | Warn — never block — on branch switches, blanket staging (`git add -A`, `git commit -a`), and writes inside a peer's declared paths | self-disable |
| `warn-branch-drift` | PreToolUse (Bash, `git commit`) | Warn when HEAD drifted from the session's recorded branch at commit time | run |
| `warn-branch-intent` | PreToolUse (Edit, Write) | Nudge once per session when new work starts on a stale feature branch whose name shares nothing with the declared intent | run |
| `warn-commit-provenance` | PreToolUse (Bash, `git commit`) | Nudge with a computed `Session-Id:` trailer block when a Claude-composed commit message lacks one; also nudge when a plain `git commit --no-edit` would land a conflicted merge's `# Conflicts:` block below the message's trailers, advising an amend of the landed commit before it is pushed, and only where `git log -1 --format=%B` still shows the block and `git reflog -1 --format=%gs` starts with `commit (merge):` (necessary, not sufficient; an amend also commits anything staged): `git commit --amend --no-edit --cleanup=strip` (which drops every `#` line, not only the block), or `git commit --amend -F` on a copy of `git log -1 --format=%B` cut at the block for a message with other `#` lines | run |
| `persist-plan-approval` | PostToolUse (every tool) | On `ExitPlanMode`, persist the approved plan into the repo's plans dir, merging its frontmatter and nudging when it carries no settled `Panel:` line, and naming any drifted payload field (mistyped, or missing `isAgent` or plan) in its nudge instead of skipping silently (`CADENCE_NO_PERSIST_PLAN` opts out); on every call, refresh this session's liveness heartbeat, throttled | self-disable |
| `backstop-warn` | SessionStart | Warn once when the last session left loose ends, then clear the marker | self-disable |
| `backstop-record` | SessionEnd | Record loose ends (uncommitted changes, unpushed commits, stashes, other worktrees with unpushed work) for the next `session start` to surface, only when no live peer remains in the checkout | self-disable |
| `end` | SessionEnd | Deregister this session's registry file | self-disable |
| `nudge-afk-gap` | UserPromptSubmit (opt-in) | Inert unless `CADENCE_AFK_GAP` is truthy. Records each prompt's time in a private per-session stamp under `<metrics_dir>/state/`, and when the gap since the session's last activity (previous prompt or a throttled tool-activity stamp that `persist-plan-approval` writes only while the hook is enabled, whichever is later; `session start` on resume does not count) reaches `CADENCE_AFK_GAP_MINUTES` (default 240), injects one line: `6 hours later…`, with a prompt to re-check git state, peers, and earlier claims. Silent on a session's first prompt. Self-disables in cloud sessions, where `persist-plan-approval` does not run to refresh the activity stamp | self-disable |
| `nudge-context` | UserPromptSubmit | Reads the transcript tail and says once per session when the last main-thread turn's context reached `CADENCE_CONTEXT_NUDGE_TOKENS` (default 450000), suggesting `/compact` at a clean point or a handoff and fresh session; and once when the previous prompt ran `CADENCE_GRIND_NUDGE_TURNS` (default 30) assistant turns. Advisory, never blocks. State: `<metrics_dir>/state/<sid>.context-nudge`. `CADENCE_NO_CONTEXT_NUDGE` (non-empty) turns it off with no file read | run |
| `nudge-desk-watch` | UserPromptSubmit | Reads the transcript tail (main-thread Bash calls and their output only). A `forgectl desk add FILE` is tracked by the `NN-<stem>` name it printed (`name=` or `--json` `name`), else by FILE's stem; a `forgectl desk ask` by the `ask-…` id it printed, unless it carries `--notify` (forgectl accepts only `self` or `$HC_TERMINAL_ID`, and both report back). An add whose result is an error and printed no name is not tracked. An item is covered by a later `forgectl desk watch NAME` (a watch whose name is the stem or ends in `-<stem>` when the add's output was unread; a name built by an expansion, such as `"$name"`, covers every earlier script, while a literal that is no item name, such as `./fix.sh`, covers nothing), or `desk watch --responses <id>` (asks; with no id or one it cannot read, every earlier ask). A bare `desk watch` is forgectl's usage error and covers nothing. Values of forgectl's value-taking flags (`--deadline`, `--skip`, `--title`, …) are never read as names. Each uncovered item is named once per session, on the next prompt, with the watch command to start in the background. A session that never ran forgectl is silent; names outside `[A-Za-z0-9._:@+-]` or over 64 characters are skipped. Advisory, never blocks; an unreadable state file only risks naming an item again. State: `<metrics_dir>/state/<sid>.desk-watch`. Unwired until the cadence plugin entry lands | run |
| `stop-check` | Stop | Runs the repo's `scripts/check.sh` when an unattended worker tries to stop, and sends it back (exit 2, the check's last 80 lines on stderr, secrets masked) while the check fails. See [Worker stop check](#worker-stop-check) | run |

Liveness is mtime-based: a session that crashes or closes simply stops heartbeating
and is presumed dead after 30 minutes (`CADENCE_SESSION_STALE_MINUTES`). No
deregistration ceremony. Stale entries are swept on the next `session start`.

### Worker stop check

`stop-check` runs only for a session nobody is watching: `FORGECTL_DRAIN_WORKER=1`, a non-empty `FORGECTL_WORKER`, or `CLAUDE_CODE_REMOTE=true`. Any other session exits before the check touches git or a file. A stop with a background task still in flight is a pause, so it goes through without a check. When a check was due, the record file gains a `skipped` line, because a dev server or watcher left running would otherwise hide a red branch. A skip is not sent to the coordinator.

The repo it checks is the session's own, named by `CLAUDE_PROJECT_DIR`. When that is the primary checkout and the worker stopped in a linked worktree of it, that worktree is checked. A project that is itself a linked worktree is always the one checked, and a clone or a second repo the worker stopped in is ignored. The message to the worker names the directory. Without an absolute `CLAUDE_PROJECT_DIR` nothing runs, and a message says so.

A repo opts in through its committed `.claude/settings.json`:

```json
{ "env": { "CADENCE_STOP_CHECK": "1" } }
```

`"1"` runs `scripts/check.sh`; `"no-test"` runs `scripts/check.sh --no-test`. The value is read from the project's `HEAD`, so neither user settings, an uncommitted edit nor a branch checked out in another worktree turns the check on or off. **A pull request checked out in the project itself can opt itself in**, even when the default branch has not, because its commit is then the project's `HEAD`. In a repo that opted in, one checked out in a linked worktree also has its own `scripts/check.sh` run when a worker stops there. The script has the worker's access and no sandbox, so do not run unattended workers on branches from people you do not trust. The script must exist in `HEAD`, be executable, and be reached through no symlink. **The copy that runs is the one in the working tree**, uncommitted edits included, because fixing the script can be the worker's job. A repo without the script is left alone.

- **Retries.** The third failure in a row lets the worker stop. A stop with `stop_hook_active: false` starts a new count.
- **Skipped runs.** A commit that passed, or was given up on, with a clean tree is not checked again while the tree stays clean.
- **Deadline.** The check gets 540 s, under the 600 s `timeout` its hooks.json entry needs, because Claude Code lets a stop through silently when a Stop hook times out. At the deadline the hook lets the worker stop and reports the result as unknown.
- **Missing tools.** A `scripts/check.sh` that exits 69 says this machine lacks a tool it needs, which a worker cannot fix. A script should exit 69 only when nothing else failed, so a real failure still sends the worker back. The hook lets the worker stop, reports the result as unknown and records it as `unavailable`. Any other non-zero exit is a failure.
- **Leftover processes.** When the check ends, reaches its deadline, or the hook gets SIGTERM, SIGINT or SIGHUP, the hook kills the check's process group. SIGKILL gives it no chance to, and a process that left the group (`setsid`) is not killed.
- **Record.** A check given up on, by count, by deadline or for a missing tool, is one JSON line in `~/.local/state/cadence/stop-check.jsonl`. When `FORGECTL_LEDGER` is set, the coordinator is also told with `forgectl surface send coordinator`.
- **Failures of the hook itself** let the worker stop, with a `systemMessage` that says why. A retry-count file it cannot read is removed, so the next stop starts a new count.
- **Windows** cannot start a `.sh` file directly, so there an opted-in repo gets a message on every worker stop and no check.

The hook sets `CADENCE_STOP_CHECK_RUNNING=1` for the check, and does nothing when it finds that set, so a check that runs the hook does not start itself again.

### Living-plan guards

Four more `session` hooks serve the living-plan lifecycle (ADR-0038) rather than
multi-session identity. They are wired by the **cadence** plugin. The first three
bind to the plan doc for the current branch; `plan-driver` binds first by the plan's
frontmatter `approved_session_id`, then by `branch:`.

| Hook | Event | What it does | Remote |
|------|-------|--------------|--------|
| `nudge-plan-tick` | PostToolUse (Bash, `git commit`) | Nudge once per session when a successful commit left the branch's in-flight plan untouched | run |
| `warn-plan-ready-flip` | PreToolUse (Bash, `gh pr ready`/`merge`) | Warn when the branch's plan still reads `status: in-flight` or carries unticked boxes at the PR-ready flip; quiet when the flip names another repo (`-R`, `GH_REPO=`, a PR URL) or another branch | run |
| `lint-plan-shape` | PreToolUse (ExitPlanMode) | Nudge when the plan's first `Panel:` line is missing, pending, trivial, or an unfilled template line; any stated outcome settles (`Panel: <seats> ran — …`, `Panel: none — <reason>`, `Panel: skipped — <reason>`, bold or not). The nudge leads with the fix, names other missing template stanzas, and carries the presentation reminders (subagents stopped, operator asked to see the plan) | run |
| `plan-driver` | PreModelSwitch (`source` `command`/`picker`, attended TUI) | Ask the operator to confirm a `/model` switch whose target family differs from the in-flight plan's `## Orchestrator` → `Driver:`; silent unless the hook env shows `CLAUDE_CODE_ENTRYPOINT=cli` and `CLAUDE_CODE_SESSION_ATTENDED=1` with no `CLAUDE_CODE_REMOTE` (with no human attached — SDK, `claude -p`, stream-json — an `ask` refuses the switch outright), on disagreeing or driverless plans, and on an unrecognized model | run |

`nudge-plan-tick`, `warn-plan-ready-flip` and `lint-plan-shape` only ever nudge; `plan-driver` only ever
asks, and only where a human can answer. `lint-plan-shape` is silent on subagent-originated calls
(`agent_id` present) and on every internal failure (ADR-0001).

### CLI actions (not hooks)

A few `cadence-hooks` subcommands are operator commands, not hooks — they take
no stdin payload, have no `hooks.json` wiring, and are not subject to
`CADENCE_DISABLE`. They are exempt from `CADENCE_BYPASS` so they keep working
during maintenance.

| Command | What it does |
|---------|--------------|
| `session declare` | Declare what this session is working on (`--intent`, `--touching`) so peers can assess collision risk |
| `session status` | List live and stale sessions registered in this repo: the current checkout and every worktree `git worktree list` names, with a footer counting the worktrees checked (exit 1 outside a git repository) |
| `session timer start\|lap\|stop [LABEL]` | Wall-clock stopwatch scoped to this session (`--session-id`, then `CLAUDE_SESSION_ID`/`CLAUDE_CODE_SESSION_ID`, else a shared scope); `LABEL` defaults to `default`. `lap` prints the elapsed time; `stop` prints it and appends `{ts, sessionId, label, elapsedMs}` to `<metrics_dir>/timers.jsonl`. Exit 1, reason on stderr, when the timer is not running or the label or `--session-id` is invalid |
| `session plans` | List every in-flight and blocked plan in the repo's plans folder (`CADENCE_PLANS_DIR`, plus `docs/plans/` while it exists) with its next step, branch, and PR — the full list behind the SessionStart plan block, which names at most three, with no cap on the file count. Exit 2 outside a git repository, or when an entry there could not be listed or read (each named on stderr) |
| `cadence record-scrub --file <path>` | Record that a runbook draft passed the secret scrub: writes a marker keyed on the SHA-256 of the file's bytes (line endings ignored: `\r\n` hashes as `\n`) into the private marker directory, which `guard-runbook-scrub` honors for a write of that same content. It trusts its caller — run it only after `scrub.py --apply` and a check-mode `scrub.py` exit 0. Exit 0 recorded, 1 nothing recorded (unreadable or non-regular file, non-private marker dir), 2 usage |
| `guardrails dismiss-main-branch-warn` | Snooze `warn-main-branch` for this repo for a bounded window (`--for 2h`, capped at 24h) — see [Snoozing warn-main-branch](configuration.md#snoozing-warn-main-branch) |
| `guardrails dismiss-enforce-worktree` | Snooze the `enforce-worktree` block for this repo for a bounded window (`--for 30m`, capped at 24h) — the one-off escape for a legitimate primary-checkout mutation. A confirmed retry of the blocked action writes the same 30-minute snooze |
