# Threat model

**Model: cooperative.** The guards in this repository stop honest mistakes made by
an agent or an operator. They are not built to stop someone who sets out to get past
them. This follows cadence-ecosystem ADR-0046 (see "Guards stop accidents, not
adversaries" in `CLAUDE.md`). Content that arrives from outside, such as tool output,
GitHub text and repository files, is still treated as untrusted data.

Every statement below comes from reading the code at the time of writing. A claim
marked **unverified** could not be confirmed in this repository's code.

## What this is and who runs it

- `cadence-hooks` is one Rust binary (7 library crates under `crates/` plus the root binary package, entry in `src/main.rs`)
  that Claude Code runs as hooks. Each hook is a clap subcommand. Every subcommand has a
  matching entry in the `HOOKS` table in `src/registry.rs`.
- **The harness runs it.** For each tool call, Claude Code starts the binary and writes a
  JSON payload to its stdin: `tool_name`, `tool_input`, `tool_response` (PostToolUse
  only), `cwd`, `transcript_path` and `session_id` (`HookInput` in
  `crates/core/src/lib.rs`). Codex tool names map onto the same checks
  (`normalized_tool`, same file).
- **The binary answers through its exit code and output** (`src/dispatch.rs`): exit 0
  allows (stdout can add context for the model), exit 2 blocks (stderr goes back to the
  model). A PostToolUse hook can replace what the model sees of a tool's output
  (`updatedToolOutput` in `crates/cadence/src/redact_secret_output.rs`).
- **The operator runs it by hand** for the CLI actions: `list`, `manifest`, `configure`,
  `doctor`, `try`, `migrate-config`, `session …` and `metrics …`.
- **What wires it up lives elsewhere.** Which hook fires on which tool is set by the
  `hooks.json` files in the `cameronsjo/cadence` plugin monorepo, and the plugin wrapper
  that finds the binary (`CADENCE_HOOKS_BIN`, then `PATH`) lives there too (named in
  `crates/core/src/bypass.rs`). This repository only checks that wiring against a
  fixture (`tests/hook_registration_audit.rs`).
- **How it is shipped.** Signed, attested release archives, installed through a Homebrew
  tap (`SECURITY.md`, `.github/workflows/release.yml`).

## Assets

1. **Secrets on the machine**: `.env` files, keys, tokens, sops and 1Password values.
   They must not reach the model's context, the transcript, a commit or a push.
2. **Work-identifying terms** in `~/.config/cadence/redaction.toml`. They must not leave
   the machine in a post, commit message or authored file
   (`docs/adr/0003-identity-terms-boundary-is-egress.md`).
3. **Local work that is hard to get back**: uncommitted changes, branches, the shared
   primary checkout, Obsidian vault files, containers.
4. **Remote state**: `main` on the operator's repositories, repositories the operator
   does not own, PR merge state, and the open or closed state of issues (one hook closes
   issues; see boundary 10).
5. **The guard layer itself.** If the binary is swapped or switched off, the agent keeps
   working with no guards while everything looks green (`SECURITY.md`).
6. **Local records**: the metrics ledgers (`denials.jsonl`, `bypasses.jsonl`,
   `failopen.jsonl` under `metrics_dir()` in `crates/metrics/src/common.rs`), session
   markers and confirmations (`crates/core/src/markers.rs`), and saved plans.

## Actors

| Actor | Kind | What it controls |
|---|---|---|
| The agent (Claude Code, Codex, subagents) | Cooperative | The commands, edits and posts in each payload. It may make plausible mistakes. |
| The operator | Cooperative | Shell environment, `~/.claude` settings, `~/.config/cadence/`, CLI runs, folder trust. |
| Claude Code harness | Trusted | The stdin payload, `transcript_path` (the path, not the transcript's contents), the process environment. |
| Content read during a session (tool output, web pages, files) | Adversarial | Text that reaches the model and, through PostToolUse, this binary. |
| A cloned or untrusted repository | Adversarial | Its files, its `.claude/cadence.json`, its `.claude/settings.json` (once trusted), its git config. |
| GitHub and other forges, reached through `gh` and `forgectl` | Adversarial for content | PR bodies, review text, logins and labels the nudges read. |
| Another local user on a shared host | Adversarial | Shared temp directories. |
| The release pipeline and its dependencies | Trusted, with controls | Supply chain; see `SECURITY.md`. |

A cooperative actor gets nudges and blocks for the costly cases. An adversarial actor's
content is parsed as data and is never run, with one exception: `stop-check` runs a
checkout's `scripts/check.sh` when the `HEAD` of the session's project opted in (boundary
18, and Known gaps for branches from outsiders).

## Trust boundaries

Each line names where the control is enforced.

1. **Stdin payload into the binary.** Parsed once in `parse_or_exit`
   (`src/dispatch.rs`) through `HookInput::from_stdin_detailed`
   (`crates/core/src/lib.rs`). Malformed JSON fails open (ADR-0001), except that a
   security-critical hook blocks when an `apply_patch` target list cannot be read or the
   JSON nests too deep. `normalized_tool` is `#[serde(skip)]`, so a payload cannot
   choose how its own tool is classified.
2. **The agent's command text.** Commands are parsed, never run. (The one remote write a
   hook makes is a fixed `gh issue close`, boundary 10; the one repository script a hook
   runs is boundary 18.) The shell reader in
   `crates/core/src/shell.rs` (`command_segments`, `parse_work_dir`) splits segments,
   heredocs and `cd` chains. On the hook path the binary starts only `git`, `gh`,
   `chezmoi` and `forgectl` (`crates/guardrails/src/bounded_tool.rs`). The CLI actions
   start more: `configure` runs `gh` (`src/configure_guardrails.rs`), `doctor` runs
   `claude` and `ps` (`src/doctor.rs`; `CADENCE_DOCTOR_PS` names the `ps` program), and
   `try` runs the binary itself (`src/try_hook.rs`). Every `sh`/`bash` spawn found in the
   source is inside `#[cfg(test)]`.
3. **Child processes on the hook path.** `run_bounded_capped_input`
   (`crates/core/src/shell.rs`) gives each hook-path spawn a time limit and its own process
   group, sets `GIT_OPTIONAL_LOCKS=0`, and discards stderr. `bounded_tool.rs` caps tool
   time at 2 s and stdout at 1 MiB. Any failure reads as "say nothing". The CLI-action
   spawns above go through none of this and have no time limit.
4. **Secrets into the model's context.** `prevent-secret-leaks` (reads),
   `prevent-secret-writes` (writes), `guard-secret-dump`, `guard-sops-decrypt` and
   `guard-op-vault-scan` block before the tool runs. `redact-secret-output` masks
   values in Bash output after it runs (`crates/cadence/src/redact_secret_output.rs`).
5. **Text leaving the machine.** `redact-external-content`
   (`crates/cadence/src/redact_external_content.rs`) scans post bodies, commit messages,
   Write/Edit text and MCP input. Its identity tier blocks and reads its terms only from
   `~/.config/cadence/redaction.toml` (`terms_path` in
   `redact_external_content/identity.rs`), so no per-repo file can soften it.
   `prevent-secret-push` and `guard-push-remote` judge pushes; `guard-gh-write` (`gh`) and
   `guard-forge-write` (`tea`, `glab`) judge writes to repositories the operator does not
   own; `guard-runbook-scrub` judges the
   runbooks folder.
6. **Text going back to the model.** `sanitize_field` (`crates/core/src/display.rs`)
   strips newlines and control characters from untrusted strings before a hook echoes
   them, so a value cannot add fake lines to a hook's message.
7. **Switches that turn guards off.** `bypass::resolve_from`
   (`crates/core/src/bypass.rs`). `CADENCE_BYPASS=1` turns off everything except
   `enforcement-status`. `CADENCE_DISABLE` cannot turn off a name in
   `PROTECTED_GUARDS`. Each affected run prints a line to stderr. At session start
   `enforcement-status` (`report_for_env` in `crates/guardrails/src/enforcement_status.rs`)
   reports `CADENCE_BYPASS`, a refused `CADENCE_DISABLE`, every switch in
   `ARMED_SWITCHES`, and in cloud sessions whether the owner allowlist is set.
   `ARMED_SWITCHES` includes `CADENCE_DISABLE`, so any non-empty `CADENCE_DISABLE` is
   named at session start, protected names or not; its value is shown only when it is a
   plain list of hook names (`safe_disable_value`), else it reads "value withheld".
   One name can be left out: `CADENCE_ALLOW_MAIN`, when
   `~/.config/cadence/acknowledged-switches` lists the session's exact folder
   (`crates/core/src/acknowledged_switches.rs`). The home comes from the account
   database (`paths::account_home`) and the folder from the hook payload, so a
   repository's settings can neither supply the file nor match another entry. A symlink,
   a file another user owns or can write to, and a file with any malformed line suppress
   nothing. Only the file itself is checked: its parent folders are not, so a symlinked
   `~/.config` or `~/.config/cadence` is followed. The agent runs as the operator, so it
   can edit the file; `doctor` lists every entry.
8. **Folder trust.** A trusted project's `.claude/settings.json` `env` block reaches the
   hook's environment, so it can set every `CADENCE_*` variable. The binary cannot tell a
   project value from a user value. Claude Code's folder-trust prompt is the control
   (`crates/core/src/bypass.rs`, "Folder trust is the boundary").
9. **Transcript contents.** The transcript holds tool output, so its text is untrusted
   data even though its path comes from the harness. Most readers take a bounded piece:
   `read_tail` (last 1 MiB), `read_tail_bounded` and `read_head_bounded`, all in
   `crates/core/src/transcript.rs`, which also refuse a non-regular file; `log-subagent`
   and `metrics price` cap their reads (`read_capped`, `take`). Unbounded: the metrics loggers
   `log-session` and `log-commit` stream the transcript line by line with no cap
   (`crates/metrics/src/log_session.rs`; `scan_tokens_file` in
   `crates/metrics/src/scan_tokens.rs`, which rescans from byte 0 when its saved offset is
   stale); `log-polish-nudge` reads the parent transcript and every `subagents/*.jsonl` whole
   (`crates/metrics/src/log_polish_nudge.rs`; `subagent_transcripts_have_polish_run` in
   `crates/core/src/transcript.rs`); and the CLI `metrics grade` reads it whole
   (`fs::read_to_string` in `crates/metrics/src/session_grade.rs`). Decisions that depend
   on it:
   - `guard-read-model` is off unless `CADENCE_READ_MODEL_GUARD_MODELS` is set. When on,
     it blocks a Read or Grep from the model it finds in the tail; an unreadable transcript
     or no model allows by default, and `CADENCE_READ_MODEL_GUARD_ON_UNKNOWN=block` makes
     those block (`crates/guardrails/src/guard_read_model.rs`).
   - `persist-plan-approval` reads the head for an approve-and-clear plan and writes it
     into the working tree (boundary 11).
   - `warn-commit-provenance` puts the model and harness names it finds into a nudge,
     through `sanitize_field` (`crates/session/src/warn_commit_provenance.rs`).
   - `nudge-context` and `platform-drift` only nudge from it; the metrics loggers and
     `metrics grade`/`price` only record from it.
10. **Forge text driving a remote write.** `verify-pr-autoclose-wait` is the one hook that
    changes remote state. After `gh pr merge`, it reads the merged PR's body through `gh`,
    takes the closing references from it and runs `gh issue close <n> -R <slug> --comment
    …` on each issue still open (`handle_merge` in
    `crates/guardrails/src/verify_pr_autoclose.rs`). Controls: references are same-repo
    only and parsed as `u64` (`extract_refs` in `crates/guardrails/src/issue_refs.rs`); the
    slug is origin's own; it acts only on a PR GitHub reports as `MERGED` with a recent
    `mergedAt`; it reads each issue's state right before closing it; `gh` goes through the
    bounded runner (`DeadlineGhRunner`); and `CADENCE_BYPASS=1` or a `CADENCE_DISABLE`
    naming either half stands it down (`close_stood_down`). Whoever can edit the PR body
    before the merge chooses which of that repository's issues get closed.
11. **Plan text written into the working tree.** `persist-plan-approval`
    (`crates/session/src/persist_plan.rs`) writes an approved plan to the repository's
    plans directory. Controls: a plan named by `planFilePath` is read only from inside the
    harness plan store (`read_plan_store_file`); an approve-and-clear plan must match an
    `ExitPlanMode` call in a parent transcript under `<config_dir>/projects`, opened
    without following symlinks, regular and single-link, with a UUID-shaped name that is
    not the session's own; the target directory comes from `resolve_destination`
    (`CADENCE_PLANS_DIR` must be relative and stay inside the checkout; a repository with
    any remote outside the owner and repo allowlists, with no allowlist set, or whose
    remotes cannot be read gets the user-scoped plans directory instead, while a
    repository with no remotes writes in place, per `repo_is_owned`); the file name is an ASCII slug of the first heading (`slugify`); and the file
    is claimed with create-new and never overwritten (`claim_target`).
    `CADENCE_NO_PERSIST_PLAN` turns it off.
12. **Per-repo config.** `.claude/cadence.json` is read by `load_cadence_json`
   (`crates/core/src/config.rs`). It can tune nudges and allowlists. It is not read by
   the identity tier.
13. **Confirm tier.** `confirm::gate` (`crates/core/src/confirm.rs`) lets a second,
    identical attempt pass once. The key is a SHA-256 of hook, `session_id`, `agent_id`
    and the action, so a confirmation cannot carry to another session, agent or action.
    Any doubt blocks.
14. **Shared temp directories.** `marker_dir` makes a private `0700` directory per user,
    and `write_marker` uses create-new plus rename (`crates/core/src/markers.rs`).
    `migrate-config` refuses to write through a symlink and writes atomically
    (`write_atomically` in `src/migrate.rs`).
15. **Ledger privacy.** `log_denial` (`crates/metrics/src/log_denial.rs`) records which
    guard fired on which tool in which repo, never the command, path or content; a unit
    test checks this. `guard_outcome` (`crates/metrics/src/guard_outcome.rs`) keeps a
    digest of the fired call in a `0600` local marker until the next call, and writes
    only tool names to its ledger. Parse-failure rows carry only the binary's own message, not payload
    text (`parse_or_exit`).
16. **Panics.** The dispatch seam catches panics (`catch_unwind` in `src/dispatch.rs`)
    and a panic exits 1, not 2 (`src/main.rs`); the build refuses `panic = "abort"`
    (`crates/core/src/lib.rs`). A bug in a guard does not block the user.
17. **Release.** Tags only from the release App, `release.yml` checks the commit is on
    `main` with green CI, and the archives are keyless-signed with build provenance
    (`SECURITY.md`).
18. **A repository script run by a hook.** `stop-check` (`crates/session/src/stop_check.rs`)
    runs `scripts/check.sh` when an unattended worker stops, by argv, with the worker's
    environment and access and outside any sandbox. Controls: it runs only when
    `FORGECTL_DRAIN_WORKER`, `FORGECTL_WORKER` or `CLAUDE_CODE_REMOTE` marks the session
    unattended (`is_unattended`); only when `env.CADENCE_STOP_CHECK` is set in the
    `.claude/settings.json` committed at the `HEAD` of the project `CLAUDE_PROJECT_DIR`
    names, so an environment value, an uncommitted edit, a nested clone or a branch in
    another worktree cannot switch it on (a branch checked out in the project itself can;
    see Known gaps); only a script that is in `HEAD` and reached
    through no symlink (`plain_file_in`); and only in the project or a linked worktree git
    has registered with it (`worktree_roots`). It has a 540 s limit and its own process
    group, which is killed when the check ends, times out, or the hook gets SIGTERM, SIGINT
    or SIGHUP. Two variables weaken it: any `CADENCE_STOP_CHECK_RUNNING` value skips the
    check (the hook sets it so a check cannot start itself again), and
    `CADENCE_STOP_CHECK_DEADLINE_MS` shortens the limit, never lengthens it; a check cut
    short lets the worker stop, recorded as `timed out`. Output is masked and stripped of control characters before the model sees
    it. It writes `~/.local/state/cadence/stop-check.jsonl` (mode 0600, no symlink
    followed) and, with `FORGECTL_LEDGER` set, sends the coordinator a message through
    `forgectl surface send`.

## Out of scope, and why

- **A deliberate attacker typing around a guard.** Brace padding, unusual blanks,
  `eval` floods, function or parameter indirection and similar spellings. Rule 1 of
  ADR-0046: issues of this kind close as not planned. Guards that cannot read a shape
  judge what they did read and allow the rest (rule 3).
- **A hostile project the operator has trusted.** Its settings `env` can turn off or
  replace every guard (`crates/core/src/bypass.rs`; cameronsjo/cadence-hooks#1031, closed
  not planned). Folder trust is Claude Code's control, not this binary's.
- **A compromised user account or machine.** Anyone who can edit `~/.claude`,
  `~/.config/cadence` or `PATH` already holds more than the guards protect.
- **The harness itself.** The payload, `transcript_path` and environment are taken as
  given by Claude Code.
- **The agent retrying on purpose.** The confirm tier exists to ask "are you sure?"; it
  does not resist a model that retries to get through (`crates/core/src/confirm.rs`).
- **Guard availability.** Guards fail open on their own failure (ADR-0001). A guard that
  cannot run allows the action and records a `failopen.jsonl` row.
- **Wiring in the plugin monorepo.** Whether a hook fires at all is decided by
  `hooks.json` in `cameronsjo/cadence`, not here.

## Known gaps

Each is one line with where it lives. None was tested by hand for this document.

- `HookInput::from_stdin_detailed` reads stdin with `read_to_string` and no size limit; the
  payload comes from the harness (`crates/core/src/lib.rs`).
- Git probes run with the probed repository's own config and the inherited `GIT_*`
  environment; only `GIT_OPTIONAL_LOCKS` is set (`run_bounded_capped_input`,
  `crates/core/src/shell.rs`). Some probe a directory taken from a `cd` in the agent's
  command before that command runs (`parse_work_dir`, same file).
- `CADENCE_ALLOWED_REPOS`, `CADENCE_EXTRA_HOSTS` and `CADENCE_ALLOW_SOPS_DECRYPT` weaken
  guards and are not reported at session start; `CADENCE_ALLOWED_OWNERS` shows only as the
  cloud ARMED/INERT line (`ARMED_SWITCHES` and `remote_status_line` in
  `crates/guardrails/src/enforcement_status.rs`). The comment in
  `crates/core/src/bypass.rs` that says more switches go unreported is out of date.
- `CADENCE_METRICS_DIR` can move the `bypasses.jsonl` row that records a downgrade by
  `CADENCE_ALLOW_SENSITIVE_TERMS`; the session-start armed-switch line, which names both,
  is then the signal that remains (`crates/guardrails/src/enforcement_status.rs`).
- `CADENCE_HOOKS_BIN` can replace the binary, and `enforcement-status` never sees it; the
  wrapper is outside this repository (`crates/core/src/bypass.rs`).
- `persist-plan-approval` writes the approved plan text as it is: no secret or identity
  scan runs on it in that hook (`crates/session/src/persist_plan.rs`). It stays local
  until someone commits it.
- `verify-pr-autoclose-wait` closes issues named by a PR body that anyone with edit
  rights on the PR wrote; the controls in boundary 10 limit this to open issues in the
  same repository after a real, recent merge.
- `stop-check` can run an outsider's `scripts/check.sh` when an unattended worker stops
  (`crates/session/src/stop_check.rs`), in two ways. Whether or not the repository's default
  branch opted in: the outsider's branch is what the project itself has checked out, so the
  `HEAD` that decides is theirs, and it can opt itself in. Only where the project's `HEAD`
  opted in: their branch is in a linked worktree the worker stops in. The copy that runs is
  the working tree's, uncommitted edits included. Leaving a repository out does not cover the
  first way; not running unattended workers on branches from people the operator does not
  trust covers both.
- A repository's `.claude/cadence.json` can silence nudges such as the shaped tier of
  `redact-external-content` through its allowlist (`crates/core/src/config.rs`).
- If the private marker directory cannot be made, advisory markers fall back to a shared
  temp directory (`marker_dir`, `crates/core/src/markers.rs`); confirmations do not.
- **unverified:** that every string read from `gh` or `forgectl` output passes through
  `sanitize_field` before a hook echoes it (`crates/guardrails/src/`).
- **unverified:** which hooks the plugin wires and with which `if:` filters; that lives in
  `cameronsjo/cadence`, and this repository sees only a fixture
  (`tests/fixtures/registration-audit/`).

## Keeping this file current

Update this file in the same PR when a change adds a program the binary starts, a file it
writes outside the metrics, marker or plans directories, a network call or a write to
remote state (such as closing an issue), a new
`CADENCE_*` variable that weakens a guard, or a new blocking kind in ADR-0046.
