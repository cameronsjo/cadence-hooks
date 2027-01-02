# Configuration & Operations

How to wire `cadence-hooks` into Claude Code, the environment variables that
tune behavior, the `doctor` audit, and the `warn-main-branch` snooze.

## Configuring in Claude Code

Reference the binary in your plugin's `hooks.json`:

```json
{
  "hooks": [
    {
      "type": "preToolUse",
      "matcher": "Write|Edit",
      "command": "cadence-hooks cadence terminology"
    },
    {
      "type": "preToolUse",
      "matcher": "Bash",
      "command": "cadence-hooks guardrails guard-push-remote"
    }
  ]
}
```

Each hook is a subcommand; `cadence-hooks list` shows every hook with its event
and disable status, and `cadence-hooks <namespace> --help` lists a namespace's
subcommands.

## Per-repo guard config: `.claude/cadence.json`

Per-repo guard softening lives in a single `<git-root>/.claude/cadence.json`,
each guard reading its own top-level section (`terminology`, `redaction`) under a
`version: 1` envelope. Unknown top-level keys are ignored, so the file tolerates
sections a newer binary hasn't shipped yet.

> **Migrating from the pre-unification files.** Earlier versions read separate
> `.claude/terminology.json` and `.claude/redaction.json` files. Those are **no
> longer read** — run `cadence-hooks migrate-config` in the repo to merge them
> into `cadence.json` (it renames each consumed file to `*.json.migrated`), or
> hand-author `cadence.json`. `cadence-hooks doctor` warns when an orphaned
> legacy file is still present or when `cadence.json` fails to parse.

### `terminology` — soften the inclusive-terminology block

The `terminology` guard hard-**blocks** a small set of dated terms on every
`Write`/`Edit` (`whitelist`, `blacklist`, `master branch`/`master node`,
`slave`, `sanity check`, `dummy value`; `grandfathered` is a softer nudge). That
block is the right default everywhere. But some files legitimately carry these
words — a vendor ACL format named `whitelist`, an existing API field, a config
schema whose key *is* the dated term. The `terminology` section softens the
block for named files and terms.

It can only ever **remove or demote** a violation — never add one. It cannot
introduce new blocked terms, and it cannot turn the block on for a path the
built-in baseline already exempts (this repo's own source, `CLAUDE.md`,
`.claude/hooks`/`rules`). A missing file, unreadable/oversized/special file, or
invalid JSON is ignored and the block stands (fail-open, ADR-0001).

```jsonc
{
  "version": 1,
  "terminology": {
    "exemptions": [
      {
        "paths": ["config/acl.yml", "**/firewall-*.yaml", "vendor-list.yml"],
        "terms": ["whitelist", "blacklist"],
        "mode": "allow"
      },
      { "paths": ["vendor/**"] }
    ]
  }
}
```

| Field | Required | Meaning |
|-------|----------|---------|
| `paths` | yes | Glob patterns. A pattern containing `/` matches the **repo-relative** path (`**` spans separators, `*` does not); a bare pattern (no `/`, e.g. `vendor-list.yml`) matches the **basename** in any directory. |
| `terms` | no | Which flagged terms to exempt at those paths, matched case-insensitively against the guard's display term (the block labels plus `grandfathered`). **Omit to exempt every flagged term** at the matched path. An unknown string simply never matches. |
| `mode` | no | `"allow"` (default) drops the violation silently; `"nudge"` demotes a hard block to an advisory nudge (never blocks) so a visible reminder remains. |

**Matching & precedence.** For each `(file, term)` pair, the **first** exemption
entry in document order that matches both the path and the term decides. An entry
matches the term when `terms` is omitted/empty or contains it.

### `redaction` — tune the shaped tier of `redact-external-content`

`redact-external-content` scans the body of an external post (`gh pr`/`issue`/
`release`/`gist`/`discussion` create/comment/edit, `git commit`, `tea pr`/`issue`)
for harness-internal vocabulary in four categories: `skill-id`
(`cadence:attune`), `marketplace` (plugin-cache paths), `local-path`
(`/Users/…`, `~/.claude/…`), and `harness-noun` (`tool_input`,
`tool_response`). A hit **nudges**; it never blocks. The `redaction` section
tunes this shaped tier only. The identity tier, which blocks on terms from
`~/.config/cadence/redaction.toml`, reads no repo config and cannot be softened
here.

A hit is reported when the post's destination tier is wider than the hit's
ceiling. The tiers, narrow to wide: `owned-internal`, `private-external`,
`public`. The ceiling `always` reports at every destination.

```jsonc
{
  "version": 1,
  "redaction": {
    "originAudience": "private-external",
    "categories": { "local-path": { "ceiling": "private-external" } },
    "additionalPatterns": [
      { "pattern": "Project Falcon", "replacement": "the project", "ceiling": "always" }
    ],
    "allowlist": ["cadence:writing-skills", "cadence-forge", "tool_input"]
  }
}
```

| Field | Default | Meaning |
|-------|---------|---------|
| `originAudience` | `public` | The destination tier of posts from this repo. `CADENCE_AUDIENCE` overrides it. An unknown value means `public`, which reports the most. |
| `categories` | every category at `owned-internal` | Per-category ceiling, keyed by category name: `{ "<name>": { "ceiling": "<tier>" } }`. Raising a ceiling reports that category at fewer destinations. An unknown ceiling means `owned-internal`. |
| `additionalPatterns` | none | Extra regexes to report, as `category: custom`. Each entry takes `pattern` (required), `replacement` (shown in the nudge), and `ceiling` (default `owned-internal`; `always` for a term that must never ship). A pattern that fails to compile is skipped. |
| `allowlist` | none | Entries that suppress a hit. An entry containing `:` suppresses only that exact text. A bare entry suppresses a whole skill namespace for `skill-id` hits (`cadence-forge` matches `cadence-forge:*`, not `cadence-forge-x:*`), and the exact text for every other category (`tool_input`). |

A malformed field is dropped and named in the nudge; the rest of the section
still applies. A missing, unreadable or invalid file applies no tuning.

## Environment Variables

All cadence-hooks config lives under the `CADENCE_*` prefix. `OBSIDIAN_VAULT` is
kept unprefixed because it's a cross-tool convention.

| Variable | Used by | Purpose |
|----------|---------|---------|
| `CADENCE_DISABLE` | all hooks | Hook names to skip, separated by commas or spaces (e.g., `warn-main-branch,warn-overshare`). Not every name is honoured — see [What a disable request resolves to](#what-a-disable-request-resolves-to) |
| `CADENCE_BYPASS` | all hooks | Set to `1` to skip all enforcement (maintenance bypass); CLI actions stay available, and so does the status check `enforcement-status` — see [What a disable request resolves to](#what-a-disable-request-resolves-to) |
| `CADENCE_NO_FEEDBACK_FOOTER` | all hooks | Set to any non-empty value to suppress the `If this fired in error: /cadence:file-issue feedback` footer appended to hard blocks |
| `CADENCE_ALLOWED_OWNERS` | `guard-gh-write`, `guard-push-remote` (a nudge) | Space- or comma-separated usernames; any entry the operator did not intend widens what counts as theirs. **Weakens a protected guard** (`guard-gh-write`; for `guard-push-remote` it only moves which pushes get a nudge) |
| `CADENCE_ALLOWED_REPOS` | `guard-gh-write` | Space- or comma-separated `owner/repo` pairs. **Weakens a protected guard** |
| `CADENCE_EXTRA_HOSTS` | `guard-gh-write`, `guard-push-remote` (a nudge) | Self-hosted forge hosts that bare entries (`cameron`) should match in addition to the default host. **Weakens a protected guard** (`guard-gh-write`; for `guard-push-remote` it only moves which pushes get a nudge) |
| `CADENCE_ISSUE_TRACKERS` | `warn-issue-tracker` | Comma-separated set of known ecosystem trackers (`owner/repo`) — replaces the default set (`cameronsjo/cadence`, `cameronsjo/cadence-hooks`, `cameronsjo/forgectl`, `cameronsjo/cadence-ecosystem`, plus its pre-rename alias `cameronsjo/claude-configurations`); the nudge fires only when an owned target is none of them, scoped to owners that appear in this set |
| `CADENCE_ISSUE_TRACKER` | `warn-issue-tracker` | Legacy singular override — sets a single known tracker (`owner/repo`), replacing the default set. Superseded by `CADENCE_ISSUE_TRACKERS`; still honored when the plural is unset. Also moves the owner-scope for the nudge |
| `CADENCE_GUARD_DOTFILES` | `guard-dotfiles` | Set to `1` to nudge on direct edits to production dotfiles (clean no-op otherwise) |
| `CADENCE_ALLOW_MAIN` | `warn-main-branch`, `enforce-worktree` | Set truthy (`1`/`true`/`yes`) in a repo's `.claude/settings.json` `env` block to mark a repo where `main` is the working branch by design (dotfiles, vaults, scratchpads) — silences the main-branch warning and exempts the repo from worktree enforcement. `enforce-worktree` resolves this from process env OR the *target* repo's own tracked `.claude/settings.json`/`settings.local.json` (`settings.local` overriding `settings`) — so a cross-repo mutation into a by-design-main repo is exempt even when that repo isn't the session root. A process-env value is **session-wide**: set in the session root's settings, it exempts every repo the session edits, not just the declaring one (#1242) — declare it per repo for anything narrower (see [Snoozing enforce-worktree](#snoozing-enforce-worktree)) |
| `CADENCE_NO_ENFORCE_WORKTREE` | `enforce-worktree` | Set truthy (`1`/`true`/`yes`) to disable the primary-checkout block everywhere — the kill switch for the proving period; prefer `CADENCE_ALLOW_MAIN` per repo |
| `CADENCE_SKIP_OVERSHARE_AUDIT` | `warn-overshare` | Set to `1` to skip the audit in repos that legitimately hold personal context (settable from any settings `env` block, like every other switch here) |
| `CADENCE_NO_DAILY_GATE` | daily-gated nudges (`platform-drift`) | Set to any non-empty value to disable the once-per-calendar-day gate so a gated nudge fires every session again — for debugging a nudge you would otherwise have to wait until tomorrow to see. The gate keys on the nudge's *content*, not just the date, so a genuinely changed state (a partial upgrade) already re-fires the same day without this |
| `CADENCE_METRICS_PRICES` | `log-commit`, `log-session`, `grade` | Path to a model price-table JSON; takes precedence over the `--prices` flag and the embedded default. Each model entry takes `inputPerMTok`, `outputPerMTok`, `cacheWritePerMTok` (5-minute TTL), `cacheReadPerMTok`, and the optional `cacheWrite1hPerMTok` (1-hour TTL) — omitting the last one falls back to `inputPerMTok * 2`, which is right only for models on the standard multiplier. An unreadable, unparseable, non-regular, over-1-MiB, empty (no models) or negative-rate file degrades silently to the embedded table; `metrics price` exits 1 instead |
| `CADENCE_METRICS_DIR` | metrics loggers | When set non-empty, the metrics root (JSONL files and the `state/` subdir live directly inside it); otherwise `<config_dir>/metrics` (honoring `CLAUDE_CONFIG_DIR`). Moving it also moves the bypass and fail-open ledgers away from where `doctor` and your tooling read them |
| `CADENCE_METRICS_MAX_BYTES` | every metrics ledger writer | Size cap in bytes for each `<metrics_dir>/*.jsonl` ledger (default 16 MiB, 16777216). A write that finds the ledger at or past the cap moves it to a dated segment `<name>.<YYYYMMDDTHHMMSSZ>-<NNN>.jsonl` (`-000`, then `-001` for a further rotation in the same second) and starts a fresh file. A segment is never replaced; `metrics rotate` later moves it into `archive/` (see [Metrics ledgers and archives](#metrics-ledgers-and-archives)). `0` turns rotation off; an empty, unparsable or under-1-MiB value keeps the default (a floor, because a cap of `16` meant as MiB would rotate on every write). Unix only. `doctor` and the other in-repo readers read the segments in name order (which is time order), then the live file; a script of yours reads the whole history with `cadence-hooks metrics cat <ledger>`. A rotation error never blocks a hook and is recorded as a `ledger_rotate_failed` row in `failopen.jsonl` |
| `CADENCE_METRICS_DEBUG` | `log-subagent` | Set to `1` to append a `_keys` array of the raw payload's top-level keys to subagent records — surfaces schema additions across Claude Code releases |
| `CADENCE_LOG_NUDGES` | denial log | Nudge-fire rows in `denials.jsonl` are ON by default (#420); set `0`/`false`/`off` (case-insensitive) or set-but-empty to opt out. Any other value, including the legacy opt-in `1`, keeps them on. Deny/Ask rows are unconditional either way |
| `CADENCE_METRICS_STALE_DAYS` | `warn-stale` | Days of metrics-write silence before the SessionStart alarm fires and `doctor` reports staleness (default 4); zero or unparseable falls back to the default |
| `CADENCE_SESSION_STALE_MINUTES` | `session` hooks | Minutes of heartbeat silence before a session is presumed dead (default 30). The `doctor --prune` gate never reads sessions on a window shorter than the default, since peers refresh on the default cadence |
| `CADENCE_DOCTOR_PRUNE_FORCE` | `doctor --prune` | Set to `1` or `true` to bypass the live-session gate and let `doctor --prune --apply` delete orphaned plugin-cache version dirs even while peer sessions are running. The gate's refusal message names this override. For a machine that is never quiet, `--keep-newest N` and `--older-than <age>` (e.g. `7d`) bound the prune instead: they delete a dir only when it was orphaned before every live session started, and keep everything while any live session cannot say when it started (one registered or re-registered by `/clear`, `/compact`, resume or fork, or by an older binary). They see only registered sessions: one idle at the prompt past the staleness window, or one whose cwd is outside any git repo, is invisible to them, so close those first. With either bound, this override drops only the live-session check; the bounds still apply |
| `CADENCE_DOCTOR_TIMINGS` | `doctor` | Set to `1` to print one stderr line per check, `cadence-hooks doctor: timing <check> <N>us`, for profiling a slow run. Names and microseconds only; stdout and the exit status do not change |
| `GH_AUTOCLOSE_WAIT_SECONDS` | `verify-pr-autoclose` | Maximum seconds to wait after `gh pr merge` before checking for straggler issues; returns early after 2 s once every referenced issue is closed (default 10) |
| `OBSIDIAN_VAULT` | `trash-guard`, `warn-overshare` | Absolute path to Obsidian vault — the trash guard scopes `rm` blocking to it, and the overshare audit treats it as the safe destination for personal context |
| `CADENCE_ALLOW_SECRET_PUSH` | `prevent-secret-push` | Set truthy (`1`/`true`/`yes`) in the hook's environment (not inline on the command) to let a push through that the guard would block; the allow is recorded as a bypass row. **Weakens a protected guard** |
| `CADENCE_ALLOW_SECRET_OUTPUT` | `redact-secret-output` | Set truthy (`1`/`true`/`yes`) in the hook's environment to pass Bash output through unmasked; the allow is recorded as a bypass row |
| `CADENCE_ALLOW_SOPS_DECRYPT` | `guard-sops-decrypt` | Set truthy (`1`/`true`/`yes`) to let a decrypt through; the allow is recorded as a bypass row. **Weakens a protected guard** |
| `CADENCE_RUNBOOKS_DIR` | `guard-runbook-scrub` | The runbooks directory the guard protects (a leading `~/` is expanded). Unset or blank leaves the guard inert |
| `CADENCE_ALLOW_UNSCRUBBED_RUNBOOK` | `guard-runbook-scrub` | Set truthy (`1`/`true`/`yes`) in the hook's environment (not inline on the command) to let an unscrubbed write into `CADENCE_RUNBOOKS_DIR` through; the allow is recorded as a bypass row. **Weakens a protected guard** |
| `CADENCE_ALLOW_SENSITIVE_TERMS` | `redact-external-content`, `redact-scan` | Any value except empty or `0` downgrades the identity-tier block to a nudge. **Weakens a protected guard** |
| `CADENCE_AUDIENCE` | `redact-external-content` | `owned-internal`, `private-external`, or `public` (unknown values mean `public`); a lower tier redacts less in the advisory tier |
| `CADENCE_READ_MODEL_GUARD_MODELS` | `guard-read-model` | Model list that turns the opt-in guard on; empty means off |
| `CADENCE_READ_MODEL_GUARD_MODE` | `guard-read-model` | `allow` treats the list as an allowlist; anything else denies the listed models |
| `CADENCE_READ_MODEL_GUARD_ON_UNKNOWN` | `guard-read-model` | `block` refuses reads when the calling model is unknown; anything else allows |
| `CADENCE_HOOK_DEADLINE_MS` | every guard that runs git | Time budget for a guard's git probes, clamped to 1000–4500; `0` disables the deadline. A probe that times out fails open |
| `CADENCE_MARKER_DIR` | marker-keyed checks, `guard-browser-device`, the confirm tier | Where one-time markers live, confirmation markers included. Pointing it at a directory that already holds a marker makes `guard-browser-device` allow without its first-use block. **Weakens a protected guard** |
| `CADENCE_ALLOW_SUBAGENT_FROM_MAIN` | `warn-subagent-worktree` | Set to `1`/`true`/`yes` to silence the nudge for a repo |
| `CADENCE_ALLOW_BRANCH_INTENT` | `warn-branch-intent` | Set to `1`/`true`/`yes` to silence the stale-branch nudge |
| `CADENCE_NO_OUTRO_BACKSTOP` | `backstop-record`, `backstop-warn` | Set to turn off the loose-ends backstop |
| `CADENCE_NO_PERSIST_PLAN` | `persist-plan-approval` | Set to stop writing approved plans to disk |
| `CADENCE_PLANS_DIR` | `persist-plan-approval` | Read from a repo's (or a non-repo session root's) `.claude/settings*.json` `env` block, never the process env. A relative path for approved plans, default `docs/plans`; it must stay inside the checkout, and `\`, `..` or a `.git` component is refused. Empty stops the persist. A session root outside any repo, a repo with a remote outside `CADENCE_ALLOWED_OWNERS`, or a dir that escapes the checkout sends the plan to `<config_dir>/cadence/plans` instead |
| `CADENCE_STOP_CHECK` | `stop-check` | Read from the `env` block of a repo's committed `.claude/settings.json` (as in the project's `HEAD`), never the process env. `1` runs `scripts/check.sh` when an unattended worker stops, `no-test` runs it with `--no-test`; any other value runs nothing and says so |
| `CADENCE_STOP_CHECK_DEADLINE_MS` | `stop-check` | Shortens the check's 540 s deadline; a larger, zero or unparseable value keeps 540 s |
| `CADENCE_HOOKS_BIN` | plugin wrapper (`run-cadence-hooks.sh`) | Absolute path to the binary the wrapper runs, instead of `cadence-hooks` on `PATH`. Whatever it names runs every hook; any value that is not an absolute path to an executable makes the wrapper inert (every hook exits 0, one notice per day) — see [Folder trust is the boundary](#folder-trust-is-the-boundary) |
| `CLAUDE_EFFORT` | every hook (latent) | A check can skip itself at a given effort level; no check does today |
| `CADENCE_FAILOPEN_DISCLOSE_MIN` | `session start` fail-open disclosure | How many fail-open events before the session-start disclosure fires; a large value hides it |
| `GH_HOST` | `guard-gh-write`, `guard-push-remote` (a nudge) | The host bare allowlist entries match; changing it moves which forge counts as the operator's own. **Weakens a protected guard** (`guard-gh-write`; for `guard-push-remote` it only moves which pushes get a nudge) |

### Folder trust is the boundary

A trusted repository's `.claude/settings.json` `env` block reaches every hook process and can set any variable above. Some of those weaken a protected guard (marked **Weakens a protected guard**), and `CADENCE_BYPASS=1` switches every guard off. `CADENCE_HOOKS_BIN` or `PATH` can replace the binary itself, so no check inside it runs to report the change. A `CADENCE_HOOKS_BIN` that is not an absolute path to an executable makes the wrapper inert: every hook exits 0. `HOME`, `CLAUDE_CONFIG_DIR` and child-process variables such as `GIT_CONFIG_*`, `GIT_DIR`, `XDG_CONFIG_HOME` and `GH_CONFIG_DIR` also change what the guards see.

The control is Claude Code's folder-trust prompt: trusting a repository lets it turn these guards off. `enforcement-status` reports `CADENCE_BYPASS=1` and a refused `CADENCE_DISABLE` at session start so those two are visible, but it is not a defence against a hostile trusted repository. Decided 2026-09-28 (cameronsjo/cadence-hooks#1031, closed not planned).

### Acknowledging `CADENCE_ALLOW_MAIN`

`enforcement-status` also names every armed allow-switch at session start. In a repo that sets `CADENCE_ALLOW_MAIN` on purpose, list the folder in `~/.config/cadence/acknowledged-switches` to leave that one name out:

```text
# blank lines and # comments are ignored
/Users/me/Projects/notes CADENCE_ALLOW_MAIN
```

- The path must be the session's own folder, absolute and with symlinks resolved. A nested folder or a linked worktree is not covered.
- `CADENCE_ALLOW_MAIN` is the only switch an entry can name. Every other switch always reports.
- The home folder comes from the account database, so a repo's settings cannot move the file with `HOME`. No variable replaces it.
- A file that is a symlink, over 64 KiB, owned by another user, writable by group or others, or malformed on any line acknowledges nothing. On Windows the owner and mode cannot be checked, so the file has no effect there.
- Only the file itself is checked. Its parent folders are not: a symlinked `~/.config` or `~/.config/cadence` is followed.

`cadence-hooks doctor` lists the entries, says why a file was refused, and flags an entry whose folder is gone or resolves elsewhere. It also flags an entry whose folder's own settings do not set the switch; your user settings or shell may still set it, so check those before you remove the line.

### What a disable request resolves to

A name in `CADENCE_DISABLE` is not automatically honoured. Every name resolves to exactly one of three verdicts, and `cadence-hooks list`, `cadence-hooks doctor` and `cadence-hooks configure --list` all report the same partition — honoured, refused, and names matching no hook. The wording differs slightly by surface, but `configure --list` describes the **live session** too, not only what is written in the settings file: it reads both `CADENCE_DISABLE` sources — the settings file it writes and the environment it does not — plus `CADENCE_BYPASS`, and attributes each entry to the source(s) that named it (`via settings.json`, `via environment`, or `via settings.json and environment`), since only one of those two is something a reader can fix by editing a file (cameronsjo/cadence-hooks#929).

- **Disabled via CADENCE_DISABLE** (`configure --list`: `Disabled hooks:`) — honoured. The hook does not run.
- **Protected — disable refused, these still run** (`configure --list`: `Refused (protected) — named in CADENCE_DISABLE, these still run:`) — the name is a guard against irreversible harm (secret exposure, data loss, destructive git/gh/remote/vault operations), **or the detector that reports such a guard's own state**. A detector prevents no harm by itself; what it prevents is the harm happening unobserved, and switching it off does nothing except hide the report. `CADENCE_DISABLE` cannot switch either class off, because it is selective and persistent and can be set in a repository's committed `settings.json`. The hook runs anyway. Use `CADENCE_BYPASS=1` as the maintenance escape — except for the hooks named below, which it does not switch off either. Note that a repository's committed `settings.json` `env` block can set `CADENCE_BYPASS` too, and from there it switches off even this protected class, because the resolver checks the bypass before the protected refusal; the binary cannot tell a project-scope value from a user-scope one. The bypass resolver's module docs (`crates/core/src/bypass.rs`) record that channel and the other `CADENCE_*` variables it reaches.
- **Named in CADENCE_DISABLE but not a hook, so nothing was disabled** — the name matches no registered hook. Matching is exact and case-sensitive, so `Enforce-Worktree`, `enforce_worktree` and `enforce-work` are near-misses, not fuzzy matches, and they disable nothing. Run `cadence-hooks list` for the canonical names. A longer name that is itself registered (`log-session-start`) names that hook, not the shorter one.

`configure --list` now also reports `CADENCE_BYPASS`, the same way `list` and `doctor` do — the moot/bypass-exempt paragraph below applies to all three surfaces. The wizard itself still reads and writes `settings.json` only; pre-selecting an environment-sourced name in the interactive picker would let one confirmation persist a session variable into a committed file, so it deliberately consults only what is already written there.

With `CADENCE_BYPASS=1` also set, a named hook is reported as **moot** instead: the blanket bypass has already switched it off, so neither "disabled" nor "still runs" would be a true statement about it. A **bypass-exempt** hook is the exception at both ends — `CADENCE_BYPASS=1` does not switch it off, so it is reported as refused and still running, never moot.

**Bypass-exempt hooks.** `CADENCE_BYPASS=1` skips every enforcement hook except the SessionStart status check `enforcement-status`. Its entire job is to report that guards have been switched off, and `CADENCE_BYPASS=1` is a switch it reports on — bypassing it would suppress the report of the bypass itself. It reports the bypass, and any `CADENCE_DISABLE` naming a protected guard other than itself, at session start. `cadence-hooks list` and `cadence-hooks doctor` both name the exception in their bypass banner. Disabling the `cadence-guardrails` plugin is the remaining way to stop it.

`doctor` reports all four outcomes. `doctor --quiet`, the session-start route, prints only what is really off: the `CADENCE_BYPASS=1` banner and the `Disabled via CADENCE_DISABLE` line, to stdout. It stays silent when enforcement is on, so a session running with guards switched off cannot look like a clean one. Refused, moot, and unrecognized entries switch nothing off, so they appear only in the full report; `guardrails enforcement-status` reports refused protected-guard disables at session start.

### Allowlist host scoping

Bare entries in `CADENCE_ALLOWED_OWNERS` and `CADENCE_ALLOWED_REPOS` match only the default host (`github.com`, or `GH_HOST` if set). For self-hosted forges (Gitea, Forgejo, GitLab CE, Bitbucket Server), use one of:

- **Host-qualified entries** — `git.sjo.lol/cameron` matches only that host
- **`CADENCE_EXTRA_HOSTS`** — opt additional hosts into the bare-entry flow when you reuse the same username across forges you control

```bash
# Match `cameron` on github.com AND git.sjo.lol
export CADENCE_ALLOWED_OWNERS="cameron"
export CADENCE_EXTRA_HOSTS="git.sjo.lol"

# Or scope the entry explicitly without widening
export CADENCE_ALLOWED_OWNERS="cameron git.sjo.lol/cameron"
```

### How guard-gh-write resolves targets

For a single `gh` write, the target resolves in order: a PR or issue URL argument (`gh pr merge https://github.com/owner/repo/pull/1`, on the `gh pr` and `gh issue` verbs that take one; gh reads it before `-R`, so it wins over every source after it, except under `gh issue transfer`, where the sources after it are judged too) → explicit `-R`/`--repo` flag (all four forms: `-R x`, `-Rx`, `--repo x`, `--repo=x`) → an inline `GH_REPO=` (or else the `GH_REPO` in force: the hook's own, replaced by a literal `export GH_REPO=` and cleared by `unset GH_REPO` earlier in the command's own shell) → positional `owner/repo` argument → `gh api repos/...` path → `gh api orgs/<org>/...` path (judged on the org) → the working directory's git remotes. A resolved target is checked against the allowlists; an owned target proceeds without any flag.

The target host follows the command itself, on any subcommand, in two spellings:
an explicit `--hostname` (separate or `=` form) overrides an inline
`GH_HOST=... gh ...` assignment prefixed to the same command, which overrides the
hook process's `GH_HOST` and finally the `github.com` default. Host comparisons
are case-insensitive.

The hook process's `GH_HOST` and `GH_REPO` are what a gh write inherits. A literal `export GH_REPO=owner/repo` earlier in the same command is read too: it names the target exactly and replaces the inherited value, and `unset GH_REPO` clears it. `unset -v GH_REPO` and `unset -- GH_REPO` clear it too, and `export -- GH_REPO=…` sets it. An `export` inside a child shell (`bash -c '…'`, `$(…)`, `( … )`) ends with that child and is not read. Every source of `GH_REPO` (inline, exported, inherited) is judged only on a command gh reads it for: in the `gh repo` group only `rename`, `deploy-key` and `autolink` read it (every other `gh repo` verb takes its repository from an argument or the checkout), and `gh api` reads it only to fill `{owner}`/`{repo}` or `:owner`/`:repo`. On such a command a `GH_REPO` replaces the checkout as a target only for three exact shapes, so a write under an owned `GH_REPO` allows from an unowned checkout or fork only there. Rule 1: an inline prefix on the gh word itself (`GH_REPO=owner/repo gh …`, every word before `gh` an assignment, not on a wrapper such as `sudo`, `env` or `bash -c`), whatever else the command holds. Rule 2: the whole command is one top-level `export GH_REPO=owner/repo`, then `;` or a newline, then only plain gh invocations joined by `;`, a newline, `&&` or `||`. Rule 3: the whole command is only plain gh invocations, it never names `GH_REPO`, and the value is the hook process's (an accepted assumption: the hook process's `GH_REPO` is the one the command's shell hands gh). Rules 2 and 3 hold nothing else anywhere, gh's arguments included: no other command, substitution, backtick, subshell, group, function, keyword, process substitution or here-document (gh's `{owner}`, `{repo}` and `{branch}` placeholders are fine). All three refuse when the command names `GH_HOST` outside an inline prefix on that gh, since an exported `GH_HOST` moves a bare `GH_REPO` to another host. Every other command keeps the checkout a target beside the `GH_REPO`, as it always did, `cd x && gh …` and `gh … --body "$(cat f)"` under rules 2 and 3 included. `gh secret` and `gh variable` `set` or `delete` with `--org`, and `gh issue transfer`, always keep it, since the guard does not read their real target. Accepted gaps (not read): an assignment exported afterwards (`GH_REPO=x; export GH_REPO`), `declare -x`, `typeset -x`, `readonly -x` (exports only in zsh), `export -p` (exports only in bash), `set -a`, and an `export` or `unset` inside a loop, `if`, brace group or other compound command. So `{ unset GH_REPO; }` leaves an earlier export in force, a false block. An `export` behind `&&` or `||` is read as if it ran, and keeps the checkout a target as well (see above), so an owned one never removes a block.

**Writes not judged** (accepted gap): `gh repo sync`, `gh pr update-branch`, `gh issue pin`, `unpin` and `develop`, and `gh discussion create`, `edit` and `comment` are outside the guard's write set and allow whatever their target. `gh repo deploy-key add|delete` and `gh repo autolink create|new|delete` are judged like every other `-R` write, and so are `gh run delete`, `cancel` and `rerun`, `gh cache delete` and `gh pr revert`. `gh repo unarchive` is judged on its argument (`owner/repo`, `host/owner/repo` or a URL), or on the checkout when it has none; a bare name is allowed, because gh takes it as a repo of the logged-in user, and so is an argument the guard cannot read. `--help` or `-h` on any of these six is not a write. A `GH_HOST` the command sets other than inline on the gh word is not read: an `export GH_HOST=...`, a bare `GH_HOST=...; gh …` that reassigns an inherited `GH_HOST`, an `unset GH_HOST`, and a `GH_HOST=` on a wrapper in front of a shell (`GH_HOST=h bash -c 'gh …'`). The write is judged on the hook process's host.

**What blocks.** A write blocks only when the guard read its target exactly and the allowlists reject it: a literal `-R`/`--repo` value, a PR or issue URL argument, a literal `gh repo` positional, an inline or literally exported `GH_REPO`, a `gh api repos/<owner>/<repo>/…` path, the org of a `gh api orgs/<org>/…` path, or the git remotes of the directory the write runs in (a `cd "$HOME/x"` is followed as `cd ~/x` is, unless the command may rebind `HOME`; an unquoted `$HOME` whose home path holds whitespace or a glob character is left unread, which matches bash and not zsh, an accepted gap). A target with a literal unowned owner and an expanded name (`-R "work-org/$r"`) still blocks. A `gh api` path is read relative or behind one of these literal URL prefixes, each host compared whole: `https://api.github.com/`, `https://uploads.github.com/`, `https://<known host>/api/v3/`, `https://<known host>/api/uploads/`, and `https://api.<tenant>.ghe.com/` when `<tenant>.ghe.com` is a known host (the default host or one in `CADENCE_EXTRA_HOSTS`). gh's `{owner}`/`{repo}` placeholders (and their `:owner`/`:repo` spellings) are filled from the `GH_REPO` in force and, unless that `GH_REPO` replaces the checkout (above), from the checkout's own repo, as an untargeted write is, on the host the command names if it names one. A `gh` write with no allowlist configured blocks too.

**What allows** (cadence-ecosystem ADR-0046 rule 3: uncertain means allow): a target the guard cannot read. That covers a `-R` or `GH_REPO` value that holds a shell expansion with no literal owner (`-R "$REPO"`, and `-R "$(cat o)/x"`, a command-substitution owner), a host that holds one (`GH_HOST=$GH_HOST`, `--hostname "$h"`), a value gh would not split as `[HOST/]OWNER/REPO`, two `-R` readings that disagree, a directory with no readable remote, a directory the guard cannot follow (`cd "$d"`, `popd` with no matching `pushd`, a runner option it does not model), a `gh api` write to any endpoint other than `repos/<owner>/<repo>/…` or `orgs/<org>/…` (GraphQL, `user/…`), and a command too large or too deeply nested to read.

**Forks** (a repo with both `origin` and `upstream` remotes) are allowed when every remote the guard can parse belongs to an allowed owner, each judged against its own host. When a parsed remote is unowned, the write blocks and asks for an explicit `-R`. It offers `-R` (or, for `gh repo edit`, `archive`, `unarchive`, `delete` and `create`, the repository argument) only for an owned remote, and names that remote in full only when every write in the command creates something (except `gh release create` and `gh label create --force`, and a `gh repo create` that blocks, which always gets `<repo>`): a merge, a delete or any other change gets the remote's owner and `<repo>` (`-R cameronsjo/<repo>` for a fork `cameronsjo/thing`). An unowned upstream is left for the user to write to themselves.

**Loops** get no rule of their own. Each gh write in a loop body is judged as a single command: a literal unowned `-R` blocks, a write without `-R` is judged on the repo its directory resolves to, and a `-R "$r"` is unread and allowed.

### The `configure` subcommand under Claude Code

Under Claude Code (detected via `CLAUDECODE=1`), the `configure` subcommand is hidden from `--help` and refuses to run interactively — it edits `settings.json` and could silently disable guardrails. `configure --list` remains available. Run `configure` from a real terminal to change hook state.

## Auditing installed plugins

`doctor` checks the installed plugins for problems, including:

- **Shell-expansion bugs** (exit 2): single-quoted `'${CLAUDE_PLUGIN_ROOT}'` in a `hooks.json` won't expand in `/bin/sh` — the harness reports a silent non-blocking failure and nothing surfaces to the user.
- **Subcommand skew** (exit 1): a `hooks.json` hook references a subcommand this binary doesn't have — typically a plugin built for a newer version of cadence-hooks.
- **Rules drift** (exit 1): the deployed `<config dir>/rules/cadence/cadence-rules.md` differs from the pinned `cadence` plugin's `rules/cadence-rules.md`. The fix names both paths so you can `diff` them first. Removing the `managed by cadence` line from the deployed copy marks it as yours and silences the check.
- **Inert permission rows** (warning): a `Bash(...)` row in `permissions.deny` or `permissions.ask` (user `settings.json` and `settings.local.json`, and the current project's `.claude/` pair) that can never match. Two classes measured on Claude Code 2.1.273: a `*` before a trailing `:*` (`Bash(rm /var/log/*:*)`) is not a glob (a `*` in the space-wildcard form, `Bash(git * main)`, is); and a row starting with a redirect (`Bash(> path)`) never fires, because redirect targets are checked against `Edit` rules. The fix is to spell the literal forms or move a redirect to an `Edit(...)` row. `allow` rows are not reported. The lint only reads.

  Two further behaviors were measured in a live interactive session on Claude Code 2.1.285 (2026-09-30, [#578](https://github.com/cameronsjo/cadence-hooks/issues/578#issuecomment-5914117655)), and the lint does not check either:

  - **Deny rows fire on compound commands.** With the `/var/log` deny row in place, `cd /tmp && rm /var/log` and `cd /tmp; rm /var/log` are refused by the permission system exactly as the bare `rm /var/log` is.
  - **The `:*` form does not cover subpaths.** `:*` matches the prefix followed by a space or the end of the command, so a row covers the named directory itself and nothing below it: `rm /var/log/some-file` ran under the same row, and `Bash(rm -rf ~/Projects/:*)` does not deny `rm -rf ~/Projects/some-repo`. A row meant as a subtree floor needs a glob form the matcher honors, verified the same way against a harmless target.

By default the scan is driven by `~/.claude/plugins/installed_plugins.json`, so only **active** installs are checked (the cache keeps stale plugin versions around — scanning those would report skew in code that no longer runs). With `--root`, the given tree is walked recursively, so both flat layouts (`<root>/<plugin>/hooks/hooks.json`) and the real cache layout (`<root>/<marketplace>/<plugin>/<sha>/hooks/hooks.json`) work.

```bash
# Scan active installs from ~/.claude/plugins/installed_plugins.json
cadence-hooks doctor

# Audit a specific tree (handy in CI before publishing a plugin)
cadence-hooks doctor --root ./plugins

# Preflight mode for SessionStart hooks — blockers only, non-zero only on errors
cadence-hooks doctor --quiet
```

**Exit codes:**

| Code | Meaning |
|------|---------|
| 0 | Clean — no findings |
| 1 | Warnings only — subcommand skew (version mismatch between plugin and binary) |
| 2 | Errors — shell-expansion bugs that will silently break hooks at runtime, or configuration/internal errors (`$HOME` unset, nonexistent `--root`) |

**Sample output (skew warning):**

```text
warning [cadence@workbench] ~/.claude/plugins/cache/workbench/cadence/174e3eb0def9/hooks/hooks.json:12: subcommand 'cadence future-hook' is not present in this binary (v0.11.0)
  command: "${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" cadence future-hook
  fix: brew upgrade cadence-hooks (or downgrade the plugin)

cadence-hooks doctor: 0 error(s), 1 warning(s)
```

**`--quiet` mode** is the SessionStart preflight shape. It reports only **blockers**: findings that mean a wired hook is not running. Those are shell-expansion errors, a wiring that names a subcommand or namespace this binary does not have (in a plugin `hooks.json`, in `settings.json`, or in a plugin removed upstream), a `group` entry the binary cannot parse or run, a hook whose CLI dependency is not on `PATH`, a plugin that ships hooks but has no `enabledPlugins` entry, and a pinned plugin cache dir that is missing or empty. A plugin set to `false` in `enabledPlugins` never blocks. Everything else — hook latency, stale telemetry, orphaned cache dirs, identity — waits for a full `cadence-hooks doctor` run, which `cadence:outro` makes at session end.

- **No blockers:** no output, exit 0.
- **Blockers:** one fixed `<cadence-system-message>` envelope on stdout, with counts only (`N error(s) and M inert hook wiring(s)`) and the upgrade hint when a subcommand is missing. It prints at most once a day per distinct blocker set. Exit 2 when any blocker is an error, else 0 (so a `set -euo pipefail` script won't abort on inert wiring alone).
- **Configuration errors** (`$HOME` unset, no manifest and no plugin cache): the same envelope as one error on stdout, the detail on stderr, exit 2.
- **Enforcement really off:** the `CADENCE_BYPASS=1` banner and the `Disabled via CADENCE_DISABLE` line ([What a disable request resolves to](#what-a-disable-request-resolves-to)) go to stdout ahead of everything above and do not affect the exit code.

Everything the session must see goes to **stdout**, because the documented wiring below discards stderr. The envelope never carries plugin-supplied text: finding specifics stay in the full report.

```bash
# In a SessionStart hook — surface blockers without failing the hook
# stdout at exit 0 becomes session context; stderr does not reach the model.
if msg=$(cadence-hooks doctor --quiet 2>/dev/null); [ -n "$msg" ]; then
  printf '%s\n' "$msg"
fi
```

## Snoozing warn-main-branch

`warn-main-branch` fires once per session — but during quick wrap-up edits on a repo that's intentionally on `main`, even one nudge per session is noise. Silence it for a time-bound window per-repo:

```bash
# Default: 30 minutes
cadence-hooks guardrails dismiss-main-branch-warn

# Explicit duration: 2h, 1d, 45s, etc. Capped at 24h.
cadence-hooks guardrails dismiss-main-branch-warn --for 2h

# Longer dismissals must say why (recorded in the bypass log):
cadence-hooks guardrails dismiss-main-branch-warn --for 4h --reason "wrap-up edits on dotfiles"
```

The snooze marker lives at `<repo>/.git/cadence-hooks/main-branch-snoozed-until`, so it's per-repo and ignored by default (`.git/` is never committed). The hook's own warn output also points at the command, so it's discoverable when the warning fires.

`--reason` is **required for a dismissal longer than 1h** and nudged (but optional) at or under it. The reason, the arming session, and the expiry are written to a provenance sidecar next to the marker and recorded in the bypass log (see [Bypass provenance](#bypass-provenance) below).

For a repo where `main` is the working branch by design, set `CADENCE_ALLOW_MAIN=true` in `.claude/settings.json` to silence the warning permanently instead.

## Snoozing enforce-worktree

`enforce-worktree` hard-blocks mutations in a primary checkout of a branch-mode repo — but only the **session's own** checkout. A file write (`Edit`/`Write`/`MultiEdit`) into a *different* repo than the session's cwd is a foreign artifact-drop (a note into an Obsidian vault, a field report into `~/Documents`, a file in a sibling repo) and is out of scope — allowed (#238). The `git commit` arm is not so scoped: committing into a foreign primary still blocks (#224), so you can drop a file into another repo but not persist it to that repo's `main` without an escape hatch. A relative path in an MCP call is skipped too, because it belongs to the server's own store, unless the server's name marks it as a local file server: it contains `filesystem` or `desktopcommander` (any case, with or without `-` or `_`), or has `fs` as a whole word. A local file server with another name is not checked when it is sent a relative path. For the legitimate one-off in your own checkout — committing an approved plan doc on the default branch, a hotfix the user explicitly wants in the primary tree — snooze it per-repo:

```bash
# Default: 30 minutes
cadence-hooks guardrails dismiss-enforce-worktree

# Explicit duration: 2h, 1d, 45s, etc. Capped at 24h.
cadence-hooks guardrails dismiss-enforce-worktree --for 2h

# Longer dismissals must say why (recorded in the repo-visible bypass log):
cadence-hooks guardrails dismiss-enforce-worktree --for 4h --reason "committing approved plan doc on main"
```

The marker lives at `<repo>/.git/cadence-hooks/enforce-worktree-snoozed-until` — independent of the `warn-main-branch` snooze, so unblocking the guard doesn't also silence the nudge. For a repo where `main` is the working branch by design, `CADENCE_ALLOW_MAIN=true` exempts it permanently; `CADENCE_NO_ENFORCE_WORKTREE=1` (user-global) disables the guard everywhere. The guard reads `CADENCE_ALLOW_MAIN` from the *target* repo's own tracked settings directly (`settings.local.json` overriding `settings.json`), so it applies even when the mutation crosses in from another session's repo.

**`CADENCE_ALLOW_MAIN` in process env is session-wide.** Claude Code exports a repo's `.claude/settings.json` `env` block into the whole session, so a session rooted in a main-by-design repo that declares the flag carries it into every Bash call, and `enforce-worktree` exempts **every** repo that session edits — including branch-mode repos checked out beneath it or reached by absolute path — not just the repo that declared it (#1242). The target-repo read above only ever adds exemptions; it never narrows a process-env one. For anything narrower, declare the flag per repo: put it in each main-by-design repo's own `.claude/settings.json` (or `settings.local.json`) and start sessions that edit branch-mode repos from those repos, not from the main-by-design root, so the flag reaches only the targets that declare it. For a one-off edit on a branch-mode repo's primary checkout, use the time-boxed `dismiss-enforce-worktree` snooze instead.

This dismissal is **repo-scoped** — on a shared checkout it lowers the guard for every session, not just yours — so `--reason` is **required over 1h** (nudged at or under). The reason, arming session, and expiry land in a provenance sidecar (`enforce-worktree-snoozed-meta.json`, next to the marker) and in the bypass log below.

A confirmed retry of a blocked edit or commit writes this same snooze for 30 minutes, with the reason `confirmed retry of a blocked action (confirm tier)`; see [Confirming a blocked action](#confirming-a-blocked-action-the-confirm-tier).

## Confirming a blocked action (the confirm tier)

Three guards ask "are you sure?" instead of stopping the session: `enforce-worktree` (its primary-checkout block), `guard-op-vault-scan`, and `guard-container-rm` (a `docker rm` or `docker container rm`). The first attempt blocks with the guard's reason and a line beginning `Are you sure?`. If the action is what the operator asked for, the model runs the same action again: that second attempt passes, once, and writes a `used` row with `kind: "confirmed"` to the bypass log. Nothing to configure; it works from a phone, where a settings edit or a terminal command does not.

The pass counts only for:

- the same session (`session_id`) and the same agent (`agent_id`; a subagent shares its parent's session id, so its pass stays its own);
- the same action. For an `enforce-worktree` Edit or Write that is the judged repo plus the edited file. For an `enforce-worktree` Bash commit, `guard-op-vault-scan` and `guard-container-rm` it is the whole command, every segment, with only runs of spaces and tabs collapsed (beside the judged repo for `enforce-worktree`): the retry must be the same command, and the block's `Are you sure?` line says so. Any other difference (another pipe or commit message, an earlier `export` or `cd`, a link made in the command, an `op signin`, another `--account`, `--session` or `--vault`, an exported `GH_REPO`, another `--context` or `DOCKER_HOST`) is a new first attempt, so no way of choosing the identity, the repo or the checkout has to be recognized;
- ten minutes from the blocked attempt.

The hook sees one command at a time, so an identity set by an earlier, separate command in the session (an exported variable, a prior sign-in) is not part of the key. Neither is an identity carried by a token in the environment. No repository is part of the `guard-container-rm` key either: a container is not in a repository, so the same command from another directory pairs, as for `guard-op-vault-scan`. That guard reads command text only, so a removal inside a script file, a request to the Docker API over its socket, or a command sent to another host (`ssh host 'docker rm …'`, which it allows) is not seen.

For `enforce-worktree`, the confirmed retry also arms the same 30-minute snooze `dismiss-enforce-worktree --for 30m` writes, with the reason `confirmed retry of a blocked action (confirm tier)`, so the edits that follow ride it as after a dismiss. Like a dismiss, that snooze covers every session in the checkout, and the block's `Are you sure?` line says so. The confirm is per command; the snooze it arms is per repository.

One confirmation writes one `confirmed` row, even when the hook runs in two processes for the passing tool call; a claim file `confirm-<sha256>.row-<call digest>` beside the marker picks the process that records it, and the next blocked attempt removes it. The row records that the confirm-tier guard let the action through, not that the tool call ran: each hook decides on its own, so another hook can still block the same call, and the confirmation is spent either way. For `enforce-worktree` the 30-minute snooze is already armed by then, so the checkout stays unblocked for that window even though the call itself was blocked.

A block that cannot be confirmed says so (`A second attempt will be blocked too: …`) and never passes: a Bash command that commits in more than one primary checkout, or to a target the guard could not read (a variable, a loop, `git submodule foreach`, a `cd` it cannot follow) — commit with a literal path, one checkout per command — a payload with no session id or no usable tool-call id, a marker directory that fell back to the shared temp base, or a marker that could not be written. A confirmation marker is `confirm-<sha256>` in the private per-user marker directory (`CADENCE_MARKER_DIR` moves it, as for the other markers).

To score the tier against everyday commands (cadence-ecosystem ADR-0046 rule 4), build a base binary from a worktree of `origin/main` and run `python3 -I scripts/confirm-tier-compare.py <base-binary> target/debug/cadence-hooks`; the script's docstring has the full steps. It works in a fresh temp directory with a neutral name and removes it at the end (it refuses a temp root under `/tmp`, which enforce-worktree exempts, so on Linux set `TMPDIR` to another directory first); setup runs `git` with hooks and signing off, no global or system config, and a throwaway identity, and the hooks run with HOME, TMPDIR, markers and metrics inside that directory. It needs no network, and exits 0 only when no first attempt changes verdict and every second-attempt change is a block on base that head allows, on a row base also blocked first time, for one of the confirm-tier guards. `guard-container-rm` does not exist on a base binary older than it, so the script scores it against an allow-everywhere baseline: its first attempts may block only on the commands in `scripts/testdata/container-rm-expected-blocks.txt`, each must block, and each must pass on the second attempt. It exits 1 on any other move, or with `NOT EVIDENCE` when the run held no block or no confirmed pass.

A command that would print a secret value never joins this tier (cameronsjo/cadence-hooks#1662): once a value reaches the context it has to be rotated, and a rotation cannot be undone. See [Secret values in command output](#secret-values-in-command-output).

Every other blocking guard keeps blocking. The ones whose escape needs a keyboard (`git-safety`, `prevent-secret-writes`, `prevent-secret-push`, `guard-sops-decrypt`, `guard-runbook-scrub`, `guard-gh-dangerous`'s repo delete, `guard-gh-write`'s URL-argument block) end with a line telling the model to stop and tell the operator in chat what was blocked, why, and what they can approve.

## Secret values in command output

`guard-secret-dump` judges a command that reads a bare secret value (`op read`, `op item get --reveal`, `security find-*-password -w`, `kubectl get secret -o jsonpath`, `vault … -field`, `pass show` and the other rows in `openspec/specs/secret-reads/spec.md`) by where the value goes, as cadence-ecosystem ADR-0046 rule 2 asks for a secret entering the context:

- **To the context: block.** The value is the command's own output:
  - the producer ends its pipeline with no redirect to a real file (`>&2`, `/dev/stdout` and `/dev/tty` still print);
  - every later stage of its pipeline is a pass-through command that copies stdin to stdout (`cat`, `tee`, `head`, `tail`, `base64`, `xxd`, `od`, `jq`, `yq`, `gojq`, `jaq`, `tr`, `sed`, `cut`), so `kubectl … jsonpath … | base64 -d` and `op read … | tee .env` print. A row stops counting when it reads a file operand (`jq . other.json`, `cat /dev/null`), or writes elsewhere (`base64 -o`/`-i`, `sed -i`, `yq -i`/`--inplace`, `xxd - out`). A selection still prints: `sed -n 1p`, `sed -n 's/^password: //p'` and `tail -n +2` keep the value, since a multi-line value (a key, a `pass` entry's later lines) is printed by them. A later `tee /dev/tty` prints whatever follows it;
  - **the taint rule:** a `jq`, `gojq`, `jaq` or `yq` stage keeps the value whatever its filter says. The guard reads no filter to call a stage safe, with one exception: a bare `jq .` after the two cloud reads the redactor is proven to mask keeps their ask (below). So `… --query SecretString --output text | jq -r .password`, `kubectl get secrets -o json | jq '.items[] | select(…)'` and `kubectl … -o jsonpath='{.data}' | jq 'map_values(@base64d)'` block, and so do filters that select no value (`| jq keys`, `| jq -r .ARN`, `kubectl get secret s -o json | jq '.metadata.name'`). Pick the field at the producer instead (`--query ARN`, a kubectl selector);
  - a pass-through command is fed the value by a here-string, a `<(…)` operand or a heredoc body (`cat <<< "$(op read …)"`);
  - the value is a substitution in an argument word of `echo`, `printf` or zsh `print` (not `printf -v` or `print -v`, a redirect word or its target, or a process-substitution word), or the first word of the command is exactly one substitution (the shell reports the value as an unknown command);
  - a `sh -c`/`eval` script prints it to that output.

  `op inject` with no output file and a producer behind the `perl -e 'alarm N; exec @ARGV'` timeout runner count here too, and only here: piped into a consumer they keep the silence they had before. The block names consumer forms (a pipe into the program that needs it, the clipboard, `op run`), says which of those still prompt, and is never confirm-tier.
- **To a consumer: ask, as before.** A pipe into a program outside the pass-through table, a substitution used as an argument (including of a command named by a variable, `$HOME/bin/tool --token "$(…)"`), an assignment, `printf -v` or an inline environment prefix, a here-string or heredoc fed to such a program, a process substitution, a clipboard flag (`pass -c`, `gopass show -c`, `lpass show -c`). The guard cannot prove the consumer keeps the value quiet, so it asks; it does not block.
- **Structured output blocks unless the redactor is proven to mask it.** A form keeps main's verdict only where a test in the guard feeds representative output through `redact-secret-output` and shows the value masked; a form with no such test blocks.
  - Masked, so ask as before: `az account get-access-token` in json, jsonc or yaml and `aws secretsmanager get-secret-value` in json, yaml or yaml-stream, as long as every later stage keeps the key names (`cat`, `tee`, `head`/`tail` without `-c`, `jq .` with only `-c`, `-r`, `-S`, `-M`, `-C`, `--tab`, `--indent N`, `--arg` or `--argjson`; a test shows the redactor masks the re-indented, `-c`, `-C`, `--tab`, `-S` and `--indent 4` output, and `jq --stream .` blocks).
  - Unmasked, so block: text, table and tsv output (also when an `AWS_DEFAULT_OUTPUT=` or `AZURE_CORE_OUTPUT=` prefix selects it), any `jq` filter other than `.`, `aws ssm get-parameter --with-decryption`, `az keyvault secret show` and `op item get --reveal`.
  - A table of value fields per subcommand (`SecretString`/`SecretBinary`, a parameter's `Value`, `accessToken`, a Key Vault secret's `value`) reads `--query`: a query naming one, `@` or the whole parent (`Parameter`) blocks; any other query (`id`, `Name`, `VersionId`, `expiresOn`) and `-o none` keep main's verdict.
  - `kubectl get secret(s) -o json|yaml` printed, alone or through `jq`, `yq` or a pass-through, blocks: the redactor leaves ordinary key names (`config.json`, `DATABASE_URL`) unmasked, and base64 is not masking. No filter keeps main's verdict, a name listing included (the taint rule). To list names or metadata, use kubectl's own selectors: `-o name`, or a jsonpath, custom-columns or go-template that names only metadata, `type`, `kind` or counts (`-o jsonpath='{.items[*].metadata.name}'`). `kubectl describe secret` shows key names and sizes, not values, and keeps main's verdict. A selector that names whole `.metadata` or `.metadata.annotations` blocks: client-side `kubectl apply` stores the applied manifest, data included, in the `last-applied-configuration` annotation. The block message for kubectl names the selector forms. For a block, the resource type is the first word after `get` that is not an option or an option's value, read only while every option before it is one the guard knows (`-n`, `-l`, `--context`, `-o` and the like, or a `--name=value` word), so `kubectl get pods -n secrets -o yaml` and `kubectl get deploy secret -o json` are not Secret reads. Any other option before the type might be a flag (`-w`) or take the next word (`--as admin`, `-L app`), so the guard follows both readings and treats the command as a Secret read when either one's type names a Secret. The ask follows main's rule throughout (any word naming `secret`/`secrets`), so no command main asked about passes, and a namespace named `secrets` after an unknown option (`kubectl get --show-labels pods -n secrets -o yaml`) does not block.
  - A kubectl jsonpath, template or custom-columns selector blocks when it names `data` or `stringData` as a word, the annotations or the whole metadata, uses recursive descent (`{..password}`), or prints a whole object (`{@}`, `{.}`, `{{.}}`, `{.items[0]}`). It keeps main's verdict when it names only metadata leaves, `type` or `kind`.
  - A query that selects a value's parent whole (`Parameter`, `Parameters[0]`, `Parameter.*`, `*`) blocks.
  - A help or version call on any producer (`-h`, `--help`, `help`, `version`, `--version` with no value) keeps main's verdict.
  - The guard reads the command only, so a CLI configured with another default output format is outside it.
- **Contained: silent.** The pipeline's last stage is a hash (`shasum` family) or stdout goes to a real file.

The limit: the guard reads one command's text. A consumer outside the pass-through table that prints what it receives, a later command that prints a variable (`X=$(op read …); echo $X`), a remote command (`ssh h "echo $(op read …)"`), a print inside a script file, and a script inside a `{ … }` or `( … )` group (whose redirect is not visible per segment) keep the ask or pass. So do a redirect glued to the word before it (`op read …>token.txt`), a closed stdout (`>&-`), a stdout sent after a stderr already in a file (`2>/dev/null >&2`) or to a file named by `>&out.txt`, which the guard does not read exactly. A pass-through stage that masks the value (`sed 's/.*/X/'`, `tr -c '\n' '*'`, `head -c 0`) still blocks: the table reads the command, not the transform, so such a check should end in `shasum` instead.

A person who truly needs to see a value through Claude has the existing switches only: `CADENCE_DISABLE=guard-secret-dump` (the guard is not protected) or `CADENCE_BYPASS=1` in the hook's environment. There is no dedicated escape variable.

To score a change to these verdicts against everyday commands (ADR-0046 rule 4), build a base binary from `origin/main` and run `python3 -I scripts/secret-dump-compare.py <base-binary> target/debug/cadence-hooks`. It runs the everyday commands in `scripts/testdata/confirm-tier-commands.txt` and the classed shapes in `scripts/testdata/secret-value-commands.txt` through the four secret hooks. The corpus classes each row `P` (printed), `C` (consumer), `Q` (nothing printed) or `L` (a stated limit: a later or remote command prints it). The script exits 0 only when every move is to BLOCK by `guard-secret-dump`, from ASK or ALLOW on a `P` row or from ASK on an everyday row an `A` line accepts (`A <command> ## <reason>`), when every `P` row blocks, and when every `A` line names a row that moved. Any other move fails the run. `--extra FILE` adds commands (from session history, say) that may not move at all, listed by shape only: every word but bare flags and tool names becomes `X`, a short flag keeps only its letter (`-pHunter2` prints as `-pX`), and a failing hook's output is not shown for such a row.

What the comparison does not prove: an ALLOW or ASK to BLOCK move on any row classed `P` passes without a reason line, so a `P` label is a reviewer's claim that the row prints a value; and it only sees the rows in its corpus, so a false block on a shape nobody added passes. Known limits of the guard itself: a producer inside a reserved-word body (`if …; then op read …; fi`, `for … do …`) passes; `op read … 1>&2 | sha256sum` passes; a quoted `>` in an argument and a redirect before the command word keep the ask; two heredocs in one script keep the ask; `op --account a inject` passes (the subcommand is read after an option value); a command-position substitution whose stdout is redirected keeps the ask; `ssh host 'op read …'` and `docker exec c op read …` pass; a local script named like a tool (`./pass show`) is judged as the tool; other perl runner spellings and wrappers outside the peel list are not read; and `op inject -o -` passes.

## Metrics ledgers and archives

Every metrics file lives under the metrics directory (`CADENCE_METRICS_DIR`, else `<config_dir>/cadence/metrics`, or the legacy `<config_dir>/metrics` while only it exists):

| Path | What it holds |
|---|---|
| `<ledger>.jsonl` | The live ledger hooks append to. Nothing rewrites it. |
| `<ledger>.<YYYYMMDDTHHMMSSZ>-<NNN>.jsonl` | A rotated segment: the live file moved aside at the 16 MiB cap (`CADENCE_METRICS_MAX_BYTES`). |
| `<ledger>.testrows.jsonl` | Rows whose `sessionId` is present but not a UUID, which is what a payload piped in by hand usually carries. Writers put them here instead of `<ledger>.jsonl`. |
| `archive/<ledger>.<YYYY-MM>.jsonl.gz` | Segments past retention, by the month of the segment stamp. One gzip member per archived segment; `zcat` reads it whole. |
| `archive/denials.testrows.jsonl.gz` | `denials` rows moved by `metrics rotate --quarantine-test-rows`: every row whose `sessionId` is not a UUID, including a null or absent one. They stay readable with `metrics cat denials --include-test-rows`. |
| `rollups/denials-daily.jsonl` | Per-day `denials` counts by hook, repo and decision, one row per (day, hook, repo, decision, segment), written before the segment is archived. Each row also names the moved byte range (`movedSha256`, `movedLen`: the hash and length of the segment's first bytes it covers), so a retry or a second move of the same segment rolls up only the rows past that range. |
| `state/rotate.lock`, `state/rotate-manifest.json` | The run lock, and the record of a move in flight; a leftover manifest is finished or rolled back by the next run. |
| `state/rotate.last-success`, `state/rotate.day` | The UTC time of the last complete run (`doctor` warns past 3 days), and the date of the last SessionStart attempt. |
| `state/orphan-sizes.json` | The sizes of old plugin versions, remembered by `doctor` so it does not add them up on every run. Safe to delete: the next `doctor` measures them again. |
| `state/quarantine-<YYYY-MM-DD>.json` | Host, per-file row counts and source sha256 of a quarantine run. Written on every real run, even one that moved nothing; its presence lets `denials` segments be archived. |

**Rows with a non-UUID session id go to a side file.** Every writer that records a `sessionId` checks it: a value that is present but not a UUID sends the row to `<ledger>.testrows.jsonl`, so a hand-run probe does not skew the counts taken from the live ledger. A row with a null or absent `sessionId` stays in the live ledger, and `failopen.jsonl` keeps every row. The side file rotates at the same cap and is archived after 180 days like any other ledger, under the name `<ledger>.testrows`. A harness whose real session ids are not UUIDs has its rows there too: read them with `metrics cat <ledger> --include-test-rows`. Such a session still finds its own earlier commits there. The counts in `doctor` and the bypass summary leave side-file rows out, so with such a harness `doctor` and `warn-stale` can report a stream as stopped. For `warn-stale`, a write to a side file still shows that hooks are running.

`cadence-hooks metrics rotate` moves segments into the archive by age; it never drops a row:

| Ledger | Archived after |
|---|---|
| `denials` | 90 days (rolled up into `rollups/denials-daily.jsonl` first) |
| `commits`, `sessions`, `plan-links` | 180 days; never dropped by any future policy |
| every other ledger, including ones not listed | 180 days |

Age is measured from the segment's stamp, the time it was rotated aside, so its rows are at least that old.

**Run `cadence-hooks metrics rotate --quarantine-test-rows` once on each machine.** Until a `state/quarantine-*.json` record exists, `metrics rotate` (by hand or at SessionStart) archives no `denials` segment: it counts them as waiting and writes no `rotate.last-success`. A hand run prints one line naming `--quarantine-test-rows`; the SessionStart run prints nothing, and `doctor` names the quarantine in its fix once the last success is 3 days old or missing. This keeps test rows out of the monthly archives and the rollup, which the quarantine cannot reach. Every other ledger archives as usual. The quarantine writes its record on every real run, even one that moved nothing, so a machine with no test rows opens the gate on its first run. `--dry-run` shows the counts first and writes no record.

A segment changed within the last minute keeps a last row that has no newline yet, since its writer may still be finishing it; an older segment's torn or newline-less last row is archived with the rest, closed with a newline. If its writer finishes that row after the move read the segment, the finishing bytes stay in the segment as a fragment of their own and are archived on a later run. Rows appended to a segment by path before the move re-reads it stay after the rows it keeps. A writer that still holds the file open after that re-read loses what it writes next, because it writes to the replaced file; in practice only the quarantine's freshly moved live file is exposed, within its 1-second grace wait, since archived segments are months old. A test row that arrives in such a late append is not quarantined by that run and can later reach a monthly archive; nothing is lost, and running `--quarantine-test-rows` again before that moves it. A test row is a `denials` row whose `sessionId` is not a UUID; a null or absent `sessionId` counts. A real denial whose hook payload carried no session id would match too. Quarantined rows are not deleted: `metrics cat denials --include-test-rows` prints them, and the record lists each file's counts and source sha256.

The first SessionStart of each UTC day runs it through `metrics log-session-start`. That run stops between segments once 2 seconds have passed, and it skips any segment larger than twice the rotation cap (32 MiB at the default 16 MiB cap, so an ordinary segment passes and only a ledger that outgrew the cap before rotation existed waits); both leave the rest for a later run, and neither writes `state/rotate.last-success`. The day marker `state/rotate.day` is written before the run starts, so a run that fails or is skipped (another run holds the lock) is not retried until the next UTC day; `state/rotate.last-success` records only complete runs, and `doctor` warns once it is 3 days old. Run `cadence-hooks metrics rotate` by hand to finish a backlog or archive a big segment.

The same run removes leftover per-session state once untouched for 7 days, mostly from sessions that never reached SessionEnd: `state/subagents/<session>/` (subagent Start markers), `state/bypass/<session>/` (bypass claims), `state/commits/<session>/` (the per-session commit counter, cameronsjo/cadence-hooks#1599, and the billed message ids and transcript offset that an ended session keeps in case it resumes, cameronsjo/cadence-hooks#1786) and `state/outcomes/<session>/` (guard fires waiting for the next call). It also removes `state/failopen-version-mismatch-<16 hex>` markers last written more than 7 days ago: the `version_mismatch` writer keeps one per (binary version, namespace, subcommand) pair to hold that pair to one `failopen.jsonl` row a day, and never deletes one itself, so they pile up with every upgrade. A marker for a pair that still fires is rewritten each day it fires, so it stays. Only regular files with that exact name shape are removed, never a symlink or a directory.

A row that cannot be appended to its ledger is lost, and the hook goes on as if it had been. The writer records that as a `ledger_write_failed` row in `failopen.jsonl` naming the ledger, once per ledger per UTC day, and `doctor` warns about it for 7 days. The usual causes are a ledger that is a symlink or a directory, and one you cannot write. If `failopen.jsonl` or the whole directory cannot be written, no hook can record it, so `doctor` checks for that itself. A full disk is not detected.

An archive that no longer decodes to the end (a truncated or damaged gzip member) is never appended to: the move fails with a `metrics_rotate_failed` row in `failopen.jsonl` naming it, that archive's segments stay, the archive is left as it is, and the rest of the run goes on with other archives (it writes no `rotate.last-success`). To recover, save its intact rows and rerun:

```bash
cd '<metrics_dir>/archive' &&
  [ ! -e './<name>.damaged' ] && [ ! -L './<name>.damaged' ] &&
  mv './<name>' './<name>.damaged' &&
  (umask 077; gzip -dc './<name>.damaged' 2>/dev/null | perl -ne 'print if /\n\z/' | gzip > './<name>')
cadence-hooks metrics rotate
```

The commands stop, without moving anything, when `<name>.damaged` already exists, so a second run never replaces the first copy and the rows still undecoded in it. Remove or rename an older `.damaged` file deliberately before you run them again. When the archive's name or directory holds invisible or control characters, the message gives no commands, because a displayed command would name a different file: list the directory with `ls -b` and rename the file to a plain name by hand first.

`gzip -dc` writes every member it decoded before the damage. It can also write part of the damaged member, which ends mid-row, so the `perl` step keeps only complete lines. Keep `<name>.damaged` until `metrics cat` shows the rows you expect. The error text and `metrics cat`'s stderr line carry the same commands with the real path. `metrics cat` prints a stderr line for a damaged archive, skips its remaining rows, prints every other row, and exits 1. Every other read error names the file or directory and exits 1; an unreadable `archive/` is an error, never an empty history. `metrics rotate` and `--quarantine-test-rows` run only on Unix; elsewhere they exit 1 without changing anything, and the SessionStart run does nothing (cap rotation is Unix-only too, so there are no segments there).

Read a ledger's whole history, archives included, with `cadence-hooks metrics cat <ledger>`; `--since 2026-10-01` limits it to rows whose `ts` is at or after that instant, and `--include-test-rows` prints the ledger's test rows first (its `<ledger>.testrows` files, and for `denials` the quarantined rows). `cat` holds `state/rotate.lock` shared while it reads, so it waits for an archive move in progress, and a rotate that starts meanwhile skips; no row prints twice or goes missing because of `rotate`. When it cannot open or create the lock file (no write permission, a read-only filesystem), it prints a stderr note and reads unlocked.

## Bypass provenance

Every guard bypass — a `dismiss-*` snooze being **armed**, and an operation later **riding through** an active dismissal or env switch — is recorded to `<metrics_dir>/bypasses.jsonl`, one JSON line per event. `CADENCE_ALLOW_MAIN` stays set for the whole session, so its `used` row (and `CADENCE_NO_ENFORCE_WORKTREE`'s) is written once per session, guard, mechanism, working-directory repo, and agent; every other env switch and every dismissal use is still a row. This answers *who / why / how long / which guard* for the times a guardrail was stepped outside of, which the denial log (`denials.jsonl`) can't see because a bypass is an allow.

Each line carries `event` (`armed` | `used`), the `hook` (guard) and `mechanism` (`dismiss-enforce-worktree`, `CADENCE_ALLOW_MAIN`, `confirm-retry`, …), the `kind` (`dismissal` | `env_switch` | `confirmed`), the `sessionId`, the repo **basename**, the user-authored `reason`, and the expiry. Following the denial log's **privacy-by-construction** contract, it never records a command, file path, or edited content — only which guard was bypassed, how, and why.

Writes are fully fail-open (ADR-0001): an unwritable metrics dir degrades to a no-op and never perturbs the operation or its exit code. The log lives under the metrics directory (`CADENCE_METRICS_DIR`, else `<config_dir>/metrics`).

## Rule names in the denial log

Each `denials.jsonl` row has a `rule` field that says which rule of the hook produced its `decision`. The name is a fixed string in the hook's source, never taken from the command, and is unique within the hook, so read it together with `hook`. A hook that names no rules yet writes null; `git-safety` and `warn-overshare` name theirs. Rows older than the field do not have it.

| Hook | Decision | Rules |
|---|---|---|
| `git-safety` | `deny` | `force-push-protected`, `mirror-push`, `delete-protected-remote`, `delete-protected-local`, `repoint-protected`, `rewrite-history`, `reset-hard`, `checkout-all`, `restore-all`, `clean-force`, `reflog-expire`, `gc-prune-now` |
| `git-safety` | `nudge` | `force-push`, `restore-paths`, `checkout-paths`, `forced-switch`, `reset`, `rebase`, `amend`, `stash-drop`, `branch-delete`, `remote-remove`, `update-ref-stdin`, `update-ref-delete`, `git-in-script` |
| `warn-overshare` | `nudge` | `push`, `post`, `commit-naming-push`, `field-report` |

A row has one rule. When a command trips several, a block's rule wins over a nudge's, and otherwise the first one the hook found is recorded. `commit-naming-push` is a commit whose command text contains `push`, so its message may only mention one. `git-in-script` is a finding that rests only on the text of a script file the command runs. Treat the names as a contract: renaming one splits its counts.

Count them with:

```bash
cadence-hooks metrics cat denials | jq -r '[.hook, .decision, .rule // "-"] | @tsv' | sort | uniq -c | sort -rn
```

## What followed a guard

Each deny, ask or nudge on a tool call gets one `guard-outcomes.jsonl` row, written when the session makes its next tool call that a cadence PreToolUse hook is wired for. A tool no such hook sees is skipped, so `retried-same` can have one in between. A hook wired twice for one call writes two denial rows and one outcome. `denialTs`, `hook`, `event`, `decision`, `rule`, `tool`, `sessionId` and `agentId` match the `denials.jsonl` row it follows. `outcome` is one of:

| `outcome` | The next call |
|---|---|
| `retried-same` | The same tool with the same command, or the same input for a tool without one |
| `changed` | The same tool with another command or input |
| `different-tool` | Another tool, named in `nextTool` |
| `none` | None within 30 minutes, or the session ended first |

`afterMs` is the time from the guard's decision to the next call, so after a nudge it includes the time the nudged call ran.

`changed` does not prove the guard was obeyed. After a nudge the call has already run, and the next one can be an unrelated step. Compare hooks with each other, not with 100%.

A call counts as the next one only if the model could have seen the guard's message, so other calls in the same assistant message are passed over, and each subagent is followed separately. If the next message sends several calls at once, the first one a hook sees decides the outcome. Nudges with no tool call behind them (session start, a prompt, stop) are not followed, nor are fires still waiting when a session is killed. A cloud session (`CLAUDE_CODE_REMOTE=true`) turns `log-session` off, so its last fires get no `none` row either. A row holds no command, path, or digest of one.

Per hook, the share of nudges followed by each outcome:

```bash
cadence-hooks metrics cat guard-outcomes | jq -rs '
  map(select(.decision == "nudge")) | group_by(.hook)[] | length as $n
  | def pct($o): 100 * (map(select(.outcome == $o)) | length) / $n | round;
  [.[0].hook, $n, pct("changed"), pct("different-tool"), pct("retried-same"), pct("none")]
  | @tsv' | (printf 'hook\tnudges\tchanged%%\tother-tool%%\tsame%%\tnone%%\n'; cat)
```
