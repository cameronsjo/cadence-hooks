//! CLI entry point for compiled Claude Code hooks.
//!
//! Dispatches to per-crate check implementations via `clap` subcommands.
//! Each hook subcommand reads JSON from stdin (the hook protocol) and exits
//! with 0 (allow), 1 (warn), or 2 (block). The CLI commands (`list`, `doctor`,
//! `configure`, `try`, `migrate-config`, `session declare`/`status`) take no
//! stdin.

use cadence_hooks_core::HookEvent;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use std::cell::Cell;
use std::process;

thread_local! {
    /// Set by [`dispatch`] around the region its `catch_unwind` covers, and read
    /// by the global panic hook below.
    ///
    /// A panic hook runs **before** unwinding begins, so the hook's
    /// `process::exit(1)` terminated the process and no `catch_unwind`
    /// downstream ever regained control — every guard in the tree was dead code
    /// (cameronsjo/cadence-hooks#349). This flag lets the hook *return* instead,
    /// handing the unwind to the waiting guard, and only where a guard is
    /// actually waiting. Unguarded panics keep the historical exit-1 path
    /// exactly.
    ///
    /// **Per thread**, because a `catch_unwind` only catches unwinds on its own
    /// thread. A guarded region can spawn workers (`core::shell`'s stdout
    /// drain), and a panic there unwinds that thread, where nothing waits: its
    /// own flag is unset, so the hook takes the fail-open exit. The `group`
    /// command runs each member check on its own thread with its own guard, so
    /// one member's panic is caught for that member alone.
    pub(crate) static PANIC_GUARDED: Cell<bool> = const { Cell::new(false) };

    /// The `(namespace, hook)` a `group` member thread is running, so the panic
    /// hook's ledger row names that member. Unset on a standalone run, where
    /// argv already names the hook.
    pub(crate) static CURRENT_HOOK: Cell<Option<(&'static str, &'static str)>> =
        const { Cell::new(None) };

    /// The `session_id` of the payload currently being judged on this thread,
    /// so a `panic` row in `failopen.jsonl` carries `sessionId` (#1755).
    pub(crate) static CURRENT_SESSION_ID: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// True when the positional subcommand path names a CLI/diagnostic command
/// that `CADENCE_BYPASS=1` must NOT short-circuit.
///
/// `first`/`second` are argv[1] and argv[2] — position, not any argv token,
/// so a hook *argument* that happens to equal `list` or `try` cannot buy an
/// exemption. The `_` on the first arm covers every sub-subcommand and flag of
/// those commands, `configure guardrails` included.
pub(crate) fn is_bypass_exempt(first: Option<&str>, second: Option<&str>) -> bool {
    matches!(
        (first, second),
        (
            Some("list" | "manifest" | "configure" | "doctor" | "try" | "migrate-config"),
            _
        )
            // Not a hook but an adapter around one: each hook it runs applies
            // the bypass itself. Stopped here it would print nothing, which
            // Antigravity can read as a denial.
            | (Some("antigravity"), _)
            | (Some("session"), Some("declare" | "status" | "plans"))
            // `metrics grade` and `metrics price` are CLI actions, not hooks.
            // Bypassed they would exit 0 having printed nothing, and a caller
            // piping them to `jq` reads the absent output as "no cold
            // restarts" or "$0" rather than "the command never ran" — the
            // exact failure their fail-closed exit codes exist to prevent.
            // `metrics rotate` and `metrics cat` likewise: cat bypassed would
            // print no rows, which reads as an empty ledger.
            | (Some("metrics"), Some("grade" | "price" | "rotate" | "cat"))
            // The one ENFORCEMENT-path hook that must survive the bypass, and
            // deliberately its own arm rather than a widened `guardrails`
            // alternation — namespace-wide exemption would run every guardrails
            // hook during a maintenance bypass. It reports CADENCE_BYPASS=1
            // (and a CADENCE_DISABLE naming a protected guard) at SessionStart,
            // so bypassing it would suppress the report of the bypass
            // (cadence-hooks#927). Kept in lockstep with
            // `bypass::BYPASS_EXEMPT_HOOKS` by the two drift guards in this
            // file's test module.
            | (Some("guardrails"), Some("enforcement-status"))
    )
}

/// Return true when running inside Claude Code. Detected via `CLAUDECODE=1`,
/// which Claude Code exports for every spawned shell. Empty/unset means no.
fn under_claude_code() -> bool {
    std::env::var("CLAUDECODE")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
}

mod antigravity;
mod bypass_report;
mod configure;
mod configure_guardrails;
mod dispatch;
mod doctor;
mod group;
mod hook_latency;
mod migrate;
mod orphan_sizes;
mod registry;
mod sigpipe;
mod try_hook;
use registry::{HOOKS, HookEntry};

/// The list of guards `CADENCE_DISABLE` may not switch off, and the resolver
/// that decides what either switch does to a named hook.
///
/// Both live in `core` rather than here since #567: library checks (today
/// `enforcement-status`) report what the switches did, and while this logic
/// lived in `main` they could only do that by keeping their own copy of the
/// parse. Four copies with no shared source of truth made
/// drift fail toward the detector reporting healthy while the binary skipped
/// the guard. See `cadence_hooks_core::bypass` for the precedence table.
use cadence_hooks_core::bypass::{self, BypassState, PROTECTED_GUARDS};

#[derive(Parser)]
#[command(
    name = "cadence-hooks",
    version,
    about = "Compiled Claude Code hooks — hook subcommands read a JSON payload on stdin"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Cadence plugin hooks (read hook JSON on stdin)
    #[command(subcommand)]
    Cadence(CadenceCommands),

    /// Git guardrails hooks (read hook JSON on stdin)
    #[command(subcommand)]
    Guardrails(GuardrailsCommands),

    /// Rules plugin hooks (read hook JSON on stdin)
    #[command(subcommand)]
    Rules(RulesCommands),

    /// Cadence Obsidian plugin hooks (read hook JSON on stdin)
    #[command(subcommand)]
    Obsidian(ObsidianCommands),

    /// Cadence metrics logging hooks (read hook JSON on stdin)
    #[command(subcommand)]
    Metrics(MetricsCommands),

    /// Multi-session coordination hooks (cadence; hooks read JSON on stdin)
    #[command(subcommand)]
    Session(SessionCommands),

    /// Run a hook against a payload and report the outcome (manual testing)
    ///
    /// The payload is the --payload file, else JSON piped to stdin, else a
    /// generated sample for the hook's event.
    Try {
        /// Hook namespace (cadence, guardrails, rules, obsidian, metrics, session
        /// — see `registry_matches_clap_dispatch` in this file for the derived
        /// source of truth)
        namespace: String,
        /// Hook name (see `cadence-hooks list`)
        subcommand: String,
        /// Read the payload from a file (wins over a payload piped to stdin)
        #[arg(long, value_name = "FILE")]
        payload: Option<std::path::PathBuf>,
        /// Echo user-supplied payloads in full (default: bounded preview)
        #[arg(long)]
        show_payload: bool,
    },

    /// Run several hook checks against one payload in one process
    ///
    /// For hooks.json wiring: one `group` entry replaces one entry per check,
    /// which saves a process launch per check on every matching tool call.
    /// Every member must be a PreToolUse, PostToolUse or SessionStart check, or one of
    /// the lifecycle loggers (metrics/log-session-start, session/end,
    /// session/backstop-record). Put the members of one event in one group.
    /// A member that takes one path option passes it as `<namespace>/<hook>=<value>`
    /// (cadence/platform-drift=<baseline.json>).
    Group {
        /// Checks to run, in order, as <namespace>/<hook> (e.g. cadence/terminology)
        #[arg(required = true, value_name = "NAMESPACE/HOOK")]
        members: Vec<String>,
    },

    /// Run hooks for Google Antigravity, translating its hook payload and answer
    ///
    /// Reads Antigravity's hook JSON on stdin, runs the named hooks as Claude
    /// Code would, and prints Antigravity's answer. Always exits 0.
    Antigravity {
        /// The event this entry is wired on. Needed for Antigravity releases
        /// that do not send `hookEventName`
        #[arg(long, value_enum, value_name = "EVENT")]
        event: Option<antigravity::Event>,
        /// Hooks to run, as <namespace>/<hook> (e.g. cadence/git-safety)
        #[arg(required = true, value_name = "NAMESPACE/HOOK")]
        members: Vec<String>,
    },

    /// List all hooks with events, descriptions, and disable status
    List,

    /// Emit the complete hook registry as a machine-readable compatibility manifest
    Manifest {
        /// Output format
        #[arg(long, value_enum, default_value_t = ManifestFormat::Json)]
        format: ManifestFormat,
    },

    /// Interactively configure which hooks to disable for this project
    Configure {
        /// Print current configuration without interactive mode
        #[arg(long)]
        list: bool,

        /// Configure a specific subject instead of the hook-disable wizard
        #[command(subcommand)]
        action: Option<ConfigureCommands>,
    },

    /// Scan installed plugin hooks.json files for shell-expansion bugs and subcommand skew
    Doctor {
        /// Scan a specific directory instead of ~/.claude/plugins/cache
        #[arg(long, value_name = "DIR")]
        root: Option<std::path::PathBuf>,
        /// One-line summary output; exit non-zero only on errors. For SessionStart preflight.
        #[arg(long)]
        quiet: bool,
        /// Emit one JSON object (findings, bypass state, telemetry health snapshot) instead of text
        #[arg(long, conflicts_with_all = ["quiet", "prune", "apply", "keep_newest", "older_than"])]
        json: bool,
        /// List orphaned plugin-cache version dirs that would be removed (dry-run; no deletion)
        #[arg(long)]
        prune: bool,
        /// With --prune, actually remove the orphaned version dirs (default is dry-run)
        #[arg(long)]
        apply: bool,
        /// With --prune, keep the N most recently orphaned dirs; with either bound, a dir is
        /// removed only if every live session started after it was orphaned
        #[arg(long, value_name = "N")]
        keep_newest: Option<usize>,
        /// With --prune, remove only dirs orphaned at least this long ago (e.g. 90m, 12h, 7d, 2w)
        #[arg(long, value_name = "AGE", value_parser = doctor::parse_age)]
        older_than: Option<u64>,
    },

    /// Convert legacy .claude/{redaction,terminology}.json into the unified .claude/cadence.json (#153)
    ///
    /// Exits 1 when a legacy file is there but cannot be read or parsed, or a
    /// rename fails; it keeps exiting 1 on re-runs until that file is fixed or
    /// removed.
    MigrateConfig,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ManifestFormat {
    Json,
}

#[derive(Subcommand)]
enum ConfigureCommands {
    /// Set the git-guardrails identity allowlist in the USER settings.json
    Guardrails {
        /// GitHub users/orgs you own (space-separated). Omit to keep the
        /// current value, or to be prompted.
        #[arg(long, num_args = 1.., value_name = "OWNER")]
        owners: Vec<String>,

        /// Other owners' repos you have write access to, as `owner/repo`.
        /// Omitting this preserves whatever is already configured.
        #[arg(long, num_args = 1.., value_name = "OWNER/REPO")]
        repos: Vec<String>,

        /// Write without prompting (scriptable). Identical values are a no-op.
        #[arg(long)]
        yes: bool,

        /// Print the current allowlist and exit — read-only, no writes
        #[arg(long)]
        show: bool,
    },
}

#[derive(Subcommand)]
enum CadenceCommands {
    /// Nudge on inclusive terminology violations
    Terminology,
    /// Guard against reading/ingesting secrets
    PreventSecretLeaks,
    /// Guard against writing/editing/deleting secrets
    PreventSecretWrites,
    /// Block a git push that would publish a secret (pre-push scan)
    PreventSecretPush,
    /// Nudge on MEMORY.md line limits
    MemoryGuard,
    /// Block dangerous git operations
    GitSafety,
    /// Nudge to review docs when creating a PR
    WarnDocsUpdate,
    /// Nudge to add a CHANGELOG.md entry when shipping code changes
    WarnChangelogEntry,
    /// Nudge to audit about-to-ship content for personal-context overshare
    WarnOvershare,
    /// Nudge to run `/polish` (cadence-forge:polish) before creating a PR
    NudgePolishBeforePr,
    /// Nudge on `gh issue close` against the HELD-issue ledger
    GuardHeldClose {
        /// Ledger file: whitespace-separated `owner/repo#N` entries
        /// (`CADENCE_DRAIN_HELD` overrides it when set)
        #[arg(long, value_name = "PATH")]
        ledger: Option<String>,
    },
    /// Block a work-identifiable term or credential token in an external post; nudge on internal harness vocabulary
    RedactExternalContent,
    /// Nudge when a shell command writes or deletes the redaction term source
    WarnTermSourceWrite,
    /// Mask secret values in Bash output before they reach the transcript
    RedactSecretOutput,
    /// Block a command that prints a bare secret value; ask before one feeds a consumer
    GuardSecretDump,
    /// Nudge when the cadence-hooks binary or Claude Code has drifted behind
    /// the plugin-shipped platform baseline (SessionStart)
    PlatformDrift {
        /// Path to the platform-baseline.json shipped by the cadence plugin
        #[arg(long, value_name = "PATH")]
        baseline: Option<String>,
    },
    /// Scan text (stdin or --file) for redaction hits at a destination
    /// audience tier. CLI action — the single engine behind the redaction
    /// skill's pre-post scan; scans the identity tier and the four shaped
    /// categories (exit 0 clean / 1 hits on stderr / 2 usage)
    RedactScan {
        /// Scan a file instead of stdin
        #[arg(long, value_name = "PATH")]
        file: Option<String>,
        /// Destination tier: owned-internal | private-external | public
        /// (default: config originAudience, else public)
        #[arg(long, value_name = "TIER")]
        audience: Option<String>,
        /// Destination repo (OWNER/REPO, as `gh -R` takes it). When it is none
        /// of the current checkout's remotes, this checkout's allowlist,
        /// category ceilings and originAudience are not applied
        #[arg(long, value_name = "OWNER/REPO")]
        repo: Option<String>,
        /// Scaffold the redaction section of .claude/cadence.json and exit
        #[arg(long)]
        init: bool,
        /// Report whether the identity tier is armed, and exit. Consumed by the
        /// cadence plugin's SessionStart: an absent or unreadable term source
        /// is a silent disarm on the machine you are not looking at, so it has
        /// to announce itself once per session. Exit 0 armed / 1 unarmed.
        #[arg(long)]
        status: bool,
        /// Parse the term source and check what the runtime swallows (bad
        /// allow regexes, malformed `destinations`, an empty term, a file that
        /// needs a newer binary). Exit 0 valid / 2 with each problem on stderr.
        #[arg(long)]
        validate_config: bool,
    },
    /// Record that a runbook draft passed the secret scrub: writes a marker keyed
    /// on the SHA-256 of the file's bytes, which `guardrails guard-runbook-scrub`
    /// honors. CLI action; it trusts its caller to have run `scrub.py` check mode
    /// to exit 0 first. Exit: 0 recorded, 1 nothing recorded, 2 usage error.
    RecordScrub {
        /// The scrubbed draft whose exact content is being vouched for
        #[arg(long, value_name = "PATH")]
        file: String,
    },
    /// Record that /polish ran on this branch (writes a branch-scoped marker). CLI action.
    /// Exit: 0 recorded, 1 nothing recorded (detached HEAD, not a repo, write failed),
    /// 2 usage error.
    RecordPolish {
        /// Repository to record against (default: the current directory's).
        /// Resolved to the repo's shared git dir, so any worktree of it works
        /// and the marker stays readable by the pre-PR gate
        #[arg(long, value_name = "PATH")]
        repo_root: Option<String>,
        /// Branch to record against (default: the checked-out branch). A value
        /// carrying control characters is a usage error (exit 2) — git refuses
        /// such a ref itself, and the marker would key a branch nothing can read
        #[arg(long, value_name = "NAME")]
        branch: Option<String>,
        /// What the pass covered — `full`, `code`, or `docs` (default: full).
        /// Anything else is a usage error (exit 2), not a free-text value
        #[arg(long, value_name = "SCOPE")]
        scope: Option<String>,
        /// Per-arm outcome, repeatable — e.g. `--arm security=ran --arm
        /// tests=skipped`. Merged additively into any prior roster by
        /// default, so an omitted arm keeps its previous state; a marker
        /// without a roster reads as unknown, never as skipped
        /// (cadence-hooks#467)
        #[arg(long = "arm", value_name = "NAME=STATE", action = clap::ArgAction::Append)]
        arm: Vec<String>,
        /// Model family that ran an arm, repeatable — e.g. `--arm-model
        /// security=opus`. Recorded, not validated against a closed set: the
        /// point is what actually ran. Accepted only alongside `--arm NAME=…`
        /// in the same invocation, so the attestation always describes the run
        /// stated beside it (cadence-hooks#775)
        #[arg(long = "arm-model", value_name = "NAME=FAMILY", action = clap::ArgAction::Append)]
        arm_model: Vec<String>,
        /// Where an arm's report landed, repeatable — e.g. `--arm-report
        /// security=/tmp/review.md`. Provenance only: the path is never opened
        /// and its contents never read. Same binding rule as `--arm-model`
        /// (cadence-hooks#775)
        #[arg(long = "arm-report", value_name = "NAME=PATH", action = clap::ArgAction::Append)]
        arm_report: Vec<String>,
        /// Record exactly the stated roster instead of merging with the prior
        /// marker — the clearing spelling. An omitted arm is then genuinely
        /// absent, so the pre-PR gate reads it as unknown rather than
        /// inheriting a stale `ran`. The marker carries `"fresh": true` so an
        /// audit can tell a cleared roster from a legacy one (cadence-hooks#775)
        #[arg(long)]
        fresh: bool,
        /// Record a dispositioned SKIP instead of a polish run, with the reason
        /// — e.g. `--skip "dnsmasq address= line change only"`. The pre-PR gate
        /// then treats the branch as dispositioned and echoes the reason.
        /// Required non-trivial (not empty, `n/a`, `none`, `-`, `.`), at most
        /// 120 bytes of `[A-Za-z0-9 .,:;()/_'#=+-]`; anything else is a usage
        /// error (exit 2). Cannot be combined with `--scope`, `--arm*`, or
        /// `--fresh` (cadence-hooks#787)
        #[arg(long, value_name = "REASON", allow_hyphen_values = true)]
        skip: Option<String>,
    },
}

#[derive(Subcommand)]
enum GuardrailsCommands {
    /// Nudge when git push targets a non-owned remote
    GuardPushRemote,
    /// Block irreversible gh operations (repo delete)
    GuardGhDangerous,
    /// Block gh write operations to non-owned repos
    GuardGhWrite,
    /// Block tea/glab write operations to non-owned repos
    GuardForgeWrite,
    /// Block applying impact:critical / likelihood:critical without a human ruling
    GuardCriticalGrade,
    /// Nudge to scaffold and confirm license after git init or gh repo create
    GuardGitInit,
    /// Warn when editing on main/master branch
    WarnMainBranch,
    /// Warn when dispatching a subagent from main while a sibling worktree exists
    WarnSubagentWorktree,
    /// Warn on Agent/Task dispatch traps: omitted model, fork model override, unisolated execution brief
    WarnAgentDispatch,
    /// Warn when creating a branch from a non-main base
    WarnBranchBase,
    /// Remind to check datetime before scheduling cron jobs
    WarnCronDatetime,
    /// Nudge on Bash shell traps that turn a failing gate green or fail under zsh/macOS
    WarnShellGateTraps,
    /// Warn about untracked files during git commit operations
    WarnUntracked,
    /// Nudge on direct edits to production dotfiles (opt-in via CADENCE_GUARD_DOTFILES=1)
    GuardDotfiles,
    /// SessionStart report of CADENCE_BYPASS=1 or a CADENCE_DISABLE naming a protected guard
    EnforcementStatus,
    /// Block Read/Grep by resolved session model (opt-in via CADENCE_READ_MODEL_GUARD_MODELS)
    GuardReadModel,
    /// Nudge when `gh pr create` has no closing issue keyword in the body
    WarnPrIssueLink,
    /// Nudge when `gh issue create` targets a repo other than the canonical issue tracker
    WarnIssueTracker,
    /// Warn about broken issue refs after gh pr create (the merge flow is verify-pr-autoclose-wait)
    VerifyPrAutoclose,
    /// After gh pr merge, wait for issue auto-close and close stragglers (async, wakes Claude on exit 2)
    VerifyPrAutocloseWait,
    /// Block uninvited 1Password vault enumeration (op item list)
    GuardOpVaultScan,
    /// Ask before docker rm removes a container (confirm tier: an identical retry passes once)
    GuardContainerRm,
    /// Block setting CLAUDE_CODE_OAUTH_TOKEN on macOS, which can delete the Keychain login
    GuardOauthToken,
    /// Nudge when rm -r deletes from the plugin cache that running sessions load hooks from
    WarnPluginCacheDelete,
    /// Nudge on hc send, which presses Enter: an empty text, a slash command, and once a session
    WarnHcSend,
    /// Block a sops decrypt whose plaintext is not consumed by an allowed tool
    GuardSopsDecrypt,
    /// Block an unscrubbed Write/Edit (or any Bash write) into $CADENCE_RUNBOOKS_DIR
    GuardRunbookScrub,
    /// Pre-flight checklist nudge before gh pr merge (draft, worktree, verify)
    WarnGhMergePreflight,
    /// Block gh pr merge on facts forgectl read (checks, review, CITL at the head); confirm tier
    GuardGhMerge,
    /// After gh pr create, have forgectl watch the new PR for this session
    WatchCreatedPr,
    /// Warn on gh pr ready/merge when the PR head has no reviewed signal, and on
    /// a gh pr review whose marker values sit off the body's first line
    WarnUnreviewedReadyFlip,
    /// Warn when `chezmoi apply` would overwrite locally drifted files
    WarnChezmoiApply,
    /// Warn when `git worktree add` targets a path outside <primary>/.claude/worktrees/
    WarnWorktreeLocation,
    /// Warn on a session's first write in a worktree with no upstream or no open PR
    WarnEntryPosture,
    /// Warn on gh pr ready/merge when the PR body was never edited since the branch gained commits
    WarnStalePrBody,
    /// Warn when a PR or issue body carries its provenance block in the wrong format
    WarnPostProvenance,
    /// Block the first Claude-in-Chrome action per session until the device is confirmed
    GuardBrowserDevice,
    /// Re-inject the gh-write allowlist + `-R` rule before an untargeted gh write
    InjectGhWriteContext,
    /// Snooze warn-main-branch for this repo for the given duration
    DismissMainBranchWarn {
        /// Duration to snooze, e.g. `30m`, `2h`, `1d`. Capped at 24h.
        #[arg(long = "for", default_value = "30m", value_name = "DURATION")]
        for_: String,
        /// Why the guard is being dismissed. Required for snoozes over 1h;
        /// recorded in the bypass provenance log.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
    /// Block mutations in a primary checkout of a branch-mode repo
    EnforceWorktree,
    /// Snooze enforce-worktree for this repo for the given duration
    DismissEnforceWorktree {
        /// Duration to snooze, e.g. `30m`, `2h`, `1d`. Capped at 24h.
        #[arg(long = "for", default_value = "30m", value_name = "DURATION")]
        for_: String,
        /// Why the guard is being dismissed. Required for snoozes over 1h;
        /// recorded in the repo-visible bypass provenance log.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
        /// Repo to snooze, if not the current directory's repo — e.g. after a
        /// `cd <other-repo> && git commit` was blocked against that repo.
        #[arg(long, value_name = "PATH")]
        repo: Option<String>,
    },
}

#[derive(Subcommand)]
enum RulesCommands {
    /// Validate SKILL.md and command frontmatter and description rules, `@skills/` force-loads, living-plan frontmatter, and plugin-agent fields
    ValidateFrontmatter,
    /// Scan for security anti-patterns
    SecurityPatterns,
    /// Nudge to label a recommended AskUserQuestion option "(Recommended)"
    WarnRecommendedOption,
    /// Nudge to re-ask when AskUserQuestion returns empty auto-approve answers
    WarnEmptyAnswers,
}

#[derive(Subcommand)]
enum ObsidianCommands {
    /// Block rm in Obsidian vault (use .trash/ instead)
    TrashGuard,
    /// Report at SessionStart when a trash-guard route no longer judges as contracted
    TrashGuardLiveness,
    /// Block git write operations inside an Obsidian vault unless scoped to .claude/
    VaultGitGuard {
        /// Explicit vault root path (overrides OBSIDIAN_VAULT env and settings.json)
        #[arg(long, value_name = "PATH")]
        vault: Option<String>,
    },
}

#[derive(Subcommand)]
enum MetricsCommands {
    /// Snapshot HEAD before a git commit (PreToolUse)
    Snapshot,
    /// Log cost-per-commit after a git commit (PostToolUse)
    LogCommit {
        /// Override path to the model price table (JSON). Falls back to the
        /// embedded default; `CADENCE_METRICS_PRICES` env takes precedence.
        #[arg(long, value_name = "PATH")]
        prices: Option<String>,
    },
    /// Log subagent lifecycle (SubagentStart / SubagentStop)
    LogSubagent,
    /// Log per-session cost at SessionEnd (SessionEnd)
    LogSession {
        /// Override path to the model price table (JSON). Falls back to the
        /// embedded default; `CADENCE_METRICS_PRICES` env takes precedence.
        #[arg(long, value_name = "PATH")]
        prices: Option<String>,
    },
    /// Capture session start timestamp (SessionStart)
    LogSessionStart,
    /// Log polish-nudge skips: `gh pr create` + whether /polish ran (PostToolUse)
    LogPolishNudge,
    /// Log AskUserQuestion: asked (PreToolUse) + answered (PostToolUse)
    LogAskUserQuestion,
    /// Log skill invocations (PostToolUse:Skill)
    LogSkill,
    /// Warn at SessionStart when metrics telemetry has gone stale (SessionStart)
    WarnStale,
    /// Grade a session transcript deterministically and print the JSON (CLI action)
    Grade {
        /// Transcript JSONL to grade. Takes precedence over --session-id.
        #[arg(long, value_name = "PATH")]
        transcript: Option<String>,
        /// Session UUID, resolved under the Claude config dir's projects/.
        /// Defaults to $CLAUDE_CODE_SESSION_ID.
        #[arg(long, value_name = "UUID")]
        session_id: Option<String>,
        /// Override path to the model price table (JSON). Falls back to the
        /// embedded default; `CADENCE_METRICS_PRICES` env takes precedence.
        #[arg(long, value_name = "PATH")]
        prices: Option<String>,
    },
    /// Price one finished transcript and print `{costUsd, byModel, unpricedModels}` (CLI action)
    Price {
        /// Transcript JSONL to price.
        #[arg(long, value_name = "PATH")]
        transcript: String,
        /// Print JSON. Accepted for explicitness; the output is always JSON.
        #[arg(long)]
        json: bool,
        /// Override path to the model price table (JSON). Falls back to the
        /// embedded default; `CADENCE_METRICS_PRICES` env takes precedence.
        #[arg(long, value_name = "PATH")]
        prices: Option<String>,
    },
    /// Archive ledger segments past retention into archive/*.jsonl.gz, roll up denials, sweep stale session state (CLI action)
    Rotate {
        /// Instead, move `denials` rows whose sessionId is not a UUID (null or
        /// absent counts too) into archive/denials.testrows.jsonl.gz. Nothing
        /// is deleted: `metrics cat denials --include-test-rows` still prints
        /// them. Must run once before any `denials` segment is archived.
        #[arg(long)]
        quarantine_test_rows: bool,
        /// With --quarantine-test-rows: print the counts and change nothing.
        #[arg(long, requires = "quarantine_test_rows")]
        dry_run: bool,
    },
    /// Print one ledger's archives, segments and live file as JSONL, oldest first (CLI action)
    Cat {
        /// Ledger name, e.g. `denials` or `commits`.
        ledger: String,
        /// Only rows whose `ts` is at or after this ISO 8601 UTC time (or YYYY-MM-DD).
        #[arg(long, value_name = "ISO8601")]
        since: Option<String>,
        /// Also print the ledger's test rows first: rows with a session id that
        /// is not a UUID, and for `denials` the quarantined ones.
        #[arg(long)]
        include_test_rows: bool,
    },
}

#[derive(Subcommand)]
enum SessionCommands {
    /// Register this session in the repo registry and disclose live peers (SessionStart)
    Start,
    /// Warn when an action intersects a live peer's lane (PreToolUse)
    Guard,
    /// Warn when HEAD drifted from the session's recorded branch at git commit (PreToolUse)
    WarnBranchDrift,
    /// Nudge when new work starts on a stale, unrelated feature branch (PreToolUse)
    WarnBranchIntent,
    /// Nudge toward a `Session-Id:` trailer on a Claude-composed commit message (PreToolUse)
    WarnCommitProvenance,
    /// Deregister this session's registry file when it ends (SessionEnd logger)
    End,
    /// Record loose ends when the session ends, for the next start to surface (SessionEnd logger)
    BackstopRecord,
    /// Warn at session start when the last session in this repo left loose ends (SessionStart)
    BackstopWarn,
    /// Persist an approved plan on same-session approval (PostToolUse:ExitPlanMode)
    PersistPlanApproval,
    /// Nudge once per session when commits keep skipping the branch's in-flight plan (PostToolUse:Bash)
    NudgePlanTick,
    /// Warn on gh pr ready/merge while the branch's plan is unreconciled (PreToolUse:Bash)
    WarnPlanReadyFlip,
    /// Nudge on ExitPlanMode when the plan has no settled Panel: line or lacks other stanzas (PreToolUse:ExitPlanMode)
    LintPlanShape,
    /// Mark a long idle gap ("6 hours later…") on the next prompt; opt-in via CADENCE_AFK_GAP=1 (UserPromptSubmit)
    NudgeAfkGap,
    /// Say once when context or a prompt's turn count runs high; CADENCE_NO_CONTEXT_NUDGE opts out (UserPromptSubmit)
    NudgeContext,
    /// Remind once to start `forgectl desk watch` after a desk add or ask no watch covered (UserPromptSubmit)
    NudgeDeskWatch,
    /// Run the repo's scripts/check.sh when an unattended worker stops, and send it back while the check fails (Stop)
    StopCheck,
    /// Ask to confirm a /model switch away from the in-flight plan's Driver family (PreModelSwitch)
    PlanDriver,
    /// Declare what this session is working on, so peers can assess collision risk
    Declare {
        /// What this session is working on (e.g. "cadence-hooks#54")
        #[arg(long, value_name = "TEXT")]
        intent: Option<String>,
        /// Repo-relative paths this session expects to touch (repeatable)
        #[arg(long, value_name = "PATH")]
        touching: Vec<String>,
        /// Session id override (defaults to $CLAUDE_SESSION_ID)
        #[arg(long, value_name = "ID")]
        session_id: Option<String>,
    },
    /// List live and stale sessions registered in this repo
    Status,
    /// List this repo's in-flight and blocked plans — the detail behind the SessionStart pointer
    Plans,
}

/// Fast-path lookup for plain 2-argument `<namespace> <hook>` invocations with
/// no flags, bypassing `clap::Command` construction on the hot hook dispatch
/// path and inside `group::resolve`.
///
/// Returns `Some(Commands)` for every registered hook (checks and loggers;
/// optional flags like `--ledger`, `--baseline`, and `--prices` take their
/// `None` default). Returns `None` for CLI actions, unknown names, or flags.
pub(crate) fn parse_plain_hook_command(namespace: &str, hook: &str) -> Option<Commands> {
    Some(match namespace {
        "cadence" => Commands::Cadence(match hook {
            "terminology" => CadenceCommands::Terminology,
            "prevent-secret-leaks" => CadenceCommands::PreventSecretLeaks,
            "prevent-secret-writes" => CadenceCommands::PreventSecretWrites,
            "prevent-secret-push" => CadenceCommands::PreventSecretPush,
            "memory-guard" => CadenceCommands::MemoryGuard,
            "git-safety" => CadenceCommands::GitSafety,
            "warn-docs-update" => CadenceCommands::WarnDocsUpdate,
            "warn-changelog-entry" => CadenceCommands::WarnChangelogEntry,
            "warn-overshare" => CadenceCommands::WarnOvershare,
            "nudge-polish-before-pr" => CadenceCommands::NudgePolishBeforePr,
            "guard-held-close" => CadenceCommands::GuardHeldClose { ledger: None },
            "redact-external-content" => CadenceCommands::RedactExternalContent,
            "warn-term-source-write" => CadenceCommands::WarnTermSourceWrite,
            "redact-secret-output" => CadenceCommands::RedactSecretOutput,
            "guard-secret-dump" => CadenceCommands::GuardSecretDump,
            "platform-drift" => CadenceCommands::PlatformDrift { baseline: None },
            _ => return None,
        }),
        "guardrails" => Commands::Guardrails(match hook {
            "guard-push-remote" => GuardrailsCommands::GuardPushRemote,
            "guard-gh-dangerous" => GuardrailsCommands::GuardGhDangerous,
            "guard-gh-write" => GuardrailsCommands::GuardGhWrite,
            "guard-forge-write" => GuardrailsCommands::GuardForgeWrite,
            "guard-critical-grade" => GuardrailsCommands::GuardCriticalGrade,
            "guard-git-init" => GuardrailsCommands::GuardGitInit,
            "warn-main-branch" => GuardrailsCommands::WarnMainBranch,
            "warn-subagent-worktree" => GuardrailsCommands::WarnSubagentWorktree,
            "warn-agent-dispatch" => GuardrailsCommands::WarnAgentDispatch,
            "warn-branch-base" => GuardrailsCommands::WarnBranchBase,
            "warn-cron-datetime" => GuardrailsCommands::WarnCronDatetime,
            "warn-shell-gate-traps" => GuardrailsCommands::WarnShellGateTraps,
            "warn-untracked" => GuardrailsCommands::WarnUntracked,
            "guard-dotfiles" => GuardrailsCommands::GuardDotfiles,
            "enforcement-status" => GuardrailsCommands::EnforcementStatus,
            "guard-read-model" => GuardrailsCommands::GuardReadModel,
            "warn-pr-issue-link" => GuardrailsCommands::WarnPrIssueLink,
            "warn-issue-tracker" => GuardrailsCommands::WarnIssueTracker,
            "verify-pr-autoclose" => GuardrailsCommands::VerifyPrAutoclose,
            "verify-pr-autoclose-wait" => GuardrailsCommands::VerifyPrAutocloseWait,
            "guard-op-vault-scan" => GuardrailsCommands::GuardOpVaultScan,
            "guard-container-rm" => GuardrailsCommands::GuardContainerRm,
            "guard-oauth-token" => GuardrailsCommands::GuardOauthToken,
            "warn-plugin-cache-delete" => GuardrailsCommands::WarnPluginCacheDelete,
            "warn-hc-send" => GuardrailsCommands::WarnHcSend,
            "guard-sops-decrypt" => GuardrailsCommands::GuardSopsDecrypt,
            "guard-runbook-scrub" => GuardrailsCommands::GuardRunbookScrub,
            "warn-gh-merge-preflight" => GuardrailsCommands::WarnGhMergePreflight,
            "guard-gh-merge" => GuardrailsCommands::GuardGhMerge,
            "watch-created-pr" => GuardrailsCommands::WatchCreatedPr,
            "warn-unreviewed-ready-flip" => GuardrailsCommands::WarnUnreviewedReadyFlip,
            "warn-chezmoi-apply" => GuardrailsCommands::WarnChezmoiApply,
            "warn-worktree-location" => GuardrailsCommands::WarnWorktreeLocation,
            "warn-entry-posture" => GuardrailsCommands::WarnEntryPosture,
            "warn-stale-pr-body" => GuardrailsCommands::WarnStalePrBody,
            "warn-post-provenance" => GuardrailsCommands::WarnPostProvenance,
            "guard-browser-device" => GuardrailsCommands::GuardBrowserDevice,
            "inject-gh-write-context" => GuardrailsCommands::InjectGhWriteContext,
            "enforce-worktree" => GuardrailsCommands::EnforceWorktree,
            _ => return None,
        }),
        "rules" => Commands::Rules(match hook {
            "validate-frontmatter" => RulesCommands::ValidateFrontmatter,
            "security-patterns" => RulesCommands::SecurityPatterns,
            "warn-recommended-option" => RulesCommands::WarnRecommendedOption,
            "warn-empty-answers" => RulesCommands::WarnEmptyAnswers,
            _ => return None,
        }),
        "obsidian" => Commands::Obsidian(match hook {
            "trash-guard" => ObsidianCommands::TrashGuard,
            "trash-guard-liveness" => ObsidianCommands::TrashGuardLiveness,
            "vault-git-guard" => ObsidianCommands::VaultGitGuard { vault: None },
            _ => return None,
        }),
        "metrics" => Commands::Metrics(match hook {
            "snapshot" => MetricsCommands::Snapshot,
            "log-commit" => MetricsCommands::LogCommit { prices: None },
            "log-subagent" => MetricsCommands::LogSubagent,
            "log-session" => MetricsCommands::LogSession { prices: None },
            "log-session-start" => MetricsCommands::LogSessionStart,
            "log-polish-nudge" => MetricsCommands::LogPolishNudge,
            "log-ask-user-question" => MetricsCommands::LogAskUserQuestion,
            "log-skill" => MetricsCommands::LogSkill,
            "warn-stale" => MetricsCommands::WarnStale,
            _ => return None,
        }),
        "session" => Commands::Session(match hook {
            "start" => SessionCommands::Start,
            "guard" => SessionCommands::Guard,
            "warn-branch-drift" => SessionCommands::WarnBranchDrift,
            "warn-branch-intent" => SessionCommands::WarnBranchIntent,
            "warn-commit-provenance" => SessionCommands::WarnCommitProvenance,
            "end" => SessionCommands::End,
            "backstop-record" => SessionCommands::BackstopRecord,
            "backstop-warn" => SessionCommands::BackstopWarn,
            "persist-plan-approval" => SessionCommands::PersistPlanApproval,
            "nudge-plan-tick" => SessionCommands::NudgePlanTick,
            "warn-plan-ready-flip" => SessionCommands::WarnPlanReadyFlip,
            "lint-plan-shape" => SessionCommands::LintPlanShape,
            "nudge-afk-gap" => SessionCommands::NudgeAfkGap,
            "nudge-context" => SessionCommands::NudgeContext,
            "nudge-desk-watch" => SessionCommands::NudgeDeskWatch,
            "stop-check" => SessionCommands::StopCheck,
            "plan-driver" => SessionCommands::PlanDriver,
            _ => return None,
        }),
        _ => return None,
    })
}

/// True when `(namespace, subcommand)` names a non-hook CLI action under a
/// hook namespace, so `group::resolve` classifies it as `NotAToolCheck`
/// without constructing `Cli::command()`.
pub(crate) fn is_known_cli_action(namespace: &str, subcommand: &str) -> bool {
    matches!(
        (namespace, subcommand),
        ("cadence", "record-polish" | "record-scrub" | "redact-scan")
            | (
                "guardrails",
                "dismiss-main-branch-warn" | "dismiss-enforce-worktree"
            )
            | ("metrics", "grade" | "price" | "rotate" | "cat")
            | ("session", "declare" | "status" | "plans")
    )
}

/// Fast-path argv parser for the two hot hook-invocation shapes:
/// - `cadence-hooks <namespace> <hook>` (2 args, no flags)
/// - `cadence-hooks group <ns>/<hook>...` (>= 1 member, no `-`-prefixed args)
///
/// Returns `None` for any flag (`--help`, `-h`, `--version`, `-V`, `--ledger`,
/// etc.), CLI subcommand, or unknown argument so `main` falls back to `clap`
/// and preserves 100% of existing help, version, error, and fail-open behavior.
fn try_fast_parse(args: &[String]) -> Option<Cli> {
    if args.len() == 2
        && let Some(command) = parse_plain_hook_command(&args[0], &args[1])
    {
        return Some(Cli { command });
    }
    if args.len() >= 2 && args[0] == "group" && args[1..].iter().all(|arg| !arg.starts_with('-')) {
        return Some(Cli {
            command: Commands::Group {
                members: args[1..].to_vec(),
            },
        });
    }
    None
}

/// Returns the kebab-case hook name for the resolved subcommand.
/// These match the CLI names that clap derives from the enum variants.
fn hook_name(cmd: &Commands) -> Option<&'static str> {
    match cmd {
        Commands::Cadence(c) => Some(match c {
            CadenceCommands::Terminology => "terminology",
            CadenceCommands::PreventSecretLeaks => "prevent-secret-leaks",
            CadenceCommands::PreventSecretWrites => "prevent-secret-writes",
            CadenceCommands::PreventSecretPush => "prevent-secret-push",
            CadenceCommands::MemoryGuard => "memory-guard",
            CadenceCommands::GitSafety => "git-safety",
            CadenceCommands::WarnDocsUpdate => "warn-docs-update",
            CadenceCommands::WarnChangelogEntry => "warn-changelog-entry",
            CadenceCommands::WarnOvershare => "warn-overshare",
            CadenceCommands::NudgePolishBeforePr => "nudge-polish-before-pr",
            CadenceCommands::GuardHeldClose { .. } => "guard-held-close",
            CadenceCommands::RedactExternalContent => "redact-external-content",
            CadenceCommands::WarnTermSourceWrite => "warn-term-source-write",
            CadenceCommands::RedactSecretOutput => "redact-secret-output",
            CadenceCommands::GuardSecretDump => "guard-secret-dump",
            CadenceCommands::PlatformDrift { .. } => "platform-drift",
            // record-polish and redact-scan are CLI actions, not hooks — no
            // hooks.json wiring and not subject to CADENCE_DISABLE (same
            // treatment as declare / status / dismiss-*).
            CadenceCommands::RecordPolish { .. } => return None,
            CadenceCommands::RecordScrub { .. } => return None,
            CadenceCommands::RedactScan { .. } => return None,
        }),
        Commands::Guardrails(g) => Some(match g {
            GuardrailsCommands::GuardPushRemote => "guard-push-remote",
            GuardrailsCommands::GuardGhDangerous => "guard-gh-dangerous",
            GuardrailsCommands::GuardGhWrite => "guard-gh-write",
            GuardrailsCommands::GuardForgeWrite => "guard-forge-write",
            GuardrailsCommands::GuardCriticalGrade => "guard-critical-grade",
            GuardrailsCommands::GuardGitInit => "guard-git-init",
            GuardrailsCommands::WarnMainBranch => "warn-main-branch",
            GuardrailsCommands::WarnSubagentWorktree => "warn-subagent-worktree",
            GuardrailsCommands::WarnAgentDispatch => "warn-agent-dispatch",
            GuardrailsCommands::WarnBranchBase => "warn-branch-base",
            GuardrailsCommands::WarnCronDatetime => "warn-cron-datetime",
            GuardrailsCommands::WarnShellGateTraps => "warn-shell-gate-traps",
            GuardrailsCommands::WarnUntracked => "warn-untracked",
            GuardrailsCommands::GuardDotfiles => "guard-dotfiles",
            GuardrailsCommands::EnforcementStatus => "enforcement-status",
            GuardrailsCommands::GuardReadModel => "guard-read-model",
            GuardrailsCommands::WarnPrIssueLink => "warn-pr-issue-link",
            GuardrailsCommands::WarnIssueTracker => "warn-issue-tracker",
            GuardrailsCommands::VerifyPrAutoclose => "verify-pr-autoclose",
            GuardrailsCommands::VerifyPrAutocloseWait => "verify-pr-autoclose-wait",
            GuardrailsCommands::GuardOpVaultScan => "guard-op-vault-scan",
            GuardrailsCommands::GuardContainerRm => "guard-container-rm",
            GuardrailsCommands::GuardOauthToken => "guard-oauth-token",
            GuardrailsCommands::WarnPluginCacheDelete => "warn-plugin-cache-delete",
            GuardrailsCommands::WarnHcSend => "warn-hc-send",
            GuardrailsCommands::GuardSopsDecrypt => "guard-sops-decrypt",
            GuardrailsCommands::GuardRunbookScrub => "guard-runbook-scrub",
            GuardrailsCommands::WarnGhMergePreflight => "warn-gh-merge-preflight",
            GuardrailsCommands::GuardGhMerge => "guard-gh-merge",
            GuardrailsCommands::WatchCreatedPr => "watch-created-pr",
            GuardrailsCommands::WarnUnreviewedReadyFlip => "warn-unreviewed-ready-flip",
            GuardrailsCommands::WarnChezmoiApply => "warn-chezmoi-apply",
            GuardrailsCommands::WarnWorktreeLocation => "warn-worktree-location",
            GuardrailsCommands::WarnEntryPosture => "warn-entry-posture",
            GuardrailsCommands::WarnStalePrBody => "warn-stale-pr-body",
            GuardrailsCommands::WarnPostProvenance => "warn-post-provenance",
            GuardrailsCommands::GuardBrowserDevice => "guard-browser-device",
            GuardrailsCommands::InjectGhWriteContext => "inject-gh-write-context",
            GuardrailsCommands::EnforceWorktree => "enforce-worktree",
            // The dismiss-* subcommands are CLI actions, not hooks —
            // they have no PreToolUse/PostToolUse wiring and aren't subject
            // to CADENCE_DISABLE. Falling out of the Some(...) here is
            // intentional; handle them specially below.
            GuardrailsCommands::DismissMainBranchWarn { .. } => return None,
            GuardrailsCommands::DismissEnforceWorktree { .. } => return None,
        }),
        Commands::Rules(r) => Some(match r {
            RulesCommands::ValidateFrontmatter => "validate-frontmatter",
            RulesCommands::SecurityPatterns => "security-patterns",
            RulesCommands::WarnRecommendedOption => "warn-recommended-option",
            RulesCommands::WarnEmptyAnswers => "warn-empty-answers",
        }),
        Commands::Obsidian(o) => Some(match o {
            ObsidianCommands::TrashGuard => "trash-guard",
            ObsidianCommands::TrashGuardLiveness => "trash-guard-liveness",
            ObsidianCommands::VaultGitGuard { .. } => "vault-git-guard",
        }),
        Commands::Metrics(m) => Some(match m {
            MetricsCommands::Snapshot => "snapshot",
            MetricsCommands::LogCommit { .. } => "log-commit",
            MetricsCommands::LogSubagent => "log-subagent",
            MetricsCommands::LogSession { .. } => "log-session",
            MetricsCommands::LogSessionStart => "log-session-start",
            MetricsCommands::LogPolishNudge => "log-polish-nudge",
            MetricsCommands::LogAskUserQuestion => "log-ask-user-question",
            MetricsCommands::LogSkill => "log-skill",
            MetricsCommands::WarnStale => "warn-stale",
            // A CLI action, not a hook: no hooks.json wiring, no stdin
            // payload, not subject to CADENCE_DISABLE (same treatment as
            // redact-scan / declare / status / dismiss-*).
            MetricsCommands::Grade { .. }
            | MetricsCommands::Price { .. }
            | MetricsCommands::Rotate { .. }
            | MetricsCommands::Cat { .. } => return None,
        }),
        Commands::Session(s) => Some(match s {
            SessionCommands::Start => "start",
            SessionCommands::Guard => "guard",
            SessionCommands::WarnBranchDrift => "warn-branch-drift",
            SessionCommands::WarnBranchIntent => "warn-branch-intent",
            SessionCommands::WarnCommitProvenance => "warn-commit-provenance",
            SessionCommands::End => "end",
            SessionCommands::BackstopRecord => "backstop-record",
            SessionCommands::BackstopWarn => "backstop-warn",
            SessionCommands::PersistPlanApproval => "persist-plan-approval",
            SessionCommands::NudgePlanTick => "nudge-plan-tick",
            SessionCommands::WarnPlanReadyFlip => "warn-plan-ready-flip",
            SessionCommands::LintPlanShape => "lint-plan-shape",
            SessionCommands::NudgeAfkGap => "nudge-afk-gap",
            SessionCommands::NudgeContext => "nudge-context",
            SessionCommands::NudgeDeskWatch => "nudge-desk-watch",
            SessionCommands::StopCheck => "stop-check",
            SessionCommands::PlanDriver => "plan-driver",
            // declare, status, and plans are CLI actions, not hooks — no
            // hooks.json wiring and not subject to CADENCE_DISABLE (same
            // treatment as dismiss-main-branch-warn).
            SessionCommands::Declare { .. } | SessionCommands::Status | SessionCommands::Plans => {
                return None;
            }
        }),
        Commands::Try { .. }
        | Commands::Group { .. }
        | Commands::Antigravity { .. }
        | Commands::List
        | Commands::Manifest { .. }
        | Commands::Configure { .. }
        | Commands::Doctor { .. }
        | Commands::MigrateConfig => None,
    }
}

/// Loggers that may join a `group`, as plans. Only those whose `run` reads no
/// more than [`HookInput`] carries (session id, cwd, transcript path, event
/// name, source, model): the lifecycle loggers. Any other logger stays its own
/// process, and `group` says so.
fn group_logger_plan(cmd: &Commands) -> Option<dispatch::CheckPlan> {
    use dispatch::CheckPlan;
    Some(match cmd {
        Commands::Metrics(MetricsCommands::LogSessionStart) => CheckPlan::logger(
            Box::new(cadence_hooks_metrics::LogSessionStart),
            HookEvent::SessionStart,
        ),
        // SessionEnd has no `HookEvent`; the plan's event is only the envelope
        // fallback, and a logger group never emits one.
        Commands::Session(SessionCommands::End) => CheckPlan::logger(
            Box::new(cadence_hooks_session::end::End),
            HookEvent::SessionStart,
        ),
        Commands::Session(SessionCommands::BackstopRecord) => CheckPlan::logger(
            Box::new(cadence_hooks_session::backstop::BackstopRecord),
            HookEvent::SessionStart,
        ),
        _ => return None,
    })
}

/// The check a hook subcommand runs, and the event it reports under.
///
/// `None` for every subcommand that is not a hook *check*: loggers, CLI
/// actions, and the diagnostic commands. Both `main`'s dispatch and the
/// `group` command resolve checks through this one table, so the two paths
/// cannot drift apart.
fn check_plan(cmd: &Commands) -> Option<dispatch::CheckPlan> {
    use dispatch::CheckPlan;
    let pre = HookEvent::PreToolUse;
    let post = HookEvent::PostToolUse;
    let session = HookEvent::SessionStart;
    let prompt = HookEvent::UserPromptSubmit;
    let stop = HookEvent::Stop;
    let pre_model_switch = HookEvent::PreModelSwitch;
    Some(match cmd {
        Commands::Cadence(cmd) => match cmd {
            CadenceCommands::Terminology => CheckPlan::new(
                Box::new(cadence_hooks_cadence::terminology::TerminologyGuard),
                pre,
            ),
            CadenceCommands::PreventSecretLeaks => CheckPlan::new(
                Box::new(cadence_hooks_cadence::prevent_secret_leaks::SecretLeaksGuard::default()),
                pre,
            ),
            CadenceCommands::PreventSecretWrites => CheckPlan::new(
                Box::new(
                    cadence_hooks_cadence::prevent_secret_writes::SecretWritesGuard::default(),
                ),
                pre,
            ),
            CadenceCommands::PreventSecretPush => CheckPlan::new(
                Box::new(cadence_hooks_cadence::prevent_secret_push::PreventSecretPushGuard),
                pre,
            ),
            CadenceCommands::MemoryGuard => CheckPlan::new(
                Box::new(cadence_hooks_cadence::memory_guard::MemoryGuard),
                pre,
            ),
            CadenceCommands::GitSafety => CheckPlan::new(
                Box::new(cadence_hooks_cadence::git_safety::GitSafetyGuard),
                pre,
            ),
            CadenceCommands::WarnDocsUpdate => CheckPlan::new(
                Box::new(cadence_hooks_cadence::warn_docs_update::WarnDocsUpdate),
                pre,
            ),
            CadenceCommands::WarnChangelogEntry => CheckPlan::new(
                Box::new(cadence_hooks_cadence::warn_changelog_entry::WarnChangelogEntry),
                pre,
            ),
            CadenceCommands::WarnOvershare => CheckPlan::new(
                Box::new(cadence_hooks_cadence::warn_overshare::WarnOvershare),
                pre,
            ),
            CadenceCommands::NudgePolishBeforePr => CheckPlan::new(
                Box::new(cadence_hooks_cadence::nudge_polish_before_pr::NudgePolishBeforePr),
                pre,
            ),
            CadenceCommands::GuardHeldClose { ledger } => CheckPlan::new(
                Box::new(cadence_hooks_cadence::guard_held_close::GuardHeldClose {
                    ledger_path: ledger.clone(),
                }),
                pre,
            ),
            CadenceCommands::RedactExternalContent => CheckPlan::new(
                Box::new(cadence_hooks_cadence::redact_external_content::RedactExternalContent),
                pre,
            ),
            CadenceCommands::WarnTermSourceWrite => CheckPlan::new(
                Box::new(cadence_hooks_cadence::warn_term_source_write::WarnTermSourceWrite),
                pre,
            ),
            CadenceCommands::RedactSecretOutput => CheckPlan::new(
                Box::new(cadence_hooks_cadence::redact_secret_output::RedactSecretOutput),
                post,
            ),
            CadenceCommands::GuardSecretDump => CheckPlan::new(
                Box::new(cadence_hooks_cadence::guard_secret_dump::SecretDumpGuard),
                pre,
            ),
            CadenceCommands::PlatformDrift { baseline } => CheckPlan::new(
                Box::new(cadence_hooks_cadence::platform_drift::PlatformDrift {
                    baseline_path: baseline.clone(),
                }),
                session,
            ),
            _ => return None,
        },
        Commands::Guardrails(cmd) => match cmd {
            GuardrailsCommands::GuardPushRemote => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_push_remote::PushRemoteGuard),
                pre,
            ),
            GuardrailsCommands::GuardGhDangerous => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_gh_dangerous::GhDangerousGuard),
                pre,
            ),
            GuardrailsCommands::GuardGhWrite => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_gh_write::GhWriteGuard),
                pre,
            ),
            GuardrailsCommands::GuardForgeWrite => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_forge_write::ForgeWriteGuard),
                pre,
            ),
            GuardrailsCommands::GuardCriticalGrade => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_critical_grade::GuardCriticalGrade),
                pre,
            ),
            GuardrailsCommands::GuardGitInit => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_git_init::GuardGitInit),
                post,
            ),
            GuardrailsCommands::WarnMainBranch => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_main_branch::WarnMainBranch),
                pre,
            ),
            GuardrailsCommands::WarnSubagentWorktree => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_subagent_worktree::WarnSubagentWorktree),
                pre,
            ),
            GuardrailsCommands::WarnAgentDispatch => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_agent_dispatch::WarnAgentDispatch),
                pre,
            ),
            GuardrailsCommands::WarnBranchBase => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_branch_base::WarnBranchBase),
                pre,
            ),
            GuardrailsCommands::WarnCronDatetime => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_cron_datetime::WarnCronDatetime),
                pre,
            ),
            GuardrailsCommands::WarnShellGateTraps => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_shell_gate_traps::WarnShellGateTraps),
                pre,
            ),
            GuardrailsCommands::WarnUntracked => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_untracked::WarnUntrackedFiles),
                pre,
            ),
            GuardrailsCommands::GuardDotfiles => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_dotfiles::GuardDotfiles),
                pre,
            ),
            GuardrailsCommands::EnforcementStatus => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::enforcement_status::EnforcementStatus),
                session,
            ),
            GuardrailsCommands::GuardReadModel => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_read_model::GuardReadModel),
                pre,
            ),
            GuardrailsCommands::WarnPrIssueLink => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_pr_issue_link::WarnPrIssueLink),
                pre,
            ),
            GuardrailsCommands::WarnIssueTracker => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_issue_tracker::WarnIssueTracker),
                pre,
            ),
            GuardrailsCommands::VerifyPrAutoclose => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::verify_pr_autoclose::VerifyPrAutoclose),
                post,
            ),
            GuardrailsCommands::VerifyPrAutocloseWait => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::verify_pr_autoclose::VerifyPrAutocloseWait),
                post,
            ),
            GuardrailsCommands::GuardOpVaultScan => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_op_vault_scan::OpVaultScanGuard),
                pre,
            ),
            GuardrailsCommands::GuardContainerRm => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_container_rm::ContainerRmGuard),
                pre,
            ),
            GuardrailsCommands::GuardOauthToken => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_oauth_token::GuardOauthToken),
                pre,
            ),
            GuardrailsCommands::WarnPluginCacheDelete => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_plugin_cache_delete::WarnPluginCacheDelete),
                pre,
            ),
            GuardrailsCommands::WarnHcSend => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_hc_send::WarnHcSend),
                pre,
            ),
            GuardrailsCommands::GuardSopsDecrypt => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_sops_decrypt::SopsDecryptGuard),
                pre,
            ),
            GuardrailsCommands::GuardRunbookScrub => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_runbook_scrub::RunbookScrubGuard),
                pre,
            ),
            GuardrailsCommands::WarnGhMergePreflight => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_gh_merge_preflight::WarnGhMergePreflight),
                pre,
            ),
            GuardrailsCommands::GuardGhMerge => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_gh_merge::GuardGhMerge),
                pre,
            ),
            GuardrailsCommands::WatchCreatedPr => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::watch_created_pr::WatchCreatedPr),
                post,
            ),
            GuardrailsCommands::WarnUnreviewedReadyFlip => CheckPlan::new(
                Box::new(
                    cadence_hooks_guardrails::warn_unreviewed_ready_flip::WarnUnreviewedReadyFlip,
                ),
                pre,
            ),
            GuardrailsCommands::WarnChezmoiApply => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_chezmoi_apply::WarnChezmoiApply),
                pre,
            ),
            GuardrailsCommands::WarnWorktreeLocation => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_worktree_location::WarnWorktreeLocation),
                pre,
            ),
            GuardrailsCommands::WarnEntryPosture => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_entry_posture::WarnEntryPosture),
                pre,
            ),
            GuardrailsCommands::WarnStalePrBody => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_stale_pr_body::WarnStalePrBody),
                pre,
            ),
            GuardrailsCommands::WarnPostProvenance => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::warn_post_provenance::WarnPostProvenance),
                pre,
            ),
            GuardrailsCommands::GuardBrowserDevice => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::guard_browser_device::GuardBrowserDevice),
                pre,
            ),
            GuardrailsCommands::InjectGhWriteContext => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::inject_gh_write_context::InjectGhWriteContext),
                pre,
            ),
            GuardrailsCommands::EnforceWorktree => CheckPlan::new(
                Box::new(cadence_hooks_guardrails::enforce_worktree::EnforceWorktree),
                pre,
            ),
            _ => return None,
        },
        Commands::Rules(cmd) => match cmd {
            RulesCommands::ValidateFrontmatter => CheckPlan::new(
                Box::new(cadence_hooks_rules::validate_skill_frontmatter::ValidateSkillFrontmatter),
                pre,
            ),
            RulesCommands::SecurityPatterns => CheckPlan::new(
                Box::new(cadence_hooks_rules::check_security_patterns::SecurityPatternScanner),
                post,
            ),
            RulesCommands::WarnRecommendedOption => CheckPlan::new(
                Box::new(cadence_hooks_rules::askuserquestion::WarnRecommendedOption),
                pre,
            ),
            RulesCommands::WarnEmptyAnswers => CheckPlan::new(
                Box::new(cadence_hooks_rules::askuserquestion::WarnEmptyAnswers),
                post,
            ),
        },
        Commands::Obsidian(cmd) => match cmd {
            ObsidianCommands::TrashGuard => CheckPlan::new(
                Box::new(cadence_hooks_obsidian::trash_guard::ObsidianTrashGuard),
                pre,
            ),
            ObsidianCommands::TrashGuardLiveness => CheckPlan::new(
                Box::new(cadence_hooks_obsidian::trash_guard_liveness::TrashGuardLiveness),
                session,
            ),
            ObsidianCommands::VaultGitGuard { vault } => CheckPlan::new(
                Box::new(
                    cadence_hooks_obsidian::vault_git_guard::ObsidianVaultGitGuard::new(
                        vault.clone(),
                    ),
                ),
                pre,
            ),
        },
        // warn-stale is a SessionStart *check*, not a logger — it reads the
        // metrics dir's mtimes rather than reacting to a tool event.
        Commands::Metrics(MetricsCommands::WarnStale) => {
            CheckPlan::new(Box::new(cadence_hooks_metrics::WarnStale), session)
        }
        Commands::Session(cmd) => match cmd {
            SessionCommands::Start => {
                CheckPlan::new(Box::new(cadence_hooks_session::start::Start), session)
            }
            SessionCommands::Guard => CheckPlan::new(
                Box::new(cadence_hooks_session::guard::Guard::new(
                    cadence_hooks_guardrails::enforce_worktree::bash_write_targets,
                )),
                pre,
            ),
            SessionCommands::WarnBranchDrift => CheckPlan::new(
                Box::new(cadence_hooks_session::branch_drift::WarnBranchDrift),
                pre,
            ),
            SessionCommands::WarnBranchIntent => CheckPlan::new(
                Box::new(cadence_hooks_session::branch_intent::WarnBranchIntent),
                pre,
            ),
            SessionCommands::WarnCommitProvenance => CheckPlan::new(
                Box::new(cadence_hooks_session::warn_commit_provenance::WarnCommitProvenance),
                pre,
            ),
            SessionCommands::BackstopWarn => CheckPlan::new(
                Box::new(cadence_hooks_session::backstop::BackstopWarn),
                session,
            ),
            SessionCommands::PersistPlanApproval => CheckPlan::new(
                Box::new(cadence_hooks_session::persist_plan::PersistPlanApproval),
                post,
            ),
            SessionCommands::NudgePlanTick => CheckPlan::new(
                Box::new(cadence_hooks_session::plan_guards::NudgePlanTick),
                post,
            ),
            SessionCommands::WarnPlanReadyFlip => CheckPlan::new(
                Box::new(cadence_hooks_session::plan_guards::WarnPlanReadyFlip),
                pre,
            ),
            SessionCommands::LintPlanShape => CheckPlan::new(
                Box::new(cadence_hooks_session::plan_guards::LintPlanShape),
                pre,
            ),
            SessionCommands::NudgeAfkGap => CheckPlan::new(
                Box::new(cadence_hooks_session::afk_gap::NudgeAfkGap),
                prompt,
            ),
            SessionCommands::NudgeContext => CheckPlan::new(
                Box::new(cadence_hooks_session::context_nudge::NudgeContext),
                prompt,
            ),
            SessionCommands::NudgeDeskWatch => CheckPlan::new(
                Box::new(cadence_hooks_session::desk_watch::NudgeDeskWatch),
                prompt,
            ),
            SessionCommands::StopCheck => CheckPlan::new(
                Box::new(cadence_hooks_session::stop_check::StopCheck::new(
                    cadence_hooks_cadence::redact_secret_output::redact_for_relay,
                )),
                stop,
            ),
            SessionCommands::PlanDriver => CheckPlan::new(
                Box::new(cadence_hooks_session::plan_driver::PlanDriver),
                pre_model_switch,
            ),
            _ => return None,
        },
        _ => return None,
    })
}

/// Prints all hooks grouped by namespace, showing disable status.
///
/// Both variables are read **once**, here, and every per-hook row resolves from
/// those two values through the pure [`bypass::resolve_from`]. The per-row
/// `bypass::resolve()` this replaced re-read process environment for each of
/// the hundreds of registry rows, and a value that changed mid-listing would
/// have split the output between two answers.
fn print_hook_list() {
    let bypass_raw = std::env::var(bypass::BYPASS_VAR).ok();
    let disable_raw = std::env::var(bypass::DISABLE_VAR).ok();

    if bypass::bypass_engaged_from(bypass_raw.as_deref()) {
        // The exception is rendered from the list rather than spelled out, so a
        // second exempt hook cannot leave this banner claiming something false.
        //
        // Shape constraint, not style: `tests/hook_registration_audit.rs`'s
        // `parse_hook_list` treats any column-0 line as a candidate group
        // header. This line stays safe by containing whitespace and not ending
        // in `:`; keep both properties if you reword it.
        if bypass::BYPASS_EXEMPT_HOOKS.is_empty() {
            cadence_hooks_core::outln!("CADENCE_BYPASS=1 — all hooks bypassed\n");
        } else {
            cadence_hooks_core::outln!(
                "CADENCE_BYPASS=1 — all hooks bypassed except {}\n",
                bypass::BYPASS_EXEMPT_HOOKS.join(", ")
            );
        }
    }

    let mut current_namespace = "";
    for hook in HOOKS {
        if hook.namespace != current_namespace {
            if !current_namespace.is_empty() {
                cadence_hooks_core::outln!();
            }
            cadence_hooks_core::outln!("{}:", hook.namespace);
            current_namespace = hook.namespace;
        }

        let event = hook.events_label();

        cadence_hooks_core::outln!(
            "  {:<28} {:<13} {}{}",
            hook.name,
            event,
            hook.description,
            bypass::resolve_from(bypass_raw.as_deref(), disable_raw.as_deref(), hook.name)
                .list_suffix()
        );
    }

    let summary =
        bypass_report::disable_summary_lines(bypass_raw.as_deref(), disable_raw.as_deref());
    if !summary.is_empty() {
        // One blank line separating the summary block from the hook rows, not
        // one before every line of it — the three verdicts belong together.
        cadence_hooks_core::outln!();
    }
    for line in summary {
        cadence_hooks_core::outln!("{line}");
    }
}

fn print_hook_manifest(format: ManifestFormat) {
    match format {
        ManifestFormat::Json => {
            let hooks = HOOKS
                .iter()
                .map(|hook| {
                    serde_json::json!({
                        "name": hook.name,
                        "description": hook.description,
                        "plugin": hook.namespace,
                        "event": hook.event().map(|event| event.name()).unwrap_or("logger"),
                        // Additive: every event the hook is wired on, primary first.
                        "events": hook.events.iter().map(|e| e.name()).collect::<Vec<_>>(),
                        "criticality": if registry::is_security_critical(hook.name) {
                            "security-critical"
                        } else if hook.events.is_empty() {
                            "telemetry"
                        } else {
                            "workflow"
                        },
                        "protected": PROTECTED_GUARDS.contains(&hook.name),
                        // Additive: the cadence monorepo's scripts/catalog_lib.py
                        // joins its vendored snapshot on (plugin, name), so a new
                        // key is inert there.
                        "bypassExempt": bypass::is_bypass_exempt_hook(hook.name),
                        // Additive: behavior under CLAUDE_CODE_REMOTE=true
                        // (`run`, `self-disable`, `block-with-reason`).
                        "remote": hook.remote.label(),
                    })
                })
                .collect::<Vec<_>>();
            cadence_hooks_core::outln!(
                "{}",
                serde_json::json!({
                    "schemaVersion": 1,
                    "binaryVersion": env!("CARGO_PKG_VERSION"),
                    "hooks": hooks,
                })
            );
        }
    }
}

/// The `error` text a panic writes to the durable `failopen.jsonl` ledger.
///
/// A `&str` payload is kept verbatim: std produces one only when the message
/// is a compile-time literal (`panic!` whose format arguments are all
/// literals), so the repo authored every byte of it. `.expect("…")` on an
/// `Option` or `Result` arrives as a `String` even with a literal message, so
/// its text is withheld too; the source location still names the call site.
/// A `String` payload is withheld, because a formatted panic can carry
/// runtime data — Rust's own messages are designed to (`slice_error_fail`
/// quotes the offending string, `Result::unwrap` prints `{:?}` of the error),
/// and a panic anywhere in the process lands here, including inside `regex`,
/// `serde_json`, and `brush-parser`, which is fed raw `tool_input.command`
/// (cadence-hooks#959). Only
/// its length is kept. Running the text through `scan_secret_values` was
/// rejected: it finds secrets, and misses the
/// ordinary non-secret payload text (paths, commands, prose) that is just as
/// private here. The source location is appended when std supplies one; it is
/// compile-time text too.
fn panic_row_error(
    payload: &(dyn std::any::Any + Send),
    loc: Option<&std::panic::Location<'_>>,
) -> String {
    let message = if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_string()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        format!(
            "panic message withheld (formatted, {} chars)",
            msg.chars().count()
        )
    } else {
        "unknown panic".to_string()
    };
    match loc {
        Some(loc) => format!("{message} (at {}:{})", loc.file(), loc.line()),
        None => message,
    }
}

/// The most characters of a panic message the panic hook prints to stderr.
const PANIC_STDERR_MAX: usize = 400;

/// The panic text the panic hook prints to stderr (cadence-hooks#990).
///
/// Unlike [`panic_row_error`], the message is kept: stderr is the one place a
/// person debugging the panic can read it, and it goes back to the harness
/// that sent the payload. It is still bounded, because Claude Code can keep
/// hook stderr in its debug logs and a formatted panic can quote arbitrary
/// runtime data (a whole `tool_input.command`). So every control and
/// invisible-format character becomes a space (no forged lines, no terminal
/// escapes, no bidi reordering) and the message is cut at
/// [`PANIC_STDERR_MAX`] characters. The source location is appended after the
/// cut, so it survives any message length.
fn panic_stderr_text(
    payload: &(dyn std::any::Any + Send),
    loc: Option<&std::panic::Location<'_>>,
) -> String {
    let raw = if let Some(msg) = payload.downcast_ref::<&str>() {
        msg
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.as_str()
    } else {
        "unknown panic"
    };
    let message = cadence_hooks_core::display::sanitize_field(raw, PANIC_STDERR_MAX);
    match loc {
        Some(loc) => format!("{message} (at {}:{})", loc.file(), loc.line()),
        None => message,
    }
}

pub(crate) fn standalone_logger(cmd: &Commands) -> Option<Box<dyn cadence_hooks_core::Logger>> {
    Some(match cmd {
        Commands::Metrics(MetricsCommands::Snapshot) => Box::new(cadence_hooks_metrics::Snapshot),
        Commands::Metrics(MetricsCommands::LogCommit { prices }) => {
            Box::new(cadence_hooks_metrics::LogCommit {
                prices_path: prices.clone(),
            })
        }
        Commands::Metrics(MetricsCommands::LogSubagent) => {
            Box::new(cadence_hooks_metrics::LogSubagent)
        }
        Commands::Metrics(MetricsCommands::LogSession { prices }) => {
            Box::new(cadence_hooks_metrics::LogSession {
                prices_path: prices.clone(),
            })
        }
        Commands::Metrics(MetricsCommands::LogSessionStart) => {
            Box::new(cadence_hooks_metrics::LogSessionStart)
        }
        Commands::Metrics(MetricsCommands::LogPolishNudge) => {
            Box::new(cadence_hooks_metrics::LogPolishNudge)
        }
        Commands::Metrics(MetricsCommands::LogAskUserQuestion) => {
            Box::new(cadence_hooks_metrics::LogAskUserQuestion)
        }
        Commands::Metrics(MetricsCommands::LogSkill) => Box::new(cadence_hooks_metrics::LogSkill),
        Commands::Session(SessionCommands::End) => Box::new(cadence_hooks_session::end::End),
        Commands::Session(SessionCommands::BackstopRecord) => {
            Box::new(cadence_hooks_session::backstop::BackstopRecord)
        }
        _ => return None,
    })
}

/// Record a `CADENCE_BYPASS` / `CADENCE_DISABLE` gate firing to `bypasses.jsonl`.
/// Fail-open (ADR-0001): `log_bypass` swallows every I/O error. Privacy: only the
/// hook label, the session id from the environment, and the cwd's repo basename.
pub(crate) fn record_global_gate(
    kind: cadence_hooks_core::BypassKind,
    mechanism: &str,
    hook: Option<&str>,
) {
    let session_id = std::env::var("CLAUDE_CODE_SESSION_ID")
        .ok()
        .filter(|s| !s.is_empty());
    let cwd = std::env::current_dir()
        .ok()
        .and_then(|p| p.to_str().map(str::to_string));
    cadence_hooks_metrics::log_bypass(cadence_hooks_metrics::BypassEvent::global(
        kind,
        mechanism,
        hook,
        session_id.as_deref(),
        cwd.as_deref(),
    ));
}

/// `"<namespace> <subcommand>"` from raw argv, keeping only kebab-case tokens so
/// a stray argument (a path, a flag value) can never reach the ledger.
fn argv_hook_label(argv: &[String]) -> Option<String> {
    let tokens: Vec<&str> = argv
        .iter()
        .map(String::as_str)
        .take_while(|t| {
            t.len() <= 40
                && t.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                && t.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        .collect();
    (!tokens.is_empty()).then(|| tokens.join(" "))
}

/// True when stdin carries a Claude Code hook payload (a JSON object with a
/// non-empty `hook_event_name`). Waits at most a second for the first byte; a
/// terminal, empty stdin or anything else reads as a hand run.
fn stdin_is_hook_payload() -> bool {
    use std::io::IsTerminal as _;
    if std::io::stdin().is_terminal() {
        return false;
    }
    match try_hook::read_piped(std::io::stdin(), std::time::Duration::from_secs(1)) {
        try_hook::Piped::Payload(s) => serde_json::from_str::<serde_json::Value>(&s)
            .ok()
            .and_then(|v| {
                v.get("hook_event_name")
                    .and_then(|h| h.as_str())
                    .map(|h| !h.is_empty())
            })
            .unwrap_or(false),
        _ => false,
    }
}

/// The first two argv tokens, lossily decoded. `args_os`, because the parse
/// failure being handled may be a non-UTF-8 argument, and `std::env::args`
/// panics on one.
fn argv_head_lossy() -> (Option<String>, Option<String>) {
    let mut argv = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned());
    (argv.next(), argv.next())
}

/// True when argv names a CLI action rather than a hook: a top-level CLI
/// command, or a namespaced one from [`is_known_cli_action`] (which includes
/// `cadence redact-scan` and the `dismiss-*` commands, absent from the
/// bypass-exempt list).
fn argv_is_cli_action() -> bool {
    let (first, second) = argv_head_lossy();
    match (first.as_deref(), second.as_deref()) {
        (Some("list" | "manifest" | "configure" | "doctor" | "try" | "migrate-config"), _) => true,
        (Some(namespace), Some(subcommand)) => is_known_cli_action(namespace, subcommand),
        _ => false,
    }
}

/// Write the `version_mismatch` failopen row for a clap parse failure.
///
/// Best-effort argv re-read, same as the panic hook: a clap parse failure
/// means `cli`/`hook_name` were never computed, so the raw argv position is
/// all we have. The row carries the clap error *kind*, not the full error: that is
/// multi-line and ANSI-colored, and the kind is the whole diagnostic here.
fn log_clap_failopen(installed: &str, kind: clap::error::ErrorKind) {
    let (namespace, subcommand) = argv_head_lossy();
    cadence_hooks_metrics::log_failopen(
        "version_mismatch",
        namespace.as_deref(),
        subcommand.as_deref(),
        installed,
        Some(&format!("{kind:?}")),
        None,
    );
}

fn main() {
    // Restore the default SIGPIPE disposition before anything can write to
    // stdout. Rust leaves SIGPIPE ignored, which turns `cadence-hooks … | head`
    // into a panic plus a false `"reason":"panic"` failopen row instead of a
    // quiet exit. This must stay the first statement in `main`: the bypass
    // notice and the panic hook below both write, and a fix installed after a
    // write is a fix that missed one. See `sigpipe` for the trade-offs.
    sigpipe::restore_default();

    // Maintenance bypass — set CADENCE_BYPASS=1 to skip all enforcement.
    // Useful when editing hook source or testing. It CAN be left on: any
    // settings file's `env` block sets it, a project's checked-in one included
    // (see the `core::bypass` module docs); the stderr line below is its trace.
    // Note: `list`, `configure`, `doctor`, `try`, `migrate-config`, and the
    // session CLI actions (`declare`, `status`) are exempt — they're
    // CLI/diagnostic/maintenance commands, not enforcement paths, and must work
    // always. A bypassed doctor would report false-clean in CI; a bypassed
    // `session status` would hide live peers exactly when someone is debugging
    // coordination; a bypassed `migrate-config` would silently migrate nothing.
    let bypassed = bypass::bypass_engaged();
    // Match on subcommand *position* (argv[1], or argv[1]+argv[2] for session
    // CLI actions) — not any argv token, which would let a hook argument that
    // happens to equal "list"/"try"/etc. skip the bypass short-circuit.
    let mut positional = std::env::args().skip(1);
    let bypass_exempt =
        is_bypass_exempt(positional.next().as_deref(), positional.next().as_deref());
    if bypassed && !bypass_exempt {
        // Provenance at the gate: it exits before the dispatch seam, so the
        // `CheckResult.bypass` route cannot see it (cadence-hooks#223). `hook`
        // is the argv subcommand — clap has not run — sanitized to kebab tokens.
        let argv: Vec<String> = std::env::args().skip(1).take(2).collect();
        record_global_gate(
            cadence_hooks_core::BypassKind::GlobalBypass,
            "CADENCE_BYPASS=1",
            argv_hook_label(&argv).as_deref(),
        );
        // A group stops here before it resolves its members, so a
        // bypass-exempt member wired into one would go silent with no trace.
        // Name it, so the lost bypass report is not lost quietly.
        if argv.first().map(String::as_str) == Some("group") {
            for notice in group::bypass_gate_notices(std::env::args().skip(2)) {
                eprintln!("{notice}");
            }
        }
        eprintln!("⚠️  cadence-hooks: all enforcement bypassed (CADENCE_BYPASS=1)");
        process::exit(0);
    }

    // Catch panics and exit 1 (warn) instead of the default exit 101 — a panic
    // means a bug in a check, and it must not block the user's operation.
    // Exception: inside a `PANIC_GUARDED` region this hook returns instead of
    // exiting, so the waiting `catch_unwind` can finish the dispatch tail and
    // fail open at exit 0 (see the flag's doc, cameronsjo/cadence-hooks#349).
    std::panic::set_hook(Box::new(|info| {
        // The command parser's thread is contained: its panic drops the
        // channel `shell::ast::read` waits on, which reads that as a parse
        // failure, and the guard judges the command with the hand parser.
        // Nothing failed open, so no fail-open row, and no exit: exiting
        // would end every `group` member, and drop their blocks, over one
        // parse.
        if std::thread::current().name() == Some(cadence_hooks_core::shell::ast::PARSE_THREAD_NAME)
        {
            eprintln!(
                "cadence-hooks: the command parser panicked; judging the command without it.\n{}",
                panic_stderr_text(info.payload(), info.location())
            );
            return;
        }
        eprintln!(
            "cadence-hooks: internal error (panic). This hook will not block your operation.\n\
             {}",
            panic_stderr_text(info.payload(), info.location())
        );
        // Best-effort argv re-read: this closure has no access to the `Check`/
        // `Logger`/`hook` context computed elsewhere in `main` (a panic can
        // strike anywhere), so it re-derives the attempted subcommand purely
        // for diagnostic tagging — not validated against the registry.
        // A `group` member thread says which member it is; argv would name
        // `group` and whatever member happened to be listed first.
        let (namespace, subcommand) = match CURRENT_HOOK.with(Cell::get) {
            Some((namespace, hook)) => (Some(namespace.to_string()), Some(hook.to_string())),
            None => {
                let mut argv = std::env::args().skip(1);
                (argv.next(), argv.next())
            }
        };
        // The row's message plus the source location — what makes it answer
        // "why did it panic?" instead of merely "it panicked"
        // (cameronsjo/cadence-hooks#398). `panic_row_error` keeps a `&str`
        // payload (a compile-time literal) and withholds a `String` payload
        // (formatted, so it can carry runtime data); its doc says why a
        // `scan_secret_values` pass was rejected. The `eprintln!` above keeps
        // the message but bounds it (`panic_stderr_text`,
        // cameronsjo/cadence-hooks#990); the durable ledger stays the privacy
        // boundary (cameronsjo/cadence-hooks#959).
        let error = panic_row_error(info.payload(), info.location());
        let session_id = CURRENT_SESSION_ID.with(|current| current.borrow().clone());
        cadence_hooks_metrics::log_failopen(
            "panic",
            namespace.as_deref(),
            subcommand.as_deref(),
            env!("CARGO_PKG_VERSION"),
            Some(&error),
            session_id.as_deref(),
        );
        // Exit only when nothing downstream is positioned to catch this unwind.
        // A panic hook runs before unwinding starts, so exiting here would make
        // every `catch_unwind` in the tree unreachable — see `PANIC_GUARDED`.
        if !PANIC_GUARDED.with(Cell::get) {
            process::exit(1);
        }
    }));

    // Fast-path plain 2-arg hook dispatch (`cadence-hooks <ns> <hook>`) and
    // `cadence-hooks group <specs...>` without constructing `Cli::command()`.
    // Any flag, `--help`/`--version`, CLI subcommand, or unknown argument falls
    // through to clap so all existing help/error/exit-code behavior is preserved.
    let fast_cli = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().ok())
        .collect::<Option<Vec<String>>>()
        .and_then(|args| try_fast_parse(&args));

    let cli = if let Some(cli) = fast_cli {
        cli
    } else {
        // Build the clap Command. Under Claude Code, hide `configure` from --help
        // so the agent can't discover it as a bypass route. The runtime check below
        // also refuses to run it — defense in depth.
        let mut cmd = Cli::command();
        if under_claude_code() {
            cmd = cmd.mut_subcommand("configure", |sc| sc.hide(true));
        }

        match cmd.try_get_matches() {
            Ok(matches) => match Cli::from_arg_matches(&matches) {
                Ok(cli) => cli,
                Err(e) => {
                    eprintln!("cadence-hooks: internal error hydrating args: {e}");
                    process::exit(1);
                }
            },
            Err(e) => {
                // Clap errors must NOT block operations. Exit code 2 from clap would
                // be interpreted as "block" by the hook protocol, so every arm here
                // fails open (exit 1) instead.
                let installed = env!("CARGO_PKG_VERSION");
                // The adapter must print an answer even here: Antigravity can
                // read an empty stdout as a denial, whatever the exit code.
                if argv_head_lossy().0.as_deref() == Some("antigravity")
                    && !matches!(
                        e.kind(),
                        clap::error::ErrorKind::DisplayHelp
                            | clap::error::ErrorKind::DisplayVersion
                    )
                {
                    log_clap_failopen(installed, e.kind());
                    antigravity::run_unparsed(format!(
                        "cadence-hooks v{installed}: could not parse the arguments, so no hook \
                         ran.\n\nUnderlying error: {e}"
                    ));
                }
                match e.kind() {
                    // No subcommand provided — bare `cadence-hooks`, or a namespace
                    // with no hook (e.g. `cadence-hooks cadence`). This is NOT a
                    // version problem: these hooks are invoked by plugins, not run
                    // by hand. Point at --help instead of crying "newer version"
                    // (claude-configurations #223).
                    clap::error::ErrorKind::MissingSubcommand
                    | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                        eprintln!(
                            "cadence-hooks v{installed}: no subcommand given.\n\
                             \n\
                             These hooks are invoked by Claude Code plugins, not run directly.\n\
                             Run 'cadence-hooks --help' to list subcommands, or\n\
                             'cadence-hooks doctor' to audit installed plugin wiring."
                        );
                        process::exit(1);
                    }
                    // Unknown subcommand name (`cadence-hooks future-plugin hook`) or
                    // an unrecognized flag on a known subcommand — a plugin likely
                    // expects a newer build. This path deliberately stays
                    // channel-agnostic (cargo / releases), unlike `doctor`'s
                    // channel-aware advisory: cargo/releases is truthful regardless
                    // of how this binary was installed, so it never degenerates into
                    // a no-op `brew upgrade` (#223) here, where we can't run doctor's
                    // fuller "already current" detection.
                    clap::error::ErrorKind::InvalidSubcommand
                    | clap::error::ErrorKind::UnknownArgument => {
                        let (namespace, subcommand) = argv_head_lossy();
                        log_clap_failopen(installed, e.kind());
                        // A plugin wired to a hook this binary lacks fires on
                        // every matching tool call, and Claude Code shows each
                        // exit 1 as "hook failed". Say it once a day per hook;
                        // later calls pass silently (#1848). Only for an
                        // unknown hook name run with a hook payload on stdin:
                        // a CLI typo (`redact-scan --bad-flag`) or an unknown
                        // flag must fail every time, or a caller reading
                        // "exit 0, empty stderr" as success acts on a run that
                        // never happened.
                        let rate_limited = e.kind() == clap::error::ErrorKind::InvalidSubcommand
                            && stdin_is_hook_payload();
                        if rate_limited
                            && !cadence_hooks_metrics::claim_version_mismatch_notice(
                                installed,
                                namespace.as_deref(),
                                subcommand.as_deref(),
                            )
                        {
                            process::exit(0);
                        }
                        eprintln!(
                            "cadence-hooks v{installed}: unrecognized subcommand or arguments.\n\
                             \n\
                             This usually means a plugin expects a newer version of cadence-hooks.\n\
                             \n\
                             To update:\n\
                             \x20 cargo install --git https://github.com/cameronsjo/cadence-hooks.git\n\
                             \n\
                             Or download the latest release:\n\
                             \x20 https://github.com/cameronsjo/cadence-hooks/releases/latest\n\
                             \n\
                             {repeat}\
                             Underlying error: {e}",
                            repeat = if rate_limited {
                                "This notice shows once a day for this hook; later calls pass silently.\n\n"
                            } else {
                                ""
                            }
                        );
                        process::exit(1);
                    }
                    // `--help` and `--version` are not errors: clap prints them
                    // and exits 0.
                    clap::error::ErrorKind::DisplayHelp
                    | clap::error::ErrorKind::DisplayVersion => e.exit(),
                    // A CLI action (`doctor`, `try`, `metrics cat`, …) is run
                    // by hand or by a script, never as a hook, so its usage
                    // errors keep clap's exit 2.
                    _ if argv_is_cli_action() => e.exit(),
                    // Every other parse error on a hook invocation (a missing
                    // or invalid option value, a non-UTF-8 argument, a missing
                    // required argument) fails open too. clap's own exit is 2,
                    // which a PreToolUse hook reads as a block
                    // (cameronsjo/cadence-hooks#1925).
                    kind => {
                        eprintln!(
                            "cadence-hooks v{installed}: could not parse the arguments \
                             ({kind:?}). This hook will not block your operation.\n\
                             \n\
                             Underlying error: {e}"
                        );
                        log_clap_failopen(installed, kind);
                        process::exit(1);
                    }
                }
            }
        }
    };

    // Selective disable — skip specific hooks by name via CADENCE_DISABLE.
    // Comma-separated list of hook names (e.g., "warn-main-branch,terminology").
    // Set per-project in .claude/settings.json `env` block, or ad-hoc in shell.
    // Emits a one-line stderr notice whenever it disables (or refuses to
    // disable) a hook, so suppression always leaves a trace (#89).
    if let Some(name) = hook_name(&cli.command) {
        match bypass::resolve(name) {
            BypassState::Disabled => {
                record_global_gate(
                    cadence_hooks_core::BypassKind::GlobalDisable,
                    "CADENCE_DISABLE",
                    Some(name),
                );
                eprintln!("⚠️  cadence-hooks: '{name}' disabled via CADENCE_DISABLE");
                process::exit(0);
            }
            BypassState::DisableRefused => {
                // Refuse: the guard still runs (fall through to dispatch).
                eprintln!(
                    "⚠️  cadence-hooks: refusing to disable protected guard '{name}' \
                     via CADENCE_DISABLE (it still runs). Use CADENCE_BYPASS=1 for a \
                     blanket maintenance bypass."
                );
            }
            // `Bypassed` is reachable only through a DISAGREEMENT between the
            // two lists that encode one fact: `is_bypass_exempt`'s argv arms
            // (checked above, ahead of clap) and `bypass::BYPASS_EXEMPT_HOOKS`
            // (read by the resolver called here). A command exempt by argv but
            // absent from the name list arrives with `Bypassed` — it is running
            // in a session the operator asked to be silent, which is exactly
            // the thing a fall-through must not do quietly. So it falls through
            // (the hook runs; refusing here would be a second, undocumented
            // enforcement decision) and leaves a one-line trace naming both
            // lists, the same discipline the disable arms follow (#89). The two
            // drift guards in this file's test module are what keep this arm
            // unreachable in practice.
            BypassState::Bypassed => {
                eprintln!(
                    "⚠️  cadence-hooks: '{name}' is exempt from CADENCE_BYPASS by argv but is \
                     not in bypass::BYPASS_EXEMPT_HOOKS — running it anyway. The two lists \
                     disagree; fix them so this notice stops."
                );
            }
            // `Enforced` is the ordinary case: nothing was asked, the hook
            // runs, and there is nothing to say about it.
            BypassState::Enforced => {}
        }
    }

    // Cloud sessions (CLAUDE_CODE_REMOTE=true): apply the entry's declared
    // remote policy. Ahead of any stdin read, so a self-disabled hook never
    // touches its payload or its machine-local state (cadence-hooks#1197).
    if let Some(name) = hook_name(&cli.command) {
        registry::enforce_remote_policy(name);
    }

    // The canonical registry hook name for the dispatched subcommand, threaded
    // into the logged-dispatch wrapper so `denials.jsonl` records the name that
    // cross-references `registry::HOOKS` / `hookFiredTotal` — not the divergent
    // `Check::name()` (e.g. `terminology`, not `terminology-guard`). `Copy`
    // (`Option<&'static str>`), so binding it here borrows `&cli.command` before
    // the `match` below moves it. `None` for the CLI-action subcommands, which
    // never dispatch a check.
    let canonical_hook = hook_name(&cli.command);

    // Every hook *check* resolves through `check_plan`, the one table the
    // `group` command reads too, so a grouped and a standalone run of the same
    // hook can never dispatch different checks.
    if let Some(plan) = check_plan(&cli.command) {
        dispatch::run_logged_plan(plan, canonical_hook);
    }

    match cli.command {
        Commands::Try {
            namespace,
            subcommand,
            payload,
            show_payload,
        } => {
            process::exit(try_hook::run(
                &namespace,
                &subcommand,
                payload.as_deref(),
                show_payload,
            ));
        }
        Commands::Group { members } => group::run(&members),
        Commands::Antigravity { event, members } => antigravity::run(event, &members),
        Commands::List => {
            print_hook_list();
            process::exit(0);
        }
        Commands::Manifest { format } => {
            print_hook_manifest(format);
            process::exit(0);
        }
        Commands::Configure {
            action:
                Some(ConfigureCommands::Guardrails {
                    owners,
                    repos,
                    yes,
                    show,
                }),
            ..
        } => {
            // Same refusal as the hook-disable wizard below: this writes the
            // allowlist deciding which repos a push or gh write may target, so
            // an incidental agent invocation would silently widen it.
            //
            // It is an ACCIDENT GUARD, not a capability boundary — worth saying
            // plainly so the point is not re-derived at every review.
            // `CLAUDECODE` is a plain env var an agent can clear in one Bash
            // call (this estate's own docs instruct `CLAUDECODE= claude …`),
            // and nothing guards the user settings file against the Write tool
            // either. That matches this repo's stated threat model: accidents,
            // not a hostile agent. `--show` is read-only and stays available.
            if under_claude_code() && !show {
                eprintln!(
                    "cadence-hooks: `configure guardrails` is disabled under Claude Code.\n\
                     \n\
                     It writes CADENCE_ALLOWED_OWNERS — the allowlist deciding which repos\n\
                     pushes and gh writes are permitted against — so it is not something an\n\
                     agent should change on your behalf.\n\
                     \n\
                     Run it yourself from a terminal:\n\
                     \n\
                     \x20   cadence-hooks configure guardrails\n\
                     \n\
                     Or use `configure guardrails --show` to see the current values."
                );
                process::exit(1);
            }
            configure_guardrails::run(owners, repos, yes, show);
        }
        Commands::Configure { list, action: None } => {
            // Under Claude Code, refuse the interactive wizard — it edits settings.json
            // and would let the agent silently disable guardrails. `--list` is read-only
            // and stays available for visibility.
            if under_claude_code() && !list {
                eprintln!(
                    "cadence-hooks: `configure` is disabled under Claude Code.\n\
                     \n\
                     This would let the agent edit .claude/settings.json and disable hooks.\n\
                     Run it yourself from a terminal, or use `configure --list` to see\n\
                     current state."
                );
                process::exit(1);
            }
            configure::run(list, HOOKS);
        }
        Commands::Doctor {
            root,
            quiet,
            json,
            prune,
            apply,
            keep_newest,
            older_than,
        } => {
            let limits = doctor::PruneLimits {
                keep_newest,
                older_than_secs: older_than,
            };
            process::exit(doctor::run(root.as_deref(), quiet, json, prune, apply, limits).into());
        }
        Commands::MigrateConfig => {
            process::exit(migrate::run().into());
        }
        Commands::Cadence(cmd) => match cmd {
            CadenceCommands::RecordPolish {
                repo_root,
                branch,
                scope,
                arm,
                arm_model,
                arm_report,
                fresh,
                skip,
            } => {
                // Exit only on a nonzero code; the success path keeps falling
                // through to main's own exit. `run_record` returns 0 when a
                // marker was written, 1 when the environment prevented the
                // record and nothing was written (not a repo, detached HEAD,
                // write failed — cadence-hooks#801), and 2 on a usage error
                // (`--scope`, `--branch` — cadence-hooks#775, #801). This is a
                // CLI action, not a hook, so a nonzero exit gates no tool call.
                let code = cadence_hooks_cadence::record_polish::run_record(
                    repo_root, branch, scope, arm, arm_model, arm_report, fresh, skip,
                );
                if code != 0 {
                    process::exit(code.into());
                }
            }
            CadenceCommands::RecordScrub { file } => {
                // CLI action: 0 recorded, 1 nothing recorded (unreadable file,
                // degraded marker dir, write failed). Gates no tool call.
                let code = cadence_hooks_cadence::record_scrub::run_record(&file);
                if code != 0 {
                    process::exit(code.into());
                }
            }
            CadenceCommands::RedactScan {
                file,
                audience,
                repo,
                init,
                status,
                validate_config,
            } => {
                if validate_config {
                    process::exit(
                        cadence_hooks_cadence::redact_external_content::run_validate_config()
                            .into(),
                    );
                }
                if status {
                    process::exit(
                        cadence_hooks_cadence::redact_external_content::run_status().into(),
                    );
                }
                process::exit(
                    cadence_hooks_cadence::redact_external_content::run_scan_to(
                        file, audience, repo, init,
                    )
                    .into(),
                );
            }
            // Hook checks dispatched above, through `check_plan`.
            _ => unreachable!("check subcommands dispatch through check_plan"),
        },
        Commands::Guardrails(cmd) => match cmd {
            GuardrailsCommands::DismissMainBranchWarn { for_, reason } => {
                finish_dismiss(
                    cadence_hooks_guardrails::dismiss_main_branch_warn::perform_dismiss(
                        &for_,
                        reason.as_deref(),
                    ),
                );
            }
            GuardrailsCommands::DismissEnforceWorktree { for_, reason, repo } => {
                finish_dismiss(
                    cadence_hooks_guardrails::dismiss_enforce_worktree::perform_dismiss(
                        &for_,
                        reason.as_deref(),
                        repo,
                    ),
                );
            }
            // Hook checks dispatched above, through `check_plan`.
            _ => unreachable!("check subcommands dispatch through check_plan"),
        },
        Commands::Rules(_) => unreachable!("every Rules subcommand dispatches through check_plan"),
        Commands::Obsidian(_) => {
            unreachable!("every Obsidian subcommand dispatches through check_plan")
        }
        Commands::Metrics(cmd) => match cmd {
            MetricsCommands::Snapshot => dispatch::run_logged_logger(
                &cadence_hooks_metrics::Snapshot,
                registry::sample_for("metrics", "snapshot"),
                canonical_hook,
            ),
            MetricsCommands::LogCommit { prices } => dispatch::run_logged_logger(
                &cadence_hooks_metrics::LogCommit {
                    prices_path: prices,
                },
                registry::sample_for("metrics", "log-commit"),
                canonical_hook,
            ),
            MetricsCommands::LogSubagent => dispatch::run_logged_logger(
                &cadence_hooks_metrics::LogSubagent,
                registry::sample_for("metrics", "log-subagent"),
                canonical_hook,
            ),
            MetricsCommands::LogSession { prices } => dispatch::run_logged_logger(
                &cadence_hooks_metrics::LogSession {
                    prices_path: prices,
                },
                registry::sample_for("metrics", "log-session"),
                canonical_hook,
            ),
            MetricsCommands::LogSessionStart => dispatch::run_logged_logger(
                &cadence_hooks_metrics::LogSessionStart,
                registry::sample_for("metrics", "log-session-start"),
                canonical_hook,
            ),
            MetricsCommands::LogPolishNudge => dispatch::run_logged_logger(
                &cadence_hooks_metrics::LogPolishNudge,
                registry::sample_for("metrics", "log-polish-nudge"),
                canonical_hook,
            ),
            MetricsCommands::LogAskUserQuestion => dispatch::run_logged_logger(
                &cadence_hooks_metrics::LogAskUserQuestion,
                registry::sample_for("metrics", "log-ask-user-question"),
                canonical_hook,
            ),
            MetricsCommands::LogSkill => dispatch::run_logged_logger(
                &cadence_hooks_metrics::LogSkill,
                registry::sample_for("metrics", "log-skill"),
                canonical_hook,
            ),
            MetricsCommands::Grade {
                transcript,
                session_id,
                prices,
            } => {
                process::exit(
                    cadence_hooks_metrics::session_grade::run_grade(transcript, session_id, prices)
                        .into(),
                );
            }
            MetricsCommands::Price {
                transcript,
                json: _,
                prices,
            } => {
                process::exit(
                    cadence_hooks_metrics::price_transcript::run_price(
                        &transcript,
                        prices.as_deref(),
                    )
                    .into(),
                );
            }
            MetricsCommands::Rotate {
                quarantine_test_rows,
                dry_run,
            } => {
                let dir = cadence_hooks_metrics::metrics_dir();
                process::exit(
                    if quarantine_test_rows {
                        cadence_hooks_metrics::rotate::run_quarantine_cli(&dir, dry_run)
                    } else {
                        cadence_hooks_metrics::rotate::run_rotate_cli(&dir)
                    }
                    .into(),
                );
            }
            MetricsCommands::Cat {
                ledger,
                since,
                include_test_rows,
            } => {
                process::exit(
                    cadence_hooks_metrics::ledger_cat::run_cat_cli(
                        &cadence_hooks_metrics::metrics_dir(),
                        &ledger,
                        since.as_deref(),
                        include_test_rows,
                    )
                    .into(),
                );
            }
            // Hook checks dispatched above, through `check_plan`.
            _ => unreachable!("check subcommands dispatch through check_plan"),
        },
        Commands::Session(cmd) => match cmd {
            // End/BackstopRecord run through the logged dispatcher so
            // the #271 subprocess deadline is armed (they spawn git) and its
            // degradation rows have an emission path — core cannot reach the
            // metrics crate to report a deadline hit itself.
            SessionCommands::End => dispatch::run_logged_logger(
                &cadence_hooks_session::end::End,
                registry::sample_for("session", "end"),
                canonical_hook,
            ),
            SessionCommands::BackstopRecord => dispatch::run_logged_logger(
                &cadence_hooks_session::backstop::BackstopRecord,
                registry::sample_for("session", "backstop-record"),
                canonical_hook,
            ),
            SessionCommands::Declare {
                intent,
                touching,
                session_id,
            } => {
                cadence_hooks_session::cli::run_declare(intent, touching, session_id);
            }
            SessionCommands::Status => {
                process::exit(cadence_hooks_session::cli::run_status().into());
            }
            SessionCommands::Plans => {
                process::exit(cadence_hooks_session::cli::run_plans().into());
            }
            // Hook checks dispatched above, through `check_plan`.
            _ => unreachable!("check subcommands dispatch through check_plan"),
        },
    }
}

/// Finish a `dismiss-*` CLI action. On success, record the `bypass_armed` event
/// (the binary owns the metrics writer — this keeps the guardrails crate
/// metrics-free, mirroring the used-at-seam pattern in [`dispatch`]) and print
/// the confirmation before exiting 0. On a handled error — already reported to
/// stderr by `perform_dismiss` — exit 1. The armed write is fire-and-forget
/// inside [`cadence_hooks_metrics::log_bypass`]: a failure never affects the exit.
fn finish_dismiss(result: Result<cadence_hooks_guardrails::snooze_meta::DismissArmed, ()>) -> ! {
    match result {
        Ok(armed) => {
            cadence_hooks_metrics::log_bypass(cadence_hooks_metrics::BypassEvent::armed(
                armed.guard_hook,
                armed.mechanism,
                armed.reason.as_deref(),
                armed.session_id.as_deref(),
                armed.repo_root.as_deref(),
                armed.armed_at,
                armed.expires_at,
            ));
            cadence_hooks_core::outln!("{}", armed.confirmation);
            std::process::exit(0);
        }
        Err(()) => std::process::exit(1),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn argv_hook_label_keeps_only_kebab_tokens() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            argv_hook_label(&a(&["cadence", "git-safety"])).as_deref(),
            Some("cadence git-safety")
        );
        // A path or flag stops the label rather than reaching the ledger.
        assert_eq!(
            argv_hook_label(&a(&["cadence", "/secret/x"])).as_deref(),
            Some("cadence")
        );
        assert_eq!(argv_hook_label(&a(&["--flag"])), None);
        assert_eq!(argv_hook_label(&a(&[])), None);
    }

    use super::*;

    #[test]
    fn panic_row_error_keeps_literal_and_withholds_formatted_payloads() {
        let loc = std::panic::Location::caller();
        let literal: &str = "static message";
        assert_eq!(
            panic_row_error(&literal, Some(loc)),
            format!("static message (at {}:{})", loc.file(), loc.line())
        );
        let formatted = String::from("CNRY959ZQ");
        let row = panic_row_error(&formatted, None);
        assert_eq!(row, "panic message withheld (formatted, 9 chars)");
        assert_eq!(panic_row_error(&7_u8, None), "unknown panic");
    }

    /// cadence-hooks#990: stderr keeps the message, bounded and sanitized, and
    /// always keeps the location. (payload, expected text before the location)
    #[test]
    fn panic_stderr_text_is_sanitized_capped_and_keeps_the_location() {
        let loc = std::panic::Location::caller();
        let at = format!(" (at {}:{})", loc.file(), loc.line());
        let long = "x".repeat(PANIC_STDERR_MAX + 50);
        let cases: Vec<(Box<dyn std::any::Any + Send>, String)> = vec![
            (Box::new("static message"), "static message".to_string()),
            (
                Box::new(String::from("line one\nforged: line\x1b[31m")),
                "line one forged: line [31m".to_string(),
            ),
            (
                Box::new(String::from("abc\u{202E}def")),
                "abc def".to_string(),
            ),
            (
                Box::new(long.clone()),
                format!("{}…", "x".repeat(PANIC_STDERR_MAX)),
            ),
            (Box::new(7_u8), "unknown panic".to_string()),
        ];
        for (payload, expected) in &cases {
            let text = panic_stderr_text(payload.as_ref(), Some(loc));
            assert_eq!(text, format!("{expected}{at}"));
            assert!(!text.chars().any(char::is_control), "{text:?}");
        }
        assert_eq!(panic_stderr_text(&"m", None), "m");
    }

    #[test]
    fn configure_guardrails_is_exempt_from_the_maintenance_bypass() {
        assert!(is_bypass_exempt(Some("configure"), Some("guardrails")));
        assert!(is_bypass_exempt(Some("configure"), None));
        assert!(is_bypass_exempt(Some("doctor"), None));
        assert!(is_bypass_exempt(Some("session"), Some("status")));
        // `session plans` is the tier-2 view of the SessionStart plan pointer:
        // a read-only CLI action, and a bypass that silently printed nothing
        // would read as "no plans in flight" rather than "the command never ran".
        assert!(is_bypass_exempt(Some("session"), Some("plans")));
        assert!(!is_bypass_exempt(Some("session"), Some("nudge-afk-gap")));
        // The one enforcement-path hook in the set (cadence-hooks#927).
        assert!(is_bypass_exempt(
            Some("guardrails"),
            Some("enforcement-status")
        ));
    }

    #[test]
    fn enforcement_hooks_are_not_exempt_from_the_maintenance_bypass() {
        assert!(!is_bypass_exempt(
            Some("guardrails"),
            Some("guard-push-remote")
        ));
        // A protected guard in the same namespace as the exempt status check:
        // goes red if the `enforcement-status` arm is ever widened to the
        // whole `guardrails` namespace.
        assert!(!is_bypass_exempt(
            Some("guardrails"),
            Some("guard-sops-decrypt")
        ));
        // Position, not presence: an argument spelled like an exempt command
        // must not buy an exemption.
        assert!(!is_bypass_exempt(Some("cadence"), Some("configure")));
    }

    /// Two lists encode one fact — `bypass::BYPASS_EXEMPT_HOOKS` (name-keyed,
    /// read by the resolver) and `is_bypass_exempt`'s argv arms (position-keyed,
    /// checked first, before clap). This is the first of two guards holding them
    /// together, and it covers the direction that loses the exemption: a name
    /// the resolver exempts whose command still exits at the argv check never
    /// runs at all, so the report it exists to produce silently disappears.
    #[test]
    fn every_name_exempt_hook_is_also_exempt_by_argv() {
        assert!(
            !bypass::BYPASS_EXEMPT_HOOKS.is_empty(),
            "an empty exemption list would make this test assert nothing"
        );
        for name in bypass::BYPASS_EXEMPT_HOOKS {
            let namespace = HOOKS
                .iter()
                .find(|hook| hook.name == *name)
                .unwrap_or_else(|| panic!("'{name}' is bypass-exempt but names no registered hook"))
                .namespace;
            assert!(
                is_bypass_exempt(Some(namespace), Some(name)),
                "'{namespace} {name}' is in BYPASS_EXEMPT_HOOKS but is_bypass_exempt refuses it — \
                 the process would exit before the hook ran"
            );
        }
    }

    /// The opposite direction, and the one with teeth: an argv arm widened
    /// beyond the name list lets a hook RUN during a blanket bypass with
    /// nothing reporting it. The `Bypassed` arm in `main` prints a notice for
    /// exactly this disagreement; this test is what stops it shipping.
    #[test]
    fn no_hook_is_exempt_by_argv_unless_the_name_list_says_so() {
        for hook in HOOKS {
            if bypass::BYPASS_EXEMPT_HOOKS.contains(&hook.name) {
                continue;
            }
            assert!(
                !is_bypass_exempt(Some(hook.namespace), Some(hook.name)),
                "'{} {}' is exempt from CADENCE_BYPASS by argv but is not in \
                 bypass::BYPASS_EXEMPT_HOOKS — it would run during a blanket bypass while \
                 `list` and `doctor` report it as bypassed",
                hook.namespace,
                hook.name
            );
        }
    }

    /// The rendering cross-check: `list` builds every row's suffix from
    /// `resolve_from`, so an exempt hook reading `(disabled)` under a blanket
    /// bypass means the resolver exemption is gone and every surface is now
    /// claiming the detector is off while it runs.
    #[test]
    fn an_exempt_hook_is_never_listed_as_disabled_under_a_bypass() {
        for name in bypass::BYPASS_EXEMPT_HOOKS {
            let state = bypass::resolve_from(Some("1"), None, name);
            assert_ne!(
                state.list_suffix(),
                " (disabled)",
                "'{name}' renders as disabled under CADENCE_BYPASS=1 but still runs: {state:?}"
            );
        }
    }

    /// `configure guardrails` parses, and its flags land where the dispatch
    /// arm reads them.
    #[test]
    fn configure_guardrails_flags_parse() {
        let cli = Cli::command();
        let matches = cli
            .try_get_matches_from([
                "cadence-hooks",
                "configure",
                "guardrails",
                "--owners",
                "cameronsjo",
                "acme",
                "--repos",
                "other/tool",
                "--yes",
            ])
            .expect("configure guardrails parses");
        let parsed = Cli::from_arg_matches(&matches).expect("into Cli");

        match parsed.command {
            Commands::Configure {
                action:
                    Some(ConfigureCommands::Guardrails {
                        owners,
                        repos,
                        yes,
                        show,
                    }),
                ..
            } => {
                assert_eq!(owners, vec!["cameronsjo".to_string(), "acme".to_string()]);
                assert_eq!(repos, vec!["other/tool".to_string()]);
                assert!(yes);
                assert!(!show);
            }
            _ => panic!("expected Configure/Guardrails"),
        }
    }

    /// Bare `configure` keeps its existing shape — the hook-disable wizard.
    #[test]
    fn bare_configure_still_takes_list_and_no_action() {
        let matches = Cli::command()
            .try_get_matches_from(["cadence-hooks", "configure", "--list"])
            .expect("configure --list parses");
        let parsed = Cli::from_arg_matches(&matches).expect("into Cli");

        match parsed.command {
            Commands::Configure { list, action } => {
                assert!(list);
                assert!(action.is_none());
            }
            _ => panic!("expected Configure"),
        }
    }

    /// The registry must mirror clap's dispatch exactly — both directions.
    ///
    /// This is the mechanical enforcement of "single source of truth"
    /// (issue #39 P1): it is filesystem-independent, so it runs on every
    /// bare-checkout `cargo test`, unlike the hooks.json audit test which
    /// skips when sibling plugin dirs are absent.
    /// Every hook check reports under the event its registry entry declares.
    /// `try`, `list`, and the manifest read the registry; the binary emits
    /// what `check_plan` says. This keeps the two equal without reading
    /// source text.
    #[test]
    fn check_plan_events_match_the_registry() {
        let mut checked = 0;
        for hook in HOOKS {
            let Ok(cli) = Cli::try_parse_from(["cadence-hooks", hook.namespace, hook.name]) else {
                continue;
            };
            let Some(plan) = check_plan(&cli.command) else {
                continue;
            };
            assert_eq!(
                Some(plan.event()),
                hook.event(),
                "{} {}: check_plan dispatches under {:?}, registry says {:?}",
                hook.namespace,
                hook.name,
                plan.event(),
                hook.event()
            );
            checked += 1;
        }
        assert!(
            checked > 50,
            "only {checked} checks resolved; the scan is vacuous"
        );
    }

    #[test]
    fn registry_matches_clap_dispatch() {
        let cli = Cli::command();
        // The one grouping subcommand that is a wizard, not a hook namespace.
        const NON_HOOK_PARENTS: [&str; 1] = ["configure"];
        let namespaces: Vec<&str> = cli
            .get_subcommands()
            .filter(|sc| sc.has_subcommands())
            .map(|sc| sc.get_name())
            .filter(|n| !NON_HOOK_PARENTS.contains(n))
            .collect();
        assert!(
            !namespaces.is_empty(),
            "derived namespace set is empty — registry_matches_clap_dispatch would \
             pass vacuously with no subcommands to check"
        );
        for parent in NON_HOOK_PARENTS {
            let parent_cmd = cli.find_subcommand(parent).unwrap_or_else(|| {
                panic!("NON_HOOK_PARENTS entry '{parent}' is not a clap subcommand")
            });
            assert!(
                parent_cmd.has_subcommands(),
                "NON_HOOK_PARENTS entry '{parent}' no longer groups subcommands — \
                 it may have been renamed or flattened; update the exclusion list"
            );
        }
        // clap subcommands that are CLI actions, not hooks (no hooks.json wiring).
        let non_hooks = [
            "dismiss-main-branch-warn",
            "dismiss-enforce-worktree",
            "declare",
            "status",
            "plans",
            "record-polish",
            "record-scrub",
            "redact-scan",
            "grade",
            "price",
            "rotate",
            "cat",
        ];
        for skipped in non_hooks {
            let is_real_subcommand = namespaces.iter().any(|ns| {
                cli.find_subcommand(ns)
                    .is_some_and(|ns_cmd| ns_cmd.find_subcommand(skipped).is_some())
            });
            assert!(
                is_real_subcommand,
                "non_hooks entry '{skipped}' is not a clap subcommand of any \
                 namespace — stale exemption"
            );
        }

        let mut clap_pairs: Vec<(String, String)> = Vec::new();
        for ns in &namespaces {
            let ns_cmd = cli
                .find_subcommand(ns)
                .unwrap_or_else(|| panic!("namespace '{ns}' should exist in clap"));
            for sub in ns_cmd.get_subcommands() {
                let name = sub.get_name().to_string();
                if !non_hooks.contains(&name.as_str()) {
                    clap_pairs.push((ns.to_string(), name));
                }
            }
        }

        // Direction 1: every dispatchable clap subcommand has a registry entry.
        for (ns, sub) in &clap_pairs {
            assert!(
                registry::is_known(ns, sub),
                "clap subcommand '{ns} {sub}' is dispatchable but missing from \
                 registry::HOOKS — list/doctor/configure won't know it exists"
            );
        }

        // Direction 2: every registry entry is a dispatchable clap subcommand.
        for hook in HOOKS {
            assert!(
                clap_pairs
                    .iter()
                    .any(|(ns, sub)| ns == hook.namespace && sub == hook.name),
                "registry entry '{} {}' has no clap subcommand — it's listed but not dispatchable",
                hook.namespace,
                hook.name
            );
        }
    }

    #[test]
    fn fast_parse_matches_clap_for_every_registered_hook() {
        for hook in HOOKS {
            let fast = parse_plain_hook_command(hook.namespace, hook.name).unwrap_or_else(|| {
                panic!(
                    "registered hook '{} {}' missing from parse_plain_hook_command",
                    hook.namespace, hook.name
                )
            });
            let clap = Cli::try_parse_from(["cadence-hooks", hook.namespace, hook.name])
                .unwrap_or_else(|e| {
                    panic!(
                        "registered hook '{} {}' failed clap parse: {e}",
                        hook.namespace, hook.name
                    )
                });
            assert_eq!(hook_name(&fast), hook_name(&clap.command));
            assert_eq!(hook_name(&fast), Some(hook.name));
            match (check_plan(&fast), check_plan(&clap.command)) {
                (Some(fp), Some(cp)) => {
                    assert_eq!(fp.event(), cp.event());
                }
                (None, None) => {}
                (f, c) => panic!(
                    "'{} {}': fast check_plan ({}) disagreed with clap ({})",
                    hook.namespace,
                    hook.name,
                    f.is_some(),
                    c.is_some()
                ),
            }
        }
    }

    #[test]
    fn fast_parse_handles_group_and_falls_back_for_flags_and_cli_actions() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

        // Group with specs fast-paths without clap.
        let grouped = try_fast_parse(&s(&[
            "group",
            "cadence/terminology",
            "rules/security-patterns",
        ]))
        .expect("group with specs should fast-path");
        match grouped.command {
            Commands::Group { members } => {
                assert_eq!(
                    members,
                    vec![
                        "cadence/terminology".to_string(),
                        "rules/security-patterns".to_string()
                    ]
                );
            }
            _ => panic!("expected Commands::Group"),
        }

        // Plain 2-arg hook fast-paths.
        assert!(try_fast_parse(&s(&["cadence", "terminology"])).is_some());
        assert!(try_fast_parse(&s(&["metrics", "log-commit"])).is_some());

        // Flags, help, version, bare group, unknown args, and CLI actions fall back to clap.
        for fallback in [
            &["--help"][..],
            &["-h"],
            &["--version"],
            &["-V"],
            &["cadence", "--help"],
            &["cadence", "-h"],
            &["cadence", "terminology", "--help"],
            &["cadence", "guard-held-close", "--ledger", "/tmp/l"],
            &["cadence", "no-such-hook"],
            &["group"],
            &["group", "--help"],
            &["group", "-h"],
            &["group", "cadence/terminology", "--unknown"],
            &["group", "--", "cadence/terminology"],
            &["metrics", "grade"],
            &["session", "status"],
            &["list"],
            &["doctor"],
            &["configure"],
        ] {
            assert!(
                try_fast_parse(&s(fallback)).is_none(),
                "{fallback:?} must fall back to clap"
            );
        }
    }
}
