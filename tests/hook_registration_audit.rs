//! Audit test: cross-references binary subcommands against plugin hooks.json files.
//!
//! Catches drift between what the binary offers and what plugins actually wire up:
//! - Subcommands built but never registered in any hooks.json
//! - hooks.json entries referencing subcommands that don't exist in the binary
//! - Bash-matcher hooks missing an `if` filter (process spawn on every command)
//! - Cross-plugin hooks (plugin X dispatching plugin Y's subcommand)
//! - User-level settings.json duplicating hooks that plugins already provide
//!   (read from `tests/fixtures/settings-home`; `CADENCE_AUDIT_LIVE_SETTINGS=1`
//!   audits the real `~/.claude/settings.json` instead)

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Which tier of [`resolved_workspace_root`] answered.
///
/// Recorded because only `GitCommonDir` has actually *looked* for the
/// workspace: `Override` was asserted by an operator and `ManifestParent` is a
/// guess, so neither may quietly license a skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootSource {
    Override,
    GitCommonDir,
    ManifestParent,
}

/// The workspace parent directory — where the sibling `cadence` monorepo
/// checkout (and any surviving pre-consolidation standalone checkout) lives
/// alongside this repo. Shared by every audit that cross-checks a sibling
/// plugin.
///
/// Resolution order:
///
/// 1. `CADENCE_AUDIT_WORKSPACE_ROOT` — explicit override, for pointing the
///    resolver at a fixture directory.
/// 2. The grandparent of git's *common* dir. `CARGO_MANIFEST_DIR` inside a
///    linked worktree (`~/wt/<name>`) has no plugin siblings at all, so a
///    manifest-relative answer would make every cross-repo assertion skip in
///    exactly the tree a developer is working in. `--git-common-dir` always
///    resolves to the *primary* checkout's `.git`, so its grandparent is the
///    real workspace root from a worktree and from the primary checkout alike.
/// 3. `CARGO_MANIFEST_DIR`'s parent — the pre-existing behavior, kept so a
///    non-git build still resolves to something. It may not skip: see
///    [`PluginScan::verdict`].
fn workspace_root() -> PathBuf {
    resolved_workspace_root().0
}

fn resolved_workspace_root() -> (PathBuf, RootSource) {
    if let Some(root) = std::env::var_os("CADENCE_AUDIT_WORKSPACE_ROOT") {
        return (PathBuf::from(root), RootSource::Override);
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    match git_common_dir_workspace_root(&manifest_dir) {
        Some(root) => (root, RootSource::GitCommonDir),
        None => (
            manifest_dir
                .parent()
                .expect("cadence-hooks should be inside its workspace")
                .to_path_buf(),
            RootSource::ManifestParent,
        ),
    }
}

/// `<primary checkout>/.git` -> `<primary checkout>` -> `<workspace root>`.
///
/// `None` when git is missing, the command fails (an older git without
/// `--path-format`, or a non-repository build), or the reported path has too
/// few components to take two parents.
fn git_common_dir_workspace_root(manifest_dir: &Path) -> Option<PathBuf> {
    let output = Command::new("git")
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .current_dir(manifest_dir)
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let git_dir = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    Some(git_dir.parent()?.parent()?.to_path_buf())
}

/// All valid `<plugin> <subcommand>` pairs the binary accepts.
/// Discovered by running `cadence-hooks <plugin> --help` for each plugin group.
fn binary_subcommands() -> BTreeSet<String> {
    let bin = env!("CARGO_BIN_EXE_cadence-hooks");
    let plugins = [
        "cadence",
        "guardrails",
        "rules",
        "obsidian",
        "metrics",
        "session",
    ];
    let mut commands = BTreeSet::new();

    for plugin in plugins {
        let output = Command::new(bin)
            .args([plugin, "--help"])
            .output()
            .unwrap_or_else(|e| panic!("failed to run `{bin} {plugin} --help`: {e}"));

        let stdout = String::from_utf8_lossy(&output.stdout);
        // clap help layout: about text, "Usage:", then a "Commands:" section,
        // then "Options:". Only lines inside the Commands section name
        // subcommands — the about text can contain hyphenated words (e.g.
        // "Multi-session coordination hooks") that would otherwise parse as
        // subcommand names.
        let mut in_commands = false;
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("Commands:") {
                in_commands = true;
                continue;
            }
            if !in_commands {
                continue;
            }
            if trimmed.starts_with("Options:") {
                break;
            }
            if trimmed.is_empty() || trimmed.starts_with('-') {
                continue;
            }
            if let Some(subcmd) = trimmed.split_whitespace().next() {
                // Skip clap's built-in "help" subcommand
                if subcmd == "help" {
                    continue;
                }
                if subcmd.contains('-') || subcmd.chars().all(|c| c.is_ascii_lowercase()) {
                    commands.insert(format!("{plugin} {subcmd}"));
                }
            }
        }
    }

    assert!(
        commands.len() > 10,
        "expected at least 10 subcommands, found {}: {commands:?}",
        commands.len()
    );
    commands
}

/// The `<plugin> <subcommand>` pairs that are actual *hooks* — the subset of
/// [`binary_subcommands`] that hooks.json is expected to wire.
///
/// Parsed from `cadence-hooks list`, which renders `registry.rs::HOOKS`, the
/// declared single source of truth for hook wiring. User-facing CLI actions
/// (`session declare`/`status`, `guardrails dismiss-*`, `cadence
/// record-polish`, `list`/`doctor`/…) are absent from the registry by
/// construction — `hook_name()` in `src/main.rs` returns `None` for each — so
/// deriving the set from `list` needs no hand-maintained exclusion const, and
/// cannot drift when the next CLI action lands.
fn binary_hooks() -> BTreeSet<String> {
    let bin = env!("CARGO_BIN_EXE_cadence-hooks");
    let output = Command::new(bin)
        .arg("list")
        .output()
        .unwrap_or_else(|e| panic!("failed to run `{bin} list`: {e}"));

    let hooks = parse_hook_list(&String::from_utf8_lossy(&output.stdout));

    assert!(
        hooks.len() > 10,
        "expected at least 10 registered hooks from `cadence-hooks list`, found {}: {hooks:?}",
        hooks.len()
    );
    hooks
}

/// Parse `cadence-hooks list` output into `<plugin> <hook>` pairs.
///
/// Layout: a bare `<plugin>:` group header at column 0, then one indented line
/// per hook whose first whitespace-delimited token is the hook name. The other
/// column-0 lines the command can emit — the `CADENCE_BYPASS=1` banner and the
/// trailing `Disabled via CADENCE_DISABLE: …` summary — both contain
/// whitespace, so requiring a header to be a single bare token ending in `:`
/// excludes them and clears the group so their following lines can't be
/// misattributed.
fn parse_hook_list(stdout: &str) -> BTreeSet<String> {
    let mut hooks = BTreeSet::new();
    let mut plugin = String::new();

    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }

        if !line.starts_with(char::is_whitespace) {
            plugin = line
                .strip_suffix(':')
                .filter(|name| !name.is_empty() && !name.contains(char::is_whitespace))
                .unwrap_or("")
                .to_string();
            continue;
        }

        if plugin.is_empty() {
            continue;
        }
        if let Some(name) = line.split_whitespace().next() {
            hooks.insert(format!("{plugin} {name}"));
        }
    }

    hooks
}

#[derive(Debug)]
struct HookRef {
    /// The full `<plugin> <subcommand>` string (e.g., "guardrails warn-untracked")
    command: String,
    /// The plugin group from the command (e.g., "guardrails")
    plugin: String,
    /// The expected plugin for this directory
    expected_plugin: String,
    /// Whether this hook has a matcher of "Bash"
    is_bash_matcher: bool,
    /// The matcher string of the block this hook was declared in (`""` when
    /// the block has none). Read by the multi-matcher pin table.
    matcher: String,
    /// Whether this hook has an `if` filter
    has_if_filter: bool,
    /// True when this ref rides inside a `group` entry that already contains at
    /// least one [`INTENTIONAL_UNFILTERED_BASH_HOOKS`] anchor, so adding it
    /// spawns zero extra processes on Bash calls.
    shares_unfiltered_group_anchor: bool,
    /// The hook event type from hooks.json (e.g., "PreToolUse", "PostToolUse")
    event_type: String,
    /// Which matcher block inside `event_type` this hook was declared in.
    ///
    /// The registration fan-out behind claude-configurations#472 is *within*
    /// one block: the same command listed N times under one matcher, each entry
    /// carrying a different `if:` glob. Counting per event alone would miss
    /// that, and counting across blocks would flag the legitimate case of one
    /// command wired under two different matchers.
    matcher_index: usize,
}

/// Where the `cadence` monorepo keeps its plugins, relative to the workspace
/// root. The canonical layout since the 2026-06-28 consolidation.
const MONOREPO_PLUGINS_PREFIX: &str = "cadence/plugins";

/// This audit reads a developer's *working tree*, not a pinned artifact, so a
/// stale sibling checkout produces confident false findings. Every assertion
/// that compares against a sibling manifest carries this.
const STALE_CHECKOUT_HINT: &str = "This audit reads the sibling cadence checkout's working tree — \
     verify it is current (`git -C <workspace-root>/cadence status -sb`) before \
     treating this as registration drift.";

/// Plugin directories that dispatch to the cadence-hooks binary via run-cadence-hooks.sh.
/// (dir_name, expected_plugin_group)
const BINARY_PLUGIN_DIRS: &[(&str, &str)] = &[
    ("cadence", "cadence"),
    ("cadence-guardrails", "guardrails"),
    ("cadence-metrics", "metrics"),
    // Its single hook, `obsidian trash-guard`, dispatches through
    // `run-cadence-hooks.sh` exactly like every other entry here. It sat in
    // SHELL_PLUGIN_DIRS long after that stopped being true, so its hooks.json
    // was never scanned — which is why an allowlist row for a supposed
    // "obsidian trash-guard" fan-out could never have taken effect
    // (cameronsjo/cadence-hooks#794).
    ("cadence-obsidian", "obsidian"),
    ("cadence-rules", "rules"),
];

/// Plugin directories that still use shell script wrappers (not yet migrated to binary).
/// These are tracked so the "all subcommands registered" test knows they exist.
///
/// Empty since `cadence-obsidian` moved to [`BINARY_PLUGIN_DIRS`]: every plugin
/// that wires a cadence-hooks subcommand now dispatches the binary. The const
/// stays as the exemption mechanism for the next plugin that lands ahead of its
/// binary migration.
const SHELL_PLUGIN_DIRS: &[(&str, &str)] = &[];

/// Plugin groups whose consuming plugin repo does not exist yet. Their hook
/// subcommands are expected to be unregistered until the plugin lands —
/// remove the entry in the plugin's wiring PR.
/// (group, tracking_reference)
///
/// Currently empty: the `session` group is now wired entirely from the
/// always-on `cadence` plugin (see INTENTIONAL_CROSS_PLUGIN_HOOKS below);
/// cadence-canon, which used to own it, is retired.
const PENDING_PLUGIN_GROUPS: &[(&str, &str)] = &[];

/// Individual hooks whose plugin group *is* wired but whose own hooks.json entry
/// lands in a separate, later PR. Unlike [`PENDING_PLUGIN_GROUPS`], the exemption
/// cannot key off directory existence — the plugin directory is present and
/// wiring every other hook in the group — so each entry is held by hand and
/// removed in the wiring PR named beside it.
///
/// A hook belongs here only while it is deliberately inert: registered in the
/// binary so the wiring PR has something to point at, and reaching no event
/// until that PR lands.
/// (`<plugin> <subcommand>`, tracking_reference)
const PENDING_WIRING_HOOKS: &[(&str, &str)] = &[
    (
        "obsidian vault-git-guard",
        "CAM-1949: dotfiles settings.json wiring PR",
    ),
    // UserPromptSubmit wiring on the cadence plugin follows in a cadence PR.
    (
        "session nudge-context",
        "cameronsjo/cadence-hooks#1739: cadence wiring PR",
    ),
    // UserPromptSubmit wiring on the cadence plugin follows in a cadence PR.
    ("session nudge-desk-watch", "CAM-2555: cadence wiring PR"),
    (
        "guardrails warn-shell-gate-traps",
        "cameronsjo/cadence-hooks#1567: cadence-guardrails wiring PR",
    ),
    (
        "guardrails warn-post-provenance",
        "cameronsjo/cadence-hooks#1966: cadence-guardrails wiring PR",
    ),
    (
        "cadence warn-term-source-write",
        "cameronsjo/cadence-hooks#1778: cadence wiring PR",
    ),
];

/// Bash-matcher hooks that intentionally inspect every command (no `if` filter).
/// These run broad pattern matching internally and can't be narrowed to a single glob.
///
/// "Bash matcher" means the matcher *fires on* a Bash call — see
/// [`matcher_matches_bash`]. It used to mean the literal string `"Bash"`, which
/// is why the last two entries are new: a regex alternation and a `*` wildcard
/// both spawn a process on every Bash command while reading as "not a Bash
/// matcher" to the old predicate.
const INTENTIONAL_UNFILTERED_BASH_HOOKS: &[&str] = &[
    "cadence git-safety",            // catches force-push, reset --hard, etc.
    "cadence prevent-secret-writes", // catches writes to .env, credentials, etc.
    "cadence prevent-secret-leaks",  // catches reads of secrets
    // Unfiltered so aliased (`git pp`), wrapped (`sh -c`, `xargs`) and dashed
    // (`git-push`, `exec -a`) pushes reach it: an `if: Bash(git push*)` glob
    // would drop exactly the forms the guard resolves (cadence-hooks#890).
    "cadence prevent-secret-push",
    // Wired on a PostToolUse `*` matcher: it reacts to plan approval, which it
    // recognizes from the payload rather than the tool name, and a PostToolUse
    // `if:` cannot carry the alternation that would narrow it.
    "session persist-plan-approval",
    // Wired on `^Bash$|^mcp__.*(delete|remove|move|rename).*` (case-insensitive):
    // it blocks destructive operations inside an Obsidian vault, which means
    // inspecting the command itself — no single glob expresses "an rm whose
    // target is under a vault".
    "obsidian trash-guard",
    // Wired on a PostToolUse `Bash` matcher with no `if:`: it masks secret
    // values in the command's *output*, which no command-side glob can predict
    // (cameronsjo/cadence-hooks#776, wired in cameronsjo/cadence#1565).
    "cadence redact-secret-output",
];

/// Entries of [`INTENTIONAL_UNFILTERED_BASH_HOOKS`] whose wiring still carries
/// an `if:` today, because the allowlist row deliberately lands *before* the
/// monorepo PR that drops the filter.
///
/// The split keeps both directions of the self-expiry honest.
/// `intentional_unfiltered_bash_hooks_are_still_unfiltered` would go red for
/// such a row — the exemption is not earned yet — so a pending row is
/// excused there and held to the opposite assertion instead:
/// `pending_unfiltered_bash_hooks_are_still_filtered` fails the moment the
/// wiring drops the filter, which is the signal to move the row out of this
/// list. Same discipline as [`PENDING_WIRING_HOOKS`].
/// (`<plugin> <subcommand>`, tracking_reference)
const PENDING_UNFILTERED_BASH_HOOKS: &[(&str, &str)] = &[];

/// Hooks a plugin dispatches from *another* plugin's CLI group on purpose.
/// (plugin_dir, command, rationale)
const INTENTIONAL_CROSS_PLUGIN_HOOKS: &[(&str, &str, &str)] = &[
    // The hook has to ride the always-on cadence plugin to fire at all, while
    // `session` is the clap namespace that owns plan/session state
    // (cameronsjo/cadence-hooks#348, cameronsjo/cadence#507).
    // The approval hook rides the always-on cadence plugin while `session`
    // owns plan/session state. Wiring shipped in the cadence monorepo without
    // this entry once, leaving the audit red for any workspace with a current
    // sibling checkout (#460).
    (
        "cadence",
        "session persist-plan-approval",
        "must ride the always-on cadence plugin; `session` is its clap namespace",
    ),
    // Same rationale again: the living-plan guards (cameronsjo/cadence-hooks#675,
    // wired in cameronsjo/cadence#947) ride the always-on cadence plugin while
    // `session` owns plan/session state.
    (
        "cadence",
        "session nudge-plan-tick",
        "must ride the always-on cadence plugin; `session` is its clap namespace",
    ),
    (
        "cadence",
        "session warn-plan-ready-flip",
        "must ride the always-on cadence plugin; `session` is its clap namespace",
    ),
    // The call-side plan-shape gate (the plan-shape-gate plan, 2026-08-23)
    // rides the always-on cadence plugin for the same reason.
    (
        "cadence",
        "session lint-plan-shape",
        "must ride the always-on cadence plugin; `session` is its clap namespace",
    ),
    // The nine multi-session registry hooks moved off the retired cadence-canon
    // plugin onto the always-on cadence plugin (cadence-ecosystem ADR-0030
    // Phase 2); `session` remains their clap namespace.
    (
        "cadence",
        "session start",
        "multi-session registry hook; moved from the retired cadence-canon plugin (cadence-ecosystem ADR-0030 Phase 2), `session` is its clap namespace",
    ),
    (
        "cadence",
        "session backstop-warn",
        "multi-session registry hook; moved from the retired cadence-canon plugin (cadence-ecosystem ADR-0030 Phase 2), `session` is its clap namespace",
    ),
    (
        "cadence",
        "session guard",
        "multi-session registry hook; moved from the retired cadence-canon plugin (cadence-ecosystem ADR-0030 Phase 2), `session` is its clap namespace",
    ),
    (
        "cadence",
        "session warn-branch-drift",
        "multi-session registry hook; moved from the retired cadence-canon plugin (cadence-ecosystem ADR-0030 Phase 2), `session` is its clap namespace",
    ),
    (
        "cadence",
        "session warn-commit-provenance",
        "multi-session registry hook; moved from the retired cadence-canon plugin (cadence-ecosystem ADR-0030 Phase 2), `session` is its clap namespace",
    ),
    (
        "cadence",
        "session warn-branch-intent",
        "multi-session registry hook; moved from the retired cadence-canon plugin (cadence-ecosystem ADR-0030 Phase 2), `session` is its clap namespace",
    ),
    (
        "cadence",
        "session end",
        "multi-session registry hook; moved from the retired cadence-canon plugin (cadence-ecosystem ADR-0030 Phase 2), `session` is its clap namespace",
    ),
    (
        "cadence",
        "session backstop-record",
        "multi-session registry hook; moved from the retired cadence-canon plugin (cadence-ecosystem ADR-0030 Phase 2), `session` is its clap namespace",
    ),
    // The PreModelSwitch confirm and the opt-in UserPromptSubmit gap marker ride
    // the always-on cadence plugin while `session` owns plan/session state
    // (cameronsjo/cadence-hooks#989 wired in cameronsjo/cadence#1564;
    // cameronsjo/cadence-hooks#480 wired in cameronsjo/cadence#1563).
    (
        "cadence",
        "session plan-driver",
        "must ride the always-on cadence plugin; `session` is its clap namespace",
    ),
    (
        "cadence",
        "session nudge-afk-gap",
        "must ride the always-on cadence plugin; `session` is its clap namespace",
    ),
    (
        "cadence",
        "session stop-check",
        "must ride the always-on cadence plugin; `session` is its clap namespace",
    ),
    // Cross-plugin PreToolUse, PostToolUse, and SessionStart `cadence-hooks group`
    // consolidation (CAM-3725 / CAM-3726): folding checks from `guardrails`,
    // `obsidian`, `rules`, and `metrics` into the always-on `cadence` plugin's
    // per-event groups collapses 40+ process spawns per tool call into one.
    (
        "cadence",
        "guardrails enforce-worktree",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-browser-device",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-container-rm",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-critical-grade",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-dotfiles",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-forge-write",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-gh-dangerous",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-gh-merge",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-gh-write",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-git-init",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-oauth-token",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-op-vault-scan",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-push-remote",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-read-model",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-runbook-scrub",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails guard-sops-decrypt",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails inject-gh-write-context",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails verify-pr-autoclose",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-agent-dispatch",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-branch-base",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-chezmoi-apply",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-cron-datetime",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-entry-posture",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-gh-merge-preflight",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-hc-send",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-issue-tracker",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-main-branch",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-plugin-cache-delete",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-post-provenance",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-pr-issue-link",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-shell-gate-traps",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-stale-pr-body",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-subagent-worktree",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-unreviewed-ready-flip",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-untracked",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails warn-worktree-location",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "guardrails watch-created-pr",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "obsidian trash-guard",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "obsidian trash-guard-liveness",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "obsidian vault-git-guard",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "rules security-patterns",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "rules validate-frontmatter",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "rules warn-empty-answers",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "rules warn-recommended-option",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "metrics log-session-start",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
    (
        "cadence",
        "metrics warn-stale",
        "cross-plugin group consolidation onto cadence hooks.json (CAM-3725)",
    ),
];

/// Commands a plugin registers MORE THAN ONCE inside a single matcher block —
/// the registration fan-out behind claude-configurations#472.
///
/// Each duplicate entry carries its own `if:` glob (one rule per `if:`, since
/// alternation is a silent PostToolUse dead end), so a tool call matching K of
/// them spawns K identical hook processes that each print the same advisory.
/// The binary-side dedupe in `crates/core/src/markers.rs` collapses the
/// *output*; the wiring itself is a cadence-monorepo concern tracked at
/// [`DUPLICATE_REGISTRATION_TRACKING_REF`].
///
/// This list documents the offenders as they stood when the check landed. It is
/// an allowlist, not an approval: the assertion's job is to fail on a NEW one,
/// so a wiring change that consolidates entries is welcome and just needs its
/// line removed here. Counts are deliberately absent — this audit reads a
/// developer's working tree, whose freshness varies, so pinning exact
/// multiplicities would fail on checkout drift rather than on real drift.
const KNOWN_DUPLICATE_REGISTRATIONS: &[&str] = &[
    // All claude-configurations#472 duplicate registrations were consolidated
    // into single `cadence-hooks group` calls in cameronsjo/cadence#3099.
];

/// claude-configurations#472: the binary's dedupe allowlist may only name hooks
/// this inventory records as real fan-outs.
///
/// The two lists are deliberately different sizes — the inventory is every
/// duplicated *registration*, the allowlist is the subset whose duplicate
/// processes print an operator-facing advisory — but the allowlist can never
/// contain a hook the wiring does not actually fan out. That direction is what
/// keeps the gate from silently acquiring the power to suppress a hook whose
/// repeats are all genuine.
#[test]
fn dedupe_allowlist_only_names_known_duplicate_registrations() {
    let inventory: BTreeSet<&str> = KNOWN_DUPLICATE_REGISTRATIONS
        .iter()
        .filter_map(|entry| entry.split_once(' ').map(|(_plugin, command)| command))
        .collect();

    let unbacked: Vec<&&str> = cadence_hooks_core::markers::DEDUPE_ELIGIBLE_HOOKS
        .iter()
        .filter(|hook| !inventory.contains(**hook))
        .collect();

    assert!(
        unbacked.is_empty(),
        "markers::DEDUPE_ELIGIBLE_HOOKS names a hook that KNOWN_DUPLICATE_REGISTRATIONS does \
         not record as a duplicate registration, so the dedupe gate can suppress advisories \
         from a hook that never fans out:\n{}\n\n\
         Either add the wiring-side duplicate to KNOWN_DUPLICATE_REGISTRATIONS, or drop the \
         hook from the allowlist in crates/core/src/markers.rs.",
        unbacked
            .iter()
            .map(|hook| format!("  `{hook}`"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Where the wiring-side consolidation of [`KNOWN_DUPLICATE_REGISTRATIONS`] is
/// tracked. The manifests live in the cadence monorepo, not this repo, so the
/// binary-side fix and the wiring cleanup are separate PRs in separate repos.
const DUPLICATE_REGISTRATION_TRACKING_REF: &str = "cameronsjo/claude-configurations#472";

/// settings.json shell scripts that trip the keyword-overlap heuristic but are
/// NOT duplicates of plugin hooks. Each entry documents the distinction.
const KNOWN_DISTINCT_SETTINGS_SCRIPTS: &[&str] = &[
    // Blocks git writes inside the *Obsidian* vault working copy. Shares the
    // filename tokens "vault" (with `guardrails guard-op-vault-scan` — a
    // *1Password* vault check) and "writes" (with `cadence
    // prevent-secret-writes`), but duplicates neither.
    "block-vault-git-writes.sh",
    // Emits date/machine/vault/git facts as SessionStart context. Shares the
    // tokens "session" and "start" with the cadence plugin's `session start`,
    // which is a lane-registry declaration. Unrelated jobs.
    "session-start.sh",
    // Fires only when cwd is exactly the user config dir, to redirect edits to
    // the chezmoi source. Shares "warn" and "user" with the warn-* family; no
    // plugin hook covers it.
    "warn-user-dot-claude-as-a-deploy-target.sh",
];

/// Both candidate `hooks.json` paths for a plugin directory, **monorepo first**.
///
/// Ordering is load-bearing. Since the 2026-06-28 consolidation the canonical
/// manifests live at `<root>/cadence/plugins/<dir>/hooks/hooks.json`; the
/// pre-consolidation standalone checkouts at `<root>/<dir>/hooks/hooks.json`
/// are retired, and any that survive on a developer's disk are *frozen* at
/// their split-off commit. Letting a legacy path win — or leaving the choice
/// to whichever happens to exist — would let a stale checkout shadow the
/// canonical manifest and manufacture phantom "unregistered subcommand"
/// findings for every hook added since the split.
fn plugin_hooks_json_candidates(root: &Path, dir_name: &str) -> [PathBuf; 2] {
    [
        root.join(MONOREPO_PLUGINS_PREFIX)
            .join(dir_name)
            .join("hooks/hooks.json"),
        root.join(dir_name).join("hooks/hooks.json"),
    ]
}

/// Resolve a plugin directory's `hooks.json` across both layouts, monorepo
/// first. `None` when neither candidate exists.
fn plugin_hooks_json(root: &Path, dir_name: &str) -> Option<PathBuf> {
    plugin_hooks_json_candidates(root, dir_name)
        .into_iter()
        .find(|path| path.exists())
}

/// Resolve a plugin *directory* across both layouts, monorepo first —
/// mirroring [`plugin_hooks_json`] for existence probes that don't read the
/// manifest.
fn plugin_dir(root: &Path, dir_name: &str) -> Option<PathBuf> {
    [
        root.join(MONOREPO_PLUGINS_PREFIX).join(dir_name),
        root.join(dir_name),
    ]
    .into_iter()
    .find(|path| path.is_dir())
}

/// What a scan entitles the caller to do.
#[derive(Debug, PartialEq, Eq)]
enum ScanVerdict {
    /// No sibling monorepo checkout, confirmed absent — nothing to audit.
    Skip,
    /// Some manifests resolved and some did not: a broken environment.
    Fail,
    /// Every expected manifest resolved.
    Run,
}

/// The result of scanning for every expected plugin manifest.
struct PluginScan {
    /// Plugin dir name -> `<plugin> <subcommand>` refs found in its hooks.json.
    resolved: BTreeMap<String, Vec<HookRef>>,
    /// Expected manifests that resolved to nothing, with the paths tried.
    missing: Vec<(&'static str, [PathBuf; 2])>,
    /// Whether the sibling `cadence` monorepo checkout is present at all.
    ///
    /// Recorded as an observation rather than inferred from an empty
    /// `resolved`, because "no checkout" and "the layout moved under us" are
    /// different facts that produce the identical empty map — and only the
    /// first one may skip.
    monorepo_present: bool,
    /// Which resolution tier produced the root that was searched.
    root_source: RootSource,
    /// The root that was searched, for the report.
    workspace_root: PathBuf,
}

impl PluginScan {
    fn verdict(&self) -> ScanVerdict {
        if self.missing.is_empty() {
            return ScanVerdict::Run;
        }
        if !self.resolved.is_empty() || self.monorepo_present {
            // A partial resolve, or nothing resolved while a checkout IS
            // present — the layout drifted and every path this audit knows is
            // wrong. Both are findings, not bare CI runs.
            return ScanVerdict::Fail;
        }

        // Nothing resolved and no checkout found. Whether that earns a skip
        // depends on who chose the root that was searched:
        //
        // - `Override` — an operator named this root. Naming a workspace with
        //   no checkout in it is an operator error, not a bare-CI run: one
        //   stale shell export would otherwise disable every assertion here.
        // - `ManifestParent` — nothing looked. It is the tier that answers
        //   when `git` is missing or errors, and from a linked worktree it
        //   resolves to `.claude/worktrees`, which has no siblings by
        //   construction. Letting it skip reinstates exactly the blindness
        //   tier 2 was added to remove.
        // - `GitCommonDir` — git located the primary checkout and the search
        //   came up empty. That is the real "no sibling checkout" answer.
        match self.root_source {
            RootSource::GitCommonDir => ScanVerdict::Skip,
            RootSource::Override | RootSource::ManifestParent => ScanVerdict::Fail,
        }
    }

    /// One line per unresolved manifest: the plugin dir name and every path
    /// tried for it.
    fn missing_lines(&self) -> Vec<String> {
        self.missing
            .iter()
            .map(|(dir, tried)| {
                let tried: Vec<String> = tried.iter().map(|p| p.display().to_string()).collect();
                format!("  {dir}: tried {}", tried.join(", "))
            })
            .collect()
    }

    /// The no-sibling-checkout skip. Loud and specific even here, so the next
    /// layout drift can't go dark the way the pre-monorepo paths did.
    fn skip_report(&self) -> String {
        format!(
            "SKIPPED: no plugin hooks.json resolved (0 of {}).\n\
             unresolved:\n{}\n\
             No sibling cadence monorepo checkout is present, so there is no \
             wiring to audit. Clone it beside this repo, or point \
             CADENCE_AUDIT_WORKSPACE_ROOT at a workspace that has it, to run \
             these assertions locally.",
            BINARY_PLUGIN_DIRS.len(),
            self.missing_lines().join("\n"),
        )
    }

    /// The **partial**-resolve failure.
    ///
    /// This is the fail-closed half of the all-or-none rule. A partial resolve
    /// is a broken environment — but a broken environment silently *passing*
    /// is how this audit spent its time as a false green: one retired plugin
    /// left in [`BINARY_PLUGIN_DIRS`] made every assertion body return before
    /// it ran, and the suite still reported `ok`. Skipping on partial resolve
    /// hid the very drift the audit exists to catch, so a partial scan now
    /// fails and names the plugin plus the paths tried.
    fn partial_resolve_report(&self) -> String {
        let resolved: Vec<&str> = self.resolved.keys().map(String::as_str).collect();

        format!(
            "plugin manifest scan resolved {} of {} expected plugins — \
             refusing to audit a partial scan.\n\
             resolved: {resolved:?}\n\
             unresolved:\n{}\n\n\
             All expected manifests live in ONE monorepo checkout, so a partial \
             resolve is a broken environment, never a clean run. Either the \
             sibling cadence checkout is stale or half-migrated (`git -C \
             <workspace-root>/cadence status -sb`), or a BINARY_PLUGIN_DIRS \
             entry names a plugin that no longer exists and must be removed \
             from this file.\n\n\
             workspace root searched: {} (resolved via {:?})\n\
             a plugin monorepo was found there: {}\n\
             Nothing resolving while a monorepo IS present means every path this \
             audit knows is stale. A root resolved via Override means \
             CADENCE_AUDIT_WORKSPACE_ROOT names a workspace with no checkout in it \
             — unset it or point it at one. A root resolved via ManifestParent \
             means `git rev-parse --git-common-dir` did not answer, so nothing \
             actually looked for the workspace; that is never grounds to call the \
             audit clean.",
            self.resolved.len(),
            BINARY_PLUGIN_DIRS.len(),
            self.missing_lines().join("\n"),
            self.workspace_root.display(),
            self.root_source,
            self.monorepo_present,
        )
    }
}

/// The fail-closed half of [`ScanVerdict`], as a function rather than macro
/// body so it can be asserted on directly.
///
/// The macro is three lines precisely because the decision lives here: the two
/// unit tests below bind the *mechanism* (a partial scan panics), not just the
/// classifier, which is the property that broke.
fn enforce_complete_scan(scan: &PluginScan) {
    assert!(
        scan.verdict() != ScanVerdict::Fail,
        "{}",
        scan.partial_resolve_report()
    );
}

/// Scan every [`BINARY_PLUGIN_DIRS`] entry for its hooks.json, recording both
/// what resolved and what didn't.
fn hooks_json_references() -> PluginScan {
    let (workspace_root, root_source) = resolved_workspace_root();
    hooks_json_references_at(workspace_root, root_source)
}

/// [`hooks_json_references`] against an explicitly named root.
///
/// Split out so the checked-in fixture root is scanned by the *same* code that
/// scans a developer's sibling checkout. A fixture leg with its own private
/// scanner would be a second criterion, and the manifests it did not compare
/// are exactly where drift would hide.
fn hooks_json_references_at(workspace_root: PathBuf, root_source: RootSource) -> PluginScan {
    // An empty list would resolve nothing, look like "no sibling checkout",
    // and skip every assertion forever — the same silent no-op this audit was
    // just repaired for, one layer up.
    assert!(
        !BINARY_PLUGIN_DIRS.is_empty(),
        "BINARY_PLUGIN_DIRS is empty — the audit would scan nothing and skip \
         every assertion. Removing the last entry is never the right fix."
    );

    let mut resolved = BTreeMap::new();
    let mut missing = Vec::new();

    for (dir_name, expected_plugin) in BINARY_PLUGIN_DIRS {
        let Some(hooks_path) = plugin_hooks_json(&workspace_root, dir_name) else {
            missing.push((
                *dir_name,
                plugin_hooks_json_candidates(&workspace_root, dir_name),
            ));
            continue;
        };

        let content = std::fs::read_to_string(&hooks_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", hooks_path.display()));

        let refs = parse_hooks_json(&content, dir_name, expected_plugin);

        // Every entry in BINARY_PLUGIN_DIRS dispatches the binary by
        // definition, so a manifest that yields no dispatch at all is a
        // half-written or renamed file — "resolved" in name only, and counted
        // toward a complete scan while contributing nothing to audit.
        assert!(
            !refs.is_empty(),
            "{} parsed to zero cadence-hooks dispatches. A BINARY_PLUGIN_DIRS plugin \
             wires at least one, so this manifest is empty, half-written, or no longer \
             dispatching the binary — counting it as resolved would let a complete-looking \
             scan audit nothing.",
            hooks_path.display()
        );

        resolved.insert(dir_name.to_string(), refs);
    }

    PluginScan {
        resolved,
        missing,
        monorepo_present: monorepo_present(&workspace_root),
        root_source,
        workspace_root,
    }
}

/// Is *a* plugin monorepo present at this root?
///
/// Observed, not inferred: `plugin_hooks_json` walks two named layouts, so the
/// monorepo can be present while every path this audit knows is stale — and
/// that case must fail rather than skip.
///
/// The last arm is the one that matters: a checkout under any directory name
/// (`cadence-monorepo`, a rename, a second clone) still carries
/// `<dir>/plugins/<plugin>/hooks/hooks.json`, and hard-coding the name
/// `cadence` would call it absent and hand back a green skip. "Confirmed
/// absent" has to cost a real look.
fn monorepo_present(root: &Path) -> bool {
    if root.join(MONOREPO_PLUGINS_PREFIX).is_dir() {
        return true;
    }
    if BINARY_PLUGIN_DIRS
        .iter()
        .any(|(dir, _)| plugin_dir(root, dir).is_some())
    {
        return true;
    }

    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        BINARY_PLUGIN_DIRS.iter().any(|(dir, _)| {
            entry
                .path()
                .join("plugins")
                .join(dir)
                .join("hooks/hooks.json")
                .is_file()
        })
    })
}

fn parse_hooks_json(content: &str, _source_dir: &str, expected_plugin: &str) -> Vec<HookRef> {
    let json: serde_json::Value =
        serde_json::from_str(content).expect("hooks.json should be valid JSON");

    let mut refs = Vec::new();

    let Some(hooks_obj) = json.get("hooks").and_then(serde_json::Value::as_object) else {
        return refs;
    };

    for (event, matchers) in hooks_obj {
        let Some(matchers) = matchers.as_array() else {
            continue;
        };
        for (matcher_index, matcher_block) in matchers.iter().enumerate() {
            let matcher_str = matcher_block
                .get("matcher")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let is_bash = matcher_matches_bash(matcher_str);

            let Some(hooks) = matcher_block
                .get("hooks")
                .and_then(serde_json::Value::as_array)
            else {
                continue;
            };
            for hook in hooks {
                let Some(cmd) = hook.get("command").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let has_if = hook.get("if").and_then(serde_json::Value::as_str).is_some();
                // A `group` entry wires each member as if it were its own
                // entry, so it yields one ref per member.
                let dispatches = extract_dispatches(cmd);
                let shares_anchor = dispatches.len() > 1
                    && dispatches
                        .iter()
                        .any(|d| INTENTIONAL_UNFILTERED_BASH_HOOKS.contains(&d.as_str()));
                for pair in dispatches {
                    let plugin = pair.split_whitespace().next().unwrap_or("").to_string();
                    refs.push(HookRef {
                        command: pair,
                        plugin,
                        expected_plugin: expected_plugin.to_string(),
                        is_bash_matcher: is_bash,
                        matcher: matcher_str.to_string(),
                        has_if_filter: has_if,
                        shares_unfiltered_group_anchor: shares_anchor,
                        event_type: event.clone(),
                        matcher_index,
                    });
                }
            }
        }
    }

    refs
}

/// Extract `<plugin> <subcommand>` from a hook command string like:
/// `'${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh' guardrails warn-untracked`
/// or `"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" guardrails warn-untracked`.
///
/// Strips both single and double trailing shell-quote characters so the
/// audit works regardless of which quoting style the plugin's hooks.json
/// uses around `${CLAUDE_PLUGIN_ROOT}`.
fn extract_dispatch(command: &str) -> Option<String> {
    if !command.contains("run-cadence-hooks") {
        return None;
    }
    let after = command.split("run-cadence-hooks.sh").last()?;
    let trimmed = after.trim().trim_start_matches(['\'', '"']).trim();
    if trimmed.is_empty() {
        return None;
    }
    // Keep only the `<plugin> <subcommand>` identity, dropping any trailing
    // flags/args — e.g. `metrics log-commit --prices "${CLAUDE_PLUGIN_ROOT}/...`
    // normalizes to `metrics log-commit`. The binary's subcommand identity (what
    // `<plugin> --help` enumerates) never includes runtime flags, so a flagged
    // dispatch must compare against the bare pair.
    let identity: Vec<&str> = trimmed.split_whitespace().take(2).collect();
    if identity.len() < 2 {
        return None;
    }
    Some(identity.join(" "))
}

/// Every `<plugin> <subcommand>` a hook command dispatches: one for an ordinary
/// entry, one per member for `run-cadence-hooks.sh group ns/sub ns/sub ...`.
/// A member without a `/` comes back as `group <member>`, which names no real
/// subcommand, so the audit reports it rather than skipping it.
fn extract_dispatches(command: &str) -> Vec<String> {
    let Some(pair) = extract_dispatch(command) else {
        return Vec::new();
    };
    if !pair.starts_with("group ") {
        return vec![pair];
    }
    let after = command.split("run-cadence-hooks.sh").last().unwrap_or("");
    after
        .trim()
        .trim_start_matches(['\'', '"'])
        .split_whitespace()
        .skip(1)
        // The shell consumes an operator or redirection and everything after
        // it (`2>/dev/null || true`), so the binary never sees those tokens.
        // Same boundary as `group_members` in src/doctor.rs.
        .take_while(|t| {
            !(t.starts_with(['|', '&', ';', '>', '<'])
                || t.trim_start_matches(|c: char| c.is_ascii_digit())
                    .starts_with(['>', '<']))
        })
        .filter(|t| !t.starts_with('-'))
        // `ns/hook="${CLAUDE_PLUGIN_ROOT}/x.json"`: the `=<value>` option is not
        // part of the member's identity.
        .map(|member| member.split_once('=').map_or(member, |(name, _)| name))
        .map(|member| match member.split_once('/') {
            Some((ns, sub)) => format!("{ns} {sub}"),
            None => format!("group {member}"),
        })
        .collect()
}

#[test]
fn extract_dispatches_expands_group_members() {
    let cmd = r#""${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" group cadence/terminology cadence/git-safety"#;
    assert_eq!(
        extract_dispatches(cmd),
        vec!["cadence terminology", "cadence git-safety"]
    );
    let plain = r#""${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" guardrails warn-main-branch"#;
    assert_eq!(
        extract_dispatches(plain),
        vec!["guardrails warn-main-branch"]
    );
    assert_eq!(
        extract_dispatches("x/run-cadence-hooks.sh group bogus"),
        vec!["group bogus"]
    );
    assert_eq!(
        extract_dispatches(
            r#"x/run-cadence-hooks.sh group cadence/platform-drift="${CLAUDE_PLUGIN_ROOT}/config/b.json" session/start"#
        ),
        vec!["cadence platform-drift", "session start"],
        "a member's =<value> option is not part of its identity"
    );
    assert_eq!(
        extract_dispatches("x/run-cadence-hooks.sh group cadence/terminology 2>/dev/null || true"),
        vec!["cadence terminology"],
        "shell syntax after the members is not a member"
    );
}

/// Opt-in switch that points the settings audits at the developer's real
/// home directory instead of the checked-in fixture. Live input is
/// machine-specific: a personal hook can fail the audit on one machine and
/// not on CI, so it never runs by default (cameronsjo/cadence-hooks#1406).
const LIVE_SETTINGS_ENV: &str = "CADENCE_AUDIT_LIVE_SETTINGS";

/// The home directory the settings audits read: the checked-in
/// `tests/fixtures/settings-home` by default, the real user home only when
/// [`LIVE_SETTINGS_ENV`] is `1`. `None` means live input was requested and no
/// home resolves.
fn audit_settings_home() -> Option<PathBuf> {
    if std::env::var(LIVE_SETTINGS_ENV).as_deref() == Ok("1") {
        eprintln!("{LIVE_SETTINGS_ENV}=1: auditing LIVE user settings, not the fixture");
        return cadence_hooks_core::paths::user_home();
    }
    Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/settings-home"))
}

/// Parse the audited home's `.claude/settings.json` (see
/// [`audit_settings_home`]) and extract all hook shell script paths and any
/// cadence-hooks binary dispatches registered there.
fn settings_json_hooks() -> (Vec<String>, Vec<String>) {
    // No resolvable home (live mode on a runner with none) means there is
    // nothing registered to audit — no-op rather than panic.
    let Some(home) = audit_settings_home() else {
        return (Vec::new(), Vec::new());
    };
    settings_json_hooks_at(&home.join(".claude/settings.json"))
}

fn settings_json_hooks_at(settings_path: &Path) -> (Vec<String>, Vec<String>) {
    if !settings_path.exists() {
        return (Vec::new(), Vec::new());
    }

    let content = std::fs::read_to_string(settings_path)
        .unwrap_or_else(|e| panic!("failed to read settings.json: {e}"));

    let json: serde_json::Value =
        serde_json::from_str(&content).expect("settings.json should be valid JSON");

    let mut shell_scripts = Vec::new();
    let mut binary_dispatches = Vec::new();

    let Some(hooks_obj) = json.get("hooks").and_then(serde_json::Value::as_object) else {
        return (shell_scripts, binary_dispatches);
    };

    for (_event, matchers) in hooks_obj {
        let Some(matchers) = matchers.as_array() else {
            continue;
        };
        for matcher_block in matchers {
            // settings.json uses either top-level "hooks" array or nested structure
            let hook_entries = if let Some(hooks) = matcher_block
                .get("hooks")
                .and_then(serde_json::Value::as_array)
            {
                hooks.clone()
            } else if matcher_block.get("command").is_some() {
                vec![matcher_block.clone()]
            } else {
                continue;
            };

            for hook in &hook_entries {
                let Some(cmd) = hook.get("command").and_then(serde_json::Value::as_str) else {
                    continue;
                };

                let dispatches = extract_dispatches(cmd);
                if dispatches.is_empty() {
                    shell_scripts.push(cmd.to_string());
                } else {
                    binary_dispatches.extend(dispatches);
                }
            }
        }
    }

    (shell_scripts, binary_dispatches)
}

/// Every `<plugin> <subcommand>` command any resolved plugin's `hooks.json`
/// registers. Three tests built this identical set inline
/// (`all_binary_subcommands_are_registered`, `pending_wiring_hooks_are_still_unwired`,
/// `no_plugin_hooks_duplicated_in_settings_json`) — factored out so they
/// can't quietly diverge.
fn registered_commands(all_refs: &BTreeMap<String, Vec<HookRef>>) -> BTreeSet<&str> {
    all_refs
        .values()
        .flat_map(|refs| refs.iter().map(|r| r.command.as_str()))
        .collect()
}

// ---------- Tests ----------

/// Where the checked-in manifest fixture lives.
///
/// Laid out as a workspace root (`<fixture>/cadence/plugins/<dir>/hooks/hooks.json`)
/// so [`plugin_hooks_json`] resolves it with no special case — the fixture is a
/// workspace like any other, not a second code path.
fn fixture_workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/registration-audit")
}

/// The triage line for a *fixture*-leg failure.
///
/// Deliberately NOT [`STALE_CHECKOUT_HINT`], which tells the reader to suspect
/// a stale sibling checkout. The fixture ships in this repository and there is
/// no checkout behind it, so that hint would hand every fixture red an escape
/// hatch that cannot apply — and on CI, where no sibling leg exists at all, it
/// would be the only hint shown and pure misdirection.
const FIXTURE_FAILURE_HINT: &str = "This is the checked-in fixture at \
     tests/fixtures/registration-audit/, not a sibling checkout — no amount of \
     fetching changes it. Either the binary drifted from the wiring, or the \
     fixture is stale: refresh it with \
     `bash scripts/refresh-registration-audit-fixture.sh` and re-read the \
     failure.";

/// One workspace an audit assertion runs against.
struct AuditSubject {
    /// Names the subject in a failure message, so a red assertion says which
    /// workspace produced it.
    label: &'static str,
    /// The triage line for a failure from THIS subject. Per-subject because
    /// the two subjects fail for structurally different reasons and the wrong
    /// hint sends the reader to the wrong repository. Owned, because the
    /// sibling's carries that checkout's measured position.
    hint: String,
    refs: BTreeMap<String, Vec<HookRef>>,
    root: PathBuf,
}

/// Every workspace the wiring assertions must hold for.
///
/// **Always** the checked-in fixture, and additionally the sibling `cadence`
/// monorepo checkout when one is present. The fixture is what puts this file on
/// CI's gating leg: CI has no sibling checkout, so before the fixture existed
/// every assertion below returned early and the suite reported 20 passing tests
/// having asserted nothing about wiring. A skip is only ever the *live* leg
/// standing down; the fixture leg has no skip branch at all.
///
/// The live leg keeps the full #909 verdict discipline — a partial resolve, or
/// nothing resolving while a checkout IS present, still fails via
/// [`enforce_complete_scan`] rather than quietly dropping out of the list.
fn audit_subjects() -> Vec<AuditSubject> {
    let mut subjects = vec![fixture_subject()];

    let scan = hooks_json_references();
    if scan.verdict() == ScanVerdict::Skip {
        eprintln!("{}", scan.skip_report());
        return subjects;
    }
    enforce_complete_scan(&scan);

    let position = sibling_position(&scan.workspace_root.join("cadence"));
    subjects.push(AuditSubject {
        label: "sibling cadence checkout",
        hint: format!(
            "{STALE_CHECKOUT_HINT}\nSibling checkout: {}.",
            render_sibling_position(position)
        ),
        refs: scan.resolved,
        root: scan.workspace_root,
    });
    subjects
}

/// The sibling checkout's `(behind, ahead)` commit counts against its
/// `origin/main`, or `None` when git cannot say (no checkout there, no
/// `origin/main` ref).
///
/// The sibling leg reads a working tree that moves on its own schedule, so a
/// red from it on an untouched checkout is often skew, not drift
/// (cameronsjo/cadence-hooks#629). Measuring the position and printing it
/// with the failure turns "go check whether the sibling is current" into an
/// answer the reader already has.
///
/// `GIT_DIR`/`GIT_WORK_TREE` are cleared (a test run started from a git hook
/// inherits them and would measure the wrong repository), and the counts are
/// trusted only when git's top level IS `checkout`. A missing checkout inside
/// some enclosing repo would otherwise report that repo's position.
fn sibling_position(checkout: &Path) -> Option<(usize, usize)> {
    let git = |args: &[&str]| {
        Command::new("git")
            .args(args)
            .current_dir(checkout)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .output()
            .ok()
            .filter(|o| o.status.success())
    };
    let toplevel = git(&["rev-parse", "--show-toplevel"])?;
    let toplevel = PathBuf::from(String::from_utf8(toplevel.stdout).ok()?.trim());
    if toplevel.canonicalize().ok()? != checkout.canonicalize().ok()? {
        return None;
    }
    let output = git(&["rev-list", "--left-right", "--count", "origin/main...HEAD"])?;
    let text = String::from_utf8(output.stdout).ok()?;
    let mut counts = text.split_whitespace().map(str::parse::<usize>);
    Some((counts.next()?.ok()?, counts.next()?.ok()?))
}

/// The sentence a sibling-leg failure carries about the checkout's position.
fn render_sibling_position(position: Option<(usize, usize)>) -> String {
    let fetch = "as of its last `git fetch`";
    match position {
        None => {
            "position against origin/main unknown (no checkout, or no origin/main ref)".to_string()
        }
        Some((0, 0)) => format!(
            "at origin/main ({fetch}), so this is not local checkout skew — unless origin/main \
             itself moved since this repo's lists were written"
        ),
        Some((behind, 0)) => format!(
            "{behind} commit(s) BEHIND origin/main ({fetch}) with nothing of its own — this red \
             is most likely checkout skew: pull it and re-run before treating it as drift"
        ),
        Some((0, ahead)) => format!(
            "{ahead} commit(s) ahead of origin/main ({fetch}) — local wiring not yet merged; \
             this red describes that unmerged work"
        ),
        Some((behind, ahead)) => format!(
            "diverged from origin/main ({fetch}): {behind} behind, {ahead} ahead — rebase or \
             pull it before treating this as drift"
        ),
    }
}

#[test]
fn render_sibling_position_names_skew() {
    let behind = render_sibling_position(Some((3, 0)));
    assert!(
        behind.contains("3 commit(s) BEHIND") && behind.contains("skew"),
        "{behind}"
    );
    let ahead = render_sibling_position(Some((0, 2)));
    assert!(ahead.contains("2 commit(s) ahead"), "{ahead}");
    let diverged = render_sibling_position(Some((1, 1)));
    assert!(diverged.contains("1 behind, 1 ahead"), "{diverged}");
    assert!(render_sibling_position(Some((0, 0))).starts_with("at origin/main"));
    assert!(render_sibling_position(None).contains("unknown"));
}

/// The measurement itself, on a hermetic clone one commit behind its origin.
#[test]
fn sibling_position_counts_a_checkout_behind_origin_main() {
    let tmp = tempfile::tempdir().unwrap();
    let git = |dir: &Path, args: &[&str]| {
        let ok = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "git {args:?} failed in {dir:?}");
    };
    let upstream = tmp.path().join("upstream");
    std::fs::create_dir_all(&upstream).unwrap();
    git(&upstream, &["init", "-q", "-b", "main"]);
    git(&upstream, &["config", "user.email", "t@t"]);
    git(&upstream, &["config", "user.name", "t"]);
    git(&upstream, &["commit", "-q", "--allow-empty", "-m", "one"]);
    let checkout = tmp.path().join("checkout");
    git(
        tmp.path(),
        &["clone", "-q", upstream.to_str().unwrap(), "checkout"],
    );
    assert_eq!(sibling_position(&checkout), Some((0, 0)));

    git(&upstream, &["commit", "-q", "--allow-empty", "-m", "two"]);
    git(&checkout, &["fetch", "-q", "origin"]);
    assert_eq!(sibling_position(&checkout), Some((1, 0)));

    assert_eq!(sibling_position(&tmp.path().join("absent")), None);
    // A subdirectory is not the checkout: its enclosing repo's position must
    // not be reported as the sibling's.
    let nested = checkout.join("sub");
    std::fs::create_dir_all(&nested).unwrap();
    assert_eq!(sibling_position(&nested), None);
}

/// The fixture leg. It must always resolve completely: the fixture ships in
/// this repo, so anything less is a defect in this repo rather than an
/// environment to be tolerated.
fn fixture_subject() -> AuditSubject {
    let root = fixture_workspace_root();
    let scan = hooks_json_references_at(root.clone(), RootSource::Override);

    // Deliberately NOT `partial_resolve_report()`. That report is written for
    // the sibling leg — it advises unsetting CADENCE_AUDIT_WORKSPACE_ROOT and
    // checking whether the monorepo checkout is half-migrated, none of which
    // can explain a manifest missing from this repository's own `tests/`.
    assert_eq!(
        scan.verdict(),
        ScanVerdict::Run,
        "the checked-in manifest fixture resolved {} of {} expected plugins. It \
         ships in this repository, so this is never a missing sibling checkout — \
         a BINARY_PLUGIN_DIRS entry has no fixture manifest, or one was \
         deleted.\nunresolved:\n{}\n\n\
         Add `tests/fixtures/registration-audit/{MONOREPO_PLUGINS_PREFIX}/<plugin>/hooks/hooks.json` \
         for it, or remove the BINARY_PLUGIN_DIRS entry if the plugin is retired. \
         `bash scripts/refresh-registration-audit-fixture.sh` populates an \
         existing fixture directory from the monorepo.",
        scan.resolved.len(),
        BINARY_PLUGIN_DIRS.len(),
        scan.missing_lines().join("\n"),
    );

    AuditSubject {
        label: "checked-in fixture",
        hint: FIXTURE_FAILURE_HINT.to_string(),
        refs: scan.resolved,
        root,
    }
}

/// The fixture leg is unconditional — the property that puts the wiring
/// assertions on CI's gating leg, where there is no sibling checkout.
#[test]
fn audit_subjects_always_include_the_fixture() {
    let subjects = audit_subjects();

    assert!(
        subjects.iter().any(|s| s.label == "checked-in fixture"),
        "the fixture leg dropped out of the subject list — every wiring assertion \
         below would then skip on CI, which is the false green #909 repaired"
    );
    assert!(
        !subjects[0].refs.is_empty(),
        "the fixture subject resolved no manifests"
    );
}

/// The fixture is a mirror, and a mirror that drifts asserts about a wiring
/// state that no longer exists — confidently, and forever, since nothing else
/// compares them.
///
/// Runs only where a sibling checkout is present (a developer's machine); CI
/// has none, so there is nothing to compare against there.
///
/// Compared against the sibling's **`origin/main`**, not its working tree. The
/// fixture mirrors the wiring the plugins actually ship, and a developer's
/// checkout is routinely parked on a feature branch or a few commits behind —
/// the condition [`STALE_CHECKOUT_HINT`] exists to warn about. Reading the
/// working tree here would turn every such checkout into a confident "the
/// fixture is stale" that is really a fact about the checkout. Verified on a
/// checkout five commits behind: the working tree reported drift in
/// `cadence-metrics` that `origin/main` did not.
///
/// Compared as parsed JSON rather than bytes, because the two files live in
/// different repositories and need not agree on formatting or line endings to
/// agree on content.
#[test]
fn fixture_manifests_match_the_monorepo_default_branch() {
    let live_root = workspace_root();
    let fixture_root = fixture_workspace_root();

    // `CADENCE_AUDIT_WORKSPACE_ROOT` pointed at the fixture is a DOCUMENTED way
    // to exercise the wiring assertions against a known tree — but it would
    // make this check compare the fixture to itself. `default_branch_manifest`
    // runs git in the manifest's own directory, so a live path inside this
    // checkout resolves `origin/main` against THIS repository and returns the
    // committed fixture: five comparisons, zero drift, a confident green, and
    // the monorepo never consulted. A verdict produced by comparing a file to
    // itself is worth less than no verdict, so say so and decline.
    if under(&live_root, &PathBuf::from(env!("CARGO_MANIFEST_DIR"))) {
        eprintln!(
            "SKIPPED: the workspace root ({}) is inside this checkout, so the only \
             manifests reachable are the fixture's own. Freshness was NOT verified \
             on this run — unset CADENCE_AUDIT_WORKSPACE_ROOT and re-run beside a \
             cadence monorepo checkout to check it. The fixture's own assertions \
             still ran.",
            live_root.display()
        );
        return;
    }

    let mut compared = 0usize;
    let mut drifted = Vec::new();
    let mut unreadable = Vec::new();
    let mut absent = 0usize;

    for (dir_name, _) in BINARY_PLUGIN_DIRS {
        let Some(fixture_path) = plugin_hooks_json(&fixture_root, dir_name) else {
            // `fixture_subject()` already failed the run for this; nothing to add.
            continue;
        };
        let Some(live_path) = plugin_hooks_json(&live_root, dir_name) else {
            absent += 1;
            continue;
        };

        match default_branch_manifest(&live_path) {
            Ok(shipped) => {
                compared += 1;
                if redact_prefilters(shipped) != redact_prefilters(read_json(&fixture_path)) {
                    drifted.push(format!("  {dir_name}: {}", live_path.display()));
                }
            }
            Err(why) => unreadable.push(format!("  {dir_name}: {} — {why}", live_path.display())),
        }
    }

    if absent == BINARY_PLUGIN_DIRS.len() {
        eprintln!(
            "SKIPPED: no sibling cadence monorepo at {}, so the fixture has nothing \
             to be compared against. The fixture's own assertions still ran.",
            live_root.display()
        );
        return;
    }

    // A manifest present for some plugins and absent for others is the same
    // partial-scan shape the `unreadable` assertion below refuses, one step
    // earlier: `continue`-ing past it would drop that plugin from the
    // comparison while the remaining ones still produced a green.
    assert_eq!(
        absent,
        0,
        "the sibling checkout has some plugin manifests and not others, so the \
         fixture can be confirmed current for only part of the wiring. All \
         expected manifests live in ONE monorepo checkout, so this is a broken \
         or half-migrated environment (`git -C <workspace-root>/cadence status -sb`), \
         never a clean run. {} of {} plugins resolved.",
        BINARY_PLUGIN_DIRS.len() - absent,
        BINARY_PLUGIN_DIRS.len(),
    );

    // Fail closed on a PARTIAL comparison, the same criterion `enforce_complete_scan`
    // applies one layer up. Collecting the unreadable manifests and then reporting
    // only the readable ones would let one successful compare out of five read as
    // green — "a broken environment silently passing", which is the exact shape
    // cadence-hooks#909 repaired and which this check must not reintroduce under
    // its own roof. A monorepo that is present but half-unreadable is a broken
    // environment, never a clean run.
    assert!(
        unreadable.is_empty(),
        "a sibling manifest could not be read from origin/main, so the fixture \
         cannot be confirmed current:\n{}\n\n\
         Comparing only the readable ones would report green on a partial check. \
         Run `git -C <workspace-root>/cadence fetch origin` — an absent \
         origin/main is the usual cause — and re-run.",
        unreadable.join("\n")
    );

    // Every plugin is present (`absent == 0`) and every one was readable
    // (`unreadable` empty), so the loop must have compared all of them. Binding
    // the count keeps this from reporting a clean freshness verdict off a loop
    // that compared nothing — the failure mode the whole file exists to refuse.
    assert_eq!(
        compared,
        BINARY_PLUGIN_DIRS.len(),
        "the freshness check passed its own preconditions but compared {compared} of \
         {} manifests — it would be reporting the fixture current without having \
         looked at all of it",
        BINARY_PLUGIN_DIRS.len(),
    );

    assert!(
        drifted.is_empty(),
        "the checked-in fixture no longer matches the wiring on the monorepo's \
         default branch:\n{}\n\n\
         The fixture is what carries these assertions on CI, where no sibling \
         checkout exists — a stale fixture asserts about wiring that no longer \
         ships. Fetch first, since origin/main is itself only as current as the \
         last fetch, then refresh:\n\
           git -C <workspace-root>/cadence fetch origin\n\
           bash scripts/refresh-registration-audit-fixture.sh",
        drifted.join("\n")
    );
}

/// The manifest as it stands on the sibling monorepo's default branch.
///
/// `<rev>:./<path>` resolves relative to git's cwd, so this needs no path
/// arithmetic and works for the monorepo and legacy layouts alike. Both argv
/// entries derive from consts — `file` is the literal `hooks.json` that
/// [`plugin_hooks_json_candidates`] builds every path from — so no caller
/// input reaches the argument list.
///
/// `Err` carries WHY, because the caller fails on an unreadable manifest
/// rather than skipping it: "git is absent" and "the shipped manifest is not
/// valid JSON" are different findings and must not collapse into one silent
/// `None`.
fn default_branch_manifest(live_path: &Path) -> Result<serde_json::Value, String> {
    let dir = live_path
        .parent()
        .ok_or_else(|| "manifest path has no parent directory".to_string())?;
    let file = live_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "manifest filename is not valid UTF-8".to_string())?;

    let output = Command::new("git")
        .args(["show", &format!("origin/main:./{file}")])
        .current_dir(dir)
        .output()
        .map_err(|e| format!("could not run git: {e}"))?;

    if !output.status.success() {
        return Err(format!(
            "git show origin/main:./{file} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("origin/main's copy is not valid JSON: {e}"))
}

/// Blank every hook's `if:` VALUE, keeping the key.
///
/// The fixture ships in a public repository and the live manifests do not, so
/// the fixture carries a placeholder in place of each guard's command
/// prefilter — publishing the full set would publish, by omission, the exact
/// commands each guard never sees. Applying the same projection to both sides
/// keeps this a content comparison rather than a formatting one.
///
/// Sound only because no assertion in this file reads an `if:` value:
/// [`parse_hooks_json`] records `has_if_filter` from `.is_some()` and discards
/// the string. Redacting the key itself would silently disarm
/// `bash_hooks_have_if_filter`, so the key must survive.
fn redact_prefilters(mut manifest: serde_json::Value) -> serde_json::Value {
    let Some(events) = manifest.get_mut("hooks").and_then(|h| h.as_object_mut()) else {
        return manifest;
    };
    for blocks in events.values_mut() {
        let Some(blocks) = blocks.as_array_mut() else {
            continue;
        };
        for block in blocks {
            let Some(hooks) = block.get_mut("hooks").and_then(|h| h.as_array_mut()) else {
                continue;
            };
            for hook in hooks {
                // Strings only. Rewriting ANY value to a string would make a
                // live `"if": ["a","b"]` and a fixture `"if": "x"` compare
                // equal — while `parse_hooks_json` reads the array as *no*
                // filter (it takes `as_str`) and the string as one, so the two
                // subjects would disagree about `has_if_filter` with the drift
                // check silent. Preserving the type keeps that divergence
                // visible.
                if let Some(filter) = hook.get_mut("if")
                    && filter.is_string()
                {
                    *filter = serde_json::Value::String(String::new());
                }
            }
        }
    }
    manifest
}

/// The redaction must keep the `if:` key, because `bash_hooks_have_if_filter`
/// reads its presence. Blanking the key instead of its value would disarm that
/// check against every redacted hook while every test still passed.
#[test]
fn redaction_keeps_the_if_key_that_the_filter_check_reads() {
    let manifest: serde_json::Value = serde_json::from_str(
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[
             {"command":"x/run-cadence-hooks.sh cadence a","if":"Bash(*secret*)"},
             {"command":"x/run-cadence-hooks.sh cadence b"},
             {"command":"x/run-cadence-hooks.sh cadence c","if":["a","b"]}]}]}}"#,
    )
    .unwrap();

    let redacted = redact_prefilters(manifest);
    let hooks = redacted["hooks"]["PreToolUse"][0]["hooks"]
        .as_array()
        .unwrap();

    assert_eq!(hooks[0]["if"], serde_json::Value::String(String::new()));
    assert!(
        hooks[1].get("if").is_none(),
        "a hook with no filter gains none"
    );
    // A non-string `if` keeps its type. Coercing it to a string would make it
    // compare equal to a redacted string filter while `parse_hooks_json` still
    // read the two as differently filtered — drift the check could not see.
    assert!(
        hooks[2]["if"].is_array(),
        "a non-string filter keeps its type through redaction"
    );

    let refs = parse_hooks_json(&redacted.to_string(), "cadence", "cadence");
    assert!(
        refs[0].has_if_filter,
        "the filtered hook must still read as filtered"
    );
    assert!(!refs[1].has_if_filter);
    assert!(
        !refs[2].has_if_filter,
        "an array filter reads as unfiltered before and after redaction alike"
    );
}

/// Is `path` inside `ancestor`?
///
/// Canonicalizes both first: on macOS `/tmp` is a symlink to `/private/tmp`, so
/// a raw `starts_with` answers `false` for two spellings of the same directory —
/// and this predicate guards a fail-open, so a false negative is the costly
/// direction. Falls back to the uncanonicalized path when a component does not
/// exist, which still answers correctly for the case that matters.
fn under(path: &Path, ancestor: &Path) -> bool {
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    real(path).starts_with(real(ancestor))
}

fn read_json(path: &Path) -> serde_json::Value {
    let content = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&content)
        .unwrap_or_else(|e| panic!("{} is not valid JSON: {e}", path.display()))
}

#[test]
fn all_registered_hooks_exist_in_binary() {
    let binary_cmds = binary_subcommands();
    for subject in audit_subjects() {
        check_registered_hooks_exist_in_binary(&subject, &binary_cmds);
    }
}

fn check_registered_hooks_exist_in_binary(subject: &AuditSubject, binary_cmds: &BTreeSet<String>) {
    let AuditSubject {
        label,
        hint,
        refs: all_refs,
        ..
    } = subject;

    let mut missing = Vec::new();
    for (dir, refs) in all_refs {
        for r in refs {
            if !binary_cmds.contains(&r.command) {
                missing.push(format!(
                    "  {dir}/hooks.json -> `{}` (not in binary)",
                    r.command
                ));
            }
        }
    }

    assert!(
        missing.is_empty(),
        "[{label}] hooks.json references subcommands not in the binary:\n{}\n\n\
         {hint}",
        missing.join("\n")
    );
}

#[test]
fn all_binary_subcommands_are_registered() {
    let binary_cmds = binary_hooks();
    for subject in audit_subjects() {
        check_binary_subcommands_are_registered(&subject, &binary_cmds);
    }
}

fn check_binary_subcommands_are_registered(subject: &AuditSubject, binary_cmds: &BTreeSet<String>) {
    let AuditSubject {
        label,
        hint,
        refs: all_refs,
        root,
    } = subject;

    let registered = registered_commands(all_refs);

    // Subcommands for plugins still using shell wrappers are expected to be unregistered.
    // They'll be migrated to binary dispatch later.
    let shell_plugin_groups: BTreeSet<&str> =
        SHELL_PLUGIN_DIRS.iter().map(|(_, group)| *group).collect();

    // Subcommands for plugins that don't exist yet are also expected to be
    // unregistered — but only while the plugin *directory* is actually absent
    // from the workspace parent. The exemption keys off directory existence
    // (not hooks.json existence) so a checked-out plugin with missing wiring
    // fails the audit instead of hiding behind the exemption. Remove the
    // PENDING_PLUGIN_GROUPS entry in the plugin's wiring PR.
    //
    // The probe goes through the same two-layout resolver the manifest scan
    // uses — a monorepo-blind `workspace_root.join(dir)` here would be the
    // identical frozen assumption in a second place, inert only because the
    // const is currently empty.
    //
    // `root` is THIS SUBJECT's root, not the developer's workspace: the
    // exemption asks "is the plugin absent from the workspace being audited",
    // and for the fixture leg that is the fixture tree. Inert while
    // PENDING_PLUGIN_GROUPS is empty; a repopulated const makes the fixture's
    // own layout decide the fixture leg's exemption, which is the intended
    // reading — each subject is judged against its own contents.
    let pending_groups: BTreeSet<&str> = PENDING_PLUGIN_GROUPS
        .iter()
        .filter(|(group, _)| {
            !BINARY_PLUGIN_DIRS
                .iter()
                .any(|(dir, g)| g == group && plugin_dir(root, dir).is_some())
        })
        .map(|(group, _)| *group)
        .collect();

    // Individually exempted hooks awaiting their own wiring PR. Keyed by full
    // `<plugin> <subcommand>` rather than group, so the rest of a wired group
    // stays audited while one hook is in flight.
    let pending_wiring: BTreeSet<&str> = PENDING_WIRING_HOOKS
        .iter()
        .map(|(command, _)| *command)
        .collect();

    let unregistered: Vec<&String> = binary_cmds
        .iter()
        .filter(|cmd| !registered.contains(cmd.as_str()))
        .filter(|cmd| !pending_wiring.contains(cmd.as_str()))
        .filter(|cmd| {
            let group = cmd.split_whitespace().next().unwrap_or("");
            !shell_plugin_groups.contains(group) && !pending_groups.contains(group)
        })
        .collect();

    // Only mention the shell-wrapper exemption when one exists — a standing
    // "Note: 0 plugin(s)" sends the reader hunting an exclusion that cannot
    // have hidden anything.
    let shell_note = if SHELL_PLUGIN_DIRS.is_empty() {
        String::new()
    } else {
        format!(
            "Note: {} plugin(s) in SHELL_PLUGIN_DIRS still use shell wrappers and are \
             excluded from this check.\n",
            SHELL_PLUGIN_DIRS.len()
        )
    };

    assert!(
        unregistered.is_empty(),
        "[{label}] registered hooks not wired in any hooks.json:\n{}\n\n\
         {shell_note}\
         A hook whose wiring lands in a later PR goes in PENDING_WIRING_HOOKS with \
         its tracking reference, and comes back out in that PR.\n\
         {hint}",
        unregistered
            .iter()
            .map(|c| format!("  {c}"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
}

/// The ratchet `SHELL_PLUGIN_DIRS` never had — and whose absence is the whole
/// reason `cadence-obsidian` went unaudited.
///
/// An entry exempts its entire plugin group from
/// [`all_binary_subcommands_are_registered`] and keeps its manifest out of
/// [`BINARY_PLUGIN_DIRS`], so nothing parses it: no cross-plugin check, no
/// duplicate-registration check, no event-type check. The exemption is correct
/// only while the plugin genuinely wraps a shell script; the moment its
/// hooks.json dispatches the binary, the entry is silent dead cover and the
/// plugin belongs in `BINARY_PLUGIN_DIRS`.
///
/// Reads both the fixture root and the sibling checkout. `SHELL_PLUGIN_DIRS` is
/// empty today, so a sibling-only probe is inert rather than wrong — but the
/// next plugin that lands there would get no CI coverage of the ratchet at all,
/// which is the same blindness the ratchet exists to end.
#[test]
fn shell_plugin_dirs_do_not_dispatch_the_binary() {
    let mut migrated = Vec::new();

    for root in [fixture_workspace_root(), workspace_root()] {
        for (dir_name, _) in SHELL_PLUGIN_DIRS {
            let Some(hooks_path) = plugin_hooks_json(&root, dir_name) else {
                continue; // not present in this workspace: nothing to judge
            };
            let Ok(content) = std::fs::read_to_string(&hooks_path) else {
                continue;
            };
            if content.contains("run-cadence-hooks") {
                migrated.push(format!("  {dir_name}: {}", hooks_path.display()));
            }
        }
    }

    assert!(
        migrated.is_empty(),
        "SHELL_PLUGIN_DIRS entry now dispatches the cadence-hooks binary:\n{}\n\n\
         Move it to BINARY_PLUGIN_DIRS. While it sits here its hooks.json is never \
         parsed by this audit and its whole plugin group is exempt from the \
         registered-hooks check — which is exactly how cadence-obsidian went \
         unaudited. The path above says which workspace reported it; \
         {STALE_CHECKOUT_HINT}",
        migrated.join("\n")
    );
}

/// #470 (split from #463): assert the COMPLEMENT of
/// [`all_binary_subcommands_are_registered`]'s exemption. That test lets a
/// `PENDING_WIRING_HOOKS` entry stay unregistered without failing; this one
/// fails the moment an entry stops needing that exemption — i.e. the moment
/// some hooks.json actually wires it. `PENDING_WIRING_HOOKS` is an allowlist
/// of checks known-unwired *as of when they were added*; nothing previously
/// checked that an entry was STILL unwired, so a wiring PR that forgot to
/// remove its own exemption (or removed a different one) would leave a stale
/// hole open indefinitely — and the next guard that is genuinely never wired
/// inherits the same silent cover. This turns the allowlist self-expiring.
#[test]
fn pending_wiring_hooks_are_still_unwired() {
    for subject in audit_subjects() {
        check_pending_wiring_hooks_are_still_unwired(&subject);
    }
}

fn check_pending_wiring_hooks_are_still_unwired(subject: &AuditSubject) {
    let AuditSubject {
        label,
        hint,
        refs: all_refs,
        ..
    } = subject;

    let registered = registered_commands(all_refs);

    let now_wired: Vec<&(&str, &str)> = PENDING_WIRING_HOOKS
        .iter()
        .filter(|(command, _)| registered.contains(*command))
        .collect();

    assert!(
        now_wired.is_empty(),
        "[{label}] PENDING_WIRING_HOOKS entry now appears in a hooks.json — its wiring PR \
         landed, so the exemption has served its purpose and must be removed:\n{}\n\n\
         {hint}",
        now_wired
            .iter()
            .map(|(command, tracking_ref)| format!("  `{command}` ({tracking_ref})"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The other half of the self-expiry: an entry must still name a **real**
/// subcommand.
///
/// `pending_wiring_hooks_are_still_unwired` fails only when an entry becomes
/// *wired*. A tracking issue that resolves the other way — the subcommand is
/// retired rather than wired — leaves a row naming nothing, which is the same
/// dead cover the allowlist above exists to prevent. Needs no sibling checkout:
/// it reads the binary.
#[test]
fn pending_wiring_hooks_still_name_a_real_subcommand() {
    let binary_cmds = binary_hooks();

    let stale: Vec<&(&str, &str)> = PENDING_WIRING_HOOKS
        .iter()
        .filter(|(command, _)| !binary_cmds.contains(*command))
        .collect();

    assert!(
        stale.is_empty(),
        "PENDING_WIRING_HOOKS entry names a subcommand the binary no longer registers — \
         its tracking issue resolved by retiring the hook, so the exemption covers \
         nothing and must be removed:\n{}",
        stale
            .iter()
            .map(|(command, tracking_ref)| format!("  `{command}` ({tracking_ref})"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Every `<plugin> <subcommand>` some subject registers on a Bash matcher with
/// no `if:` filter, mapped to the subjects that register it that way — plus
/// every subject label, so a failure can name what was actually audited.
///
/// The union is the right reading for both halves of the
/// `INTENTIONAL_UNFILTERED_BASH_HOOKS` self-expiry, for the same reason
/// `no_duplicate_command_registrations_per_matcher` reads its self-expiry that
/// way: an exemption is dead cover only when NO workspace still needs it, and
/// judging per subject would fire on whichever checkout happens to lag the
/// other — a checkout-freshness fact wearing a wiring finding's clothes. Which
/// subjects a command came from is kept rather than collapsed, because the
/// pending half fails on a SINGLE subject and the reader needs to know which.
fn unfiltered_bash_commands_across_subjects()
-> (Vec<&'static str>, BTreeMap<String, Vec<&'static str>>) {
    let mut labels = Vec::new();
    let mut unfiltered: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();

    for subject in audit_subjects() {
        labels.push(subject.label);
        for refs in subject.refs.values() {
            for r in refs {
                if r.is_bash_matcher && !r.has_if_filter {
                    let seen = unfiltered.entry(r.command.clone()).or_default();
                    if !seen.contains(&subject.label) {
                        seen.push(subject.label);
                    }
                }
            }
        }
    }

    (labels, unfiltered)
}

/// cameronsjo/cadence-hooks#597: the self-expiry
/// [`INTENTIONAL_UNFILTERED_BASH_HOOKS`] never had.
///
/// `bash_hooks_have_if_filter` lets an allowlisted hook run unfiltered without
/// failing; nothing checked that the hook is STILL unfiltered. A wiring change
/// that adds an `if:` back — or a hook retired outright — would leave a row
/// granting silent cover to a matcher nobody re-examined, and the next
/// genuinely-broad hook inherits it. This fails when a row stops being needed,
/// exactly as `pending_wiring_hooks_are_still_unwired` does for its own list.
///
/// Rows in [`PENDING_UNFILTERED_BASH_HOOKS`] are excused here and checked by
/// `pending_unfiltered_bash_hooks_are_still_filtered` instead.
#[test]
fn intentional_unfiltered_bash_hooks_are_still_unfiltered() {
    let pending: BTreeSet<&str> = PENDING_UNFILTERED_BASH_HOOKS
        .iter()
        .map(|(command, _)| *command)
        .collect();
    let (labels, unfiltered) = unfiltered_bash_commands_across_subjects();

    let stale: Vec<&&str> = INTENTIONAL_UNFILTERED_BASH_HOOKS
        .iter()
        .filter(|command| !pending.contains(**command))
        .filter(|command| !unfiltered.contains_key(**command))
        .collect();

    assert!(
        stale.is_empty(),
        "INTENTIONAL_UNFILTERED_BASH_HOOKS entry is no longer an unfiltered Bash matcher in ANY \
         audited workspace ({}) — the wiring narrowed it with an `if:`, or the hook is gone, so \
         the exemption covers nothing and must be removed:\n{}\n\n\
         This is a union verdict across every subject, so neither a stale sibling checkout nor a \
         stale fixture alone can produce it. A row whose wiring has not dropped its `if:` YET \
         fails here for that reason and belongs in PENDING_UNFILTERED_BASH_HOOKS with its \
         tracking reference instead; if the wiring HAS shipped, refresh the fixture \
         (`bash scripts/refresh-registration-audit-fixture.sh`).",
        labels.join(", "),
        stale
            .iter()
            .map(|command| format!("  `{command}`"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The complement: a row added ahead of its wiring PR must still be filtered.
///
/// `intentional_unfiltered_bash_hooks_are_still_unfiltered` excuses these rows,
/// so this one fails the moment the wiring drops the `if:` — the signal that the
/// exemption is earned and the row moves out of
/// [`PENDING_UNFILTERED_BASH_HOOKS`] into the plain list.
#[test]
fn pending_unfiltered_bash_hooks_are_still_filtered() {
    let (_labels, unfiltered) = unfiltered_bash_commands_across_subjects();

    let now_unfiltered: Vec<String> = PENDING_UNFILTERED_BASH_HOOKS
        .iter()
        .filter_map(|(command, tracking_ref)| {
            unfiltered.get(*command).map(|subjects| {
                format!(
                    "  `{command}` ({tracking_ref}) — unfiltered in: {}",
                    subjects.join(", ")
                )
            })
        })
        .collect();

    assert!(
        now_unfiltered.is_empty(),
        "PENDING_UNFILTERED_BASH_HOOKS entry now runs unfiltered in an audited workspace — its \
         wiring PR landed, so the row graduates to INTENTIONAL_UNFILTERED_BASH_HOOKS and comes \
         out of the pending list:\n{}\n\n\
         Unlike the union verdict above, this one fires on a SINGLE subject: the line names \
         which. A sibling checkout carrying wiring that has not merged yet reports here first. \
         {STALE_CHECKOUT_HINT}",
        now_unfiltered.join("\n")
    );
}

/// A pending row must name a hook the plain list actually carries; otherwise the
/// pending exemption excuses nothing and the pair drifts apart.
#[test]
fn pending_unfiltered_bash_hooks_are_listed_as_intentional() {
    let intentional: BTreeSet<&str> = INTENTIONAL_UNFILTERED_BASH_HOOKS.iter().copied().collect();

    let orphaned: Vec<&(&str, &str)> = PENDING_UNFILTERED_BASH_HOOKS
        .iter()
        .filter(|(command, _)| !intentional.contains(*command))
        .collect();

    assert!(
        orphaned.is_empty(),
        "PENDING_UNFILTERED_BASH_HOOKS entry names a hook INTENTIONAL_UNFILTERED_BASH_HOOKS does \
         not list — the pending row excuses a self-expiry check that never looks at it:\n{}",
        orphaned
            .iter()
            .map(|(command, tracking_ref)| format!("  `{command}` ({tracking_ref})"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The other half of the pending self-expiry: a pending row must still name a
/// **real** subcommand. Direct port of
/// [`pending_wiring_hooks_still_name_a_real_subcommand`], and needed for the
/// same reason.
///
/// `pending_unfiltered_bash_hooks_are_still_filtered` passes both when the hook
/// is registered with an `if:` and when it is registered nowhere at all, while
/// `intentional_unfiltered_bash_hooks_are_still_unfiltered` excuses pending rows
/// outright. So a hook retired rather than rewired would sit in BOTH lists
/// forever, green, granting cover to nothing — the exact dead cover this pair
/// exists to prevent. Reads the binary, so it needs no sibling checkout.
#[test]
fn pending_unfiltered_bash_hooks_still_name_a_real_hook() {
    let binary_cmds = binary_hooks();

    let stale: Vec<&(&str, &str)> = PENDING_UNFILTERED_BASH_HOOKS
        .iter()
        .filter(|(command, _)| !binary_cmds.contains(*command))
        .collect();

    assert!(
        stale.is_empty(),
        "PENDING_UNFILTERED_BASH_HOOKS entry names a subcommand the binary no longer registers — \
         its tracking issue resolved by retiring the hook, so the row covers nothing and must be \
         removed from this list and from INTENTIONAL_UNFILTERED_BASH_HOOKS:\n{}",
        stale
            .iter()
            .map(|(command, tracking_ref)| format!("  `{command}` ({tracking_ref})"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn no_cross_plugin_hooks() {
    for subject in audit_subjects() {
        check_no_cross_plugin_hooks(&subject);
    }
}

fn check_no_cross_plugin_hooks(subject: &AuditSubject) {
    let AuditSubject {
        label,
        hint,
        refs: all_refs,
        ..
    } = subject;

    let sanctioned: BTreeSet<(&str, &str)> = INTENTIONAL_CROSS_PLUGIN_HOOKS
        .iter()
        .map(|(dir, command, _)| (*dir, *command))
        .collect();

    let mut violations = Vec::new();
    for (dir, refs) in all_refs {
        for r in refs {
            if r.plugin != r.expected_plugin
                && !sanctioned.contains(&(dir.as_str(), r.command.as_str()))
            {
                violations.push(format!(
                    "  {dir}/hooks.json dispatches `{}` (expected `{}` subcommands)",
                    r.command, r.expected_plugin
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "[{label}] cross-plugin hook dispatch detected:\n{}\n\n\
         Each plugin should only dispatch its own subcommands.\n\
         Move the hook registration to the owning plugin's hooks.json, or —\n\
         if the placement is deliberate — add it to INTENTIONAL_CROSS_PLUGIN_HOOKS\n\
         with the rationale.\n\
         {hint}",
        violations.join("\n")
    );
}

#[test]
fn bash_hooks_have_if_filter() {
    for subject in audit_subjects() {
        check_bash_hooks_have_if_filter(&subject);
    }
}

fn check_bash_hooks_have_if_filter(subject: &AuditSubject) {
    let AuditSubject {
        label,
        hint,
        refs: all_refs,
        ..
    } = subject;

    let allowed: BTreeSet<&str> = INTENTIONAL_UNFILTERED_BASH_HOOKS.iter().copied().collect();

    let mut unfiltered = Vec::new();
    for (dir, refs) in all_refs {
        for r in refs {
            if r.is_bash_matcher
                && !r.has_if_filter
                && !r.shares_unfiltered_group_anchor
                && !allowed.contains(r.command.as_str())
            {
                unfiltered.push(format!(
                    "  {dir}/hooks.json -> `{}` (Bash matcher, no `if` filter)",
                    r.command
                ));
            }
        }
    }

    assert!(
        unfiltered.is_empty(),
        "[{label}] Bash-matcher hooks without `if` filter spawn a process on every Bash command:\n{}\n\n\
         Either add an `if` field like `\"if\": \"Bash(*git push*)\"`,\n\
         or add to INTENTIONAL_UNFILTERED_BASH_HOOKS if broad matching is required.\n\
         {hint}",
        unfiltered.join("\n")
    );
}

/// claude-configurations#472: no NEW command may be registered more than once
/// inside one matcher block.
///
/// A duplicate registration is a fan-out — one tool call, K identical hook
/// processes, K copies of the same advisory in the operator's terminal. The
/// binary now dedupes the emissions, so this check exists to keep the wiring
/// from quietly growing new fan-outs faster than they are consolidated.
///
/// Passing with a populated [`KNOWN_DUPLICATE_REGISTRATIONS`] is the intended
/// landing state: the list is the inventory, the assertion is the ratchet.
#[test]
fn no_duplicate_command_registrations_per_matcher() {
    let subjects = audit_subjects();

    // The self-expiry half reads the UNION across subjects: an allowlist entry
    // is dead cover only when NO workspace still fans it out. Judging it per
    // subject would fire on the first workspace whose manifests happen to lag
    // the other's — a checkout-freshness fact wearing a wiring finding's
    // clothes.
    let mut still_duplicated_anywhere: BTreeSet<&str> = BTreeSet::new();
    for subject in &subjects {
        still_duplicated_anywhere.extend(check_no_duplicate_command_registrations_per_matcher(
            subject,
        ));
    }

    let resolved: Vec<&&str> = KNOWN_DUPLICATE_REGISTRATIONS
        .iter()
        .filter(|command| !still_duplicated_anywhere.contains(**command))
        .collect();
    assert!(
        resolved.is_empty(),
        "KNOWN_DUPLICATE_REGISTRATIONS entry is no longer duplicated in ANY audited \
         workspace ({}) — the wiring was consolidated, so the allowlist entry has \
         served its purpose and must be removed:\n{}\n\n\
         This is a union verdict across every subject, so neither a stale sibling \
         checkout nor a stale fixture alone can produce it — but a row added for \
         wiring that has not shipped yet will fail here, because no workspace fans \
         it out. Land the wiring first, or refresh the fixture \
         (`bash scripts/refresh-registration-audit-fixture.sh`) if it already has.",
        subjects
            .iter()
            .map(|s| s.label)
            .collect::<Vec<_>>()
            .join(", "),
        resolved
            .iter()
            .map(|command| format!("  `{command}`"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Fails on a NEW duplicate in this subject; returns the allowlisted commands
/// this subject still fans out, for the union above.
fn check_no_duplicate_command_registrations_per_matcher(
    subject: &AuditSubject,
) -> BTreeSet<&'static str> {
    let AuditSubject {
        label,
        hint,
        refs: all_refs,
        ..
    } = subject;

    let allowed: BTreeSet<&'static str> = KNOWN_DUPLICATE_REGISTRATIONS.iter().copied().collect();

    let mut counts: BTreeMap<(&str, &str, usize, &str), usize> = BTreeMap::new();
    for (dir, refs) in all_refs {
        for r in refs {
            *counts
                .entry((
                    dir.as_str(),
                    r.event_type.as_str(),
                    r.matcher_index,
                    r.command.as_str(),
                ))
                .or_default() += 1;
        }
    }

    let mut new_offenders = Vec::new();
    let mut still_duplicated: BTreeSet<&'static str> = BTreeSet::new();
    for ((dir, event, index, command), count) in &counts {
        if *count < 2 {
            continue;
        }
        if let Some(entry) = allowed.iter().find(|allowed| *allowed == command) {
            still_duplicated.insert(entry);
            continue;
        }
        new_offenders.push(format!(
            "  {dir}/hooks.json {event} matcher[{index}] -> `{command}` registered {count}x"
        ));
    }

    assert!(
        new_offenders.is_empty(),
        "[{label}] a command is registered more than once inside one matcher block, so one \
         tool call spawns that many identical hook processes:\n{}\n\n\
         Consolidate the entries in the plugin's hooks.json (one registration, a broader \
         `if:` filter, or let the binary's own matching do the precision work), or — if the \
         fan-out is deliberate — add the command to KNOWN_DUPLICATE_REGISTRATIONS with the \
         wiring cleanup tracked at {DUPLICATE_REGISTRATION_TRACKING_REF}.\n\
         {hint}",
        new_offenders.join("\n")
    );

    // Self-expiring, the same discipline `pending_wiring_hooks_are_still_unwired`
    // applies to PENDING_WIRING_HOOKS: an entry that no longer names a real
    // duplicate is dead cover for the next one. Judged by the caller, over the
    // union of every subject.
    still_duplicated
}

fn scan_fixture(resolved: &[&str], missing: &[&'static str], monorepo_present: bool) -> PluginScan {
    scan_fixture_from(
        resolved,
        missing,
        monorepo_present,
        RootSource::GitCommonDir,
    )
}

fn scan_fixture_from(
    resolved: &[&str],
    missing: &[&'static str],
    monorepo_present: bool,
    root_source: RootSource,
) -> PluginScan {
    PluginScan {
        resolved: resolved
            .iter()
            .map(|dir| ((*dir).to_string(), Vec::new()))
            .collect(),
        missing: missing
            .iter()
            .map(|dir| {
                (
                    *dir,
                    [
                        PathBuf::from(format!("/ws/cadence/plugins/{dir}/hooks/hooks.json")),
                        PathBuf::from(format!("/ws/{dir}/hooks/hooks.json")),
                    ],
                )
            })
            .collect(),
        monorepo_present,
        root_source,
        workspace_root: PathBuf::from("/ws"),
    }
}

/// An operator-named root with no checkout in it is an operator error, and a
/// root nothing actually looked for cannot license a clean verdict. Only the
/// tier that searched — git's own answer for where the workspace is — may skip.
#[test]
fn only_a_searched_root_may_skip() {
    for source in [RootSource::Override, RootSource::ManifestParent] {
        let scan = scan_fixture_from(&[], &["cadence"], false, source);
        assert_eq!(
            scan.verdict(),
            ScanVerdict::Fail,
            "{source:?} must not reach a skip"
        );
        assert!(
            scan.partial_resolve_report()
                .contains(&format!("{source:?}"))
        );
    }

    assert_eq!(
        scan_fixture_from(&[], &["cadence"], false, RootSource::GitCommonDir).verdict(),
        ScanVerdict::Skip
    );
}

/// The matcher predicate behind `bash_hooks_have_if_filter`: a hook spawns on
/// every Bash call whether the matcher is the bare name, an alternation, or a
/// wildcard, so all three must read as Bash.
#[test]
fn bash_matchers_are_recognized_beyond_the_literal_name() {
    for matcher in [
        "Bash",
        "*",
        "^Bash$|^Edit$",
        "Bash|Edit|Write",
        "^Bash$|^mcp__.*(delete|remove).*",
    ] {
        assert!(
            matcher_matches_bash(matcher),
            "{matcher:?} fires on Bash and must be seen as a Bash matcher"
        );
    }

    for matcher in ["Edit|Write", "AskUserQuestion", "Read|Grep", "", "Skill"] {
        assert!(
            !matcher_matches_bash(matcher),
            "{matcher:?} does not fire on Bash"
        );
    }
}

/// Nothing resolved AND no monorepo checkout is the bare-CI case: skip.
#[test]
fn absent_monorepo_scan_skips() {
    let scan = scan_fixture(&[], &["cadence", "cadence-rules"], false);

    assert_eq!(scan.verdict(), ScanVerdict::Skip);
    assert!(scan.skip_report().contains("SKIPPED"));
    enforce_complete_scan(&scan); // a skip is not a failure
}

/// Nothing resolved while the checkout IS present means every path this audit
/// knows is stale — a finding, never a skip.
#[test]
fn present_monorepo_with_nothing_resolved_fails() {
    let scan = scan_fixture(&[], &["cadence", "cadence-rules"], true);

    assert_eq!(scan.verdict(), ScanVerdict::Fail);
}

/// A partial resolve is a broken environment. The report names the unresolved
/// plugin and every path tried — the two facts the old silent skip withheld.
#[test]
fn partial_scan_fails_and_names_the_plugin() {
    let scan = scan_fixture(&["cadence"], &["cadence-retired"], true);

    assert_eq!(scan.verdict(), ScanVerdict::Fail);

    let report = scan.partial_resolve_report();
    assert!(report.contains("cadence-retired"), "report: {report}");
    assert!(
        report.contains("/ws/cadence/plugins/cadence-retired/hooks/hooks.json"),
        "report: {report}"
    );
    assert!(report.contains("refusing to audit"), "report: {report}");
}

/// A complete scan runs.
#[test]
fn complete_scan_runs() {
    let scan = scan_fixture(&["cadence", "cadence-rules"], &[], true);

    assert_eq!(scan.verdict(), ScanVerdict::Run);
    enforce_complete_scan(&scan);
}

/// The gate itself, not just its classifier: `require_plugin_refs!` delegates
/// the fail-closed branch here, so this is the assertion that binds the
/// mechanism. Inverting the macro's condition — the regression that produced
/// the original false green — fails this test.
#[test]
#[should_panic(expected = "refusing to audit")]
fn enforce_complete_scan_panics_on_a_partial_scan() {
    enforce_complete_scan(&scan_fixture(&["cadence"], &["cadence-retired"], true));
}

#[test]
fn no_plugin_hooks_duplicated_in_settings_json() {
    let (shell_scripts, binary_dispatches) = settings_json_hooks();
    for subject in audit_subjects() {
        check_no_plugin_hooks_duplicated_in_settings_json(
            &subject,
            &shell_scripts,
            &binary_dispatches,
        );
    }
}

fn check_no_plugin_hooks_duplicated_in_settings_json(
    subject: &AuditSubject,
    shell_scripts: &[String],
    binary_dispatches: &[String],
) {
    let AuditSubject {
        label,
        hint,
        refs: all_refs,
        ..
    } = subject;

    // Collect all plugin-registered commands for comparison
    let plugin_commands = registered_commands(all_refs);

    let mut duplicates = Vec::new();

    // Check if settings.json dispatches any cadence-hooks subcommands already in plugins
    for dispatch in binary_dispatches {
        if plugin_commands.contains(dispatch.as_str()) {
            duplicates.push(format!(
                "  settings.json dispatches `{dispatch}` (already registered in a plugin)"
            ));
        }
    }

    // Check if settings.json shell scripts overlap with binary subcommands by name.
    // e.g., "nudge-untracked-on-commit.sh" overlaps with "warn-untracked" via the
    // keyword `untracked`.
    //
    // Tokenize the filename on word boundaries and require **exact-token** matches
    // against plugin keywords. Substring matching produced false positives where
    // unrelated subcommands shared a stem — e.g. `block-vault-git-writes.sh`
    // matched both `writes` (from `prevent-secret-writes`) and `write` (from
    // `guard-gh-write`) as substrings, even though `write` is not a token in
    // the filename.
    let plugin_keywords: BTreeSet<&str> = plugin_commands
        .iter()
        .flat_map(|cmd| {
            cmd.split_whitespace()
                .nth(1) // the subcommand part
                .into_iter()
                .flat_map(|s| s.split('-'))
        })
        .filter(|kw| kw.len() > 3) // skip short words like "git", "gh"
        .collect();

    for script in shell_scripts {
        let filename = script.rsplit('/').next().unwrap_or(script).to_lowercase();
        if KNOWN_DISTINCT_SETTINGS_SCRIPTS.contains(&filename.as_str()) {
            continue;
        }
        let filename_tokens: BTreeSet<String> = filename
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect();
        let matching_keywords: Vec<&&str> = plugin_keywords
            .iter()
            .filter(|kw| filename_tokens.contains(**kw))
            .collect();
        if matching_keywords.len() >= 2 {
            duplicates.push(format!(
                "  settings.json has `{script}` (keywords {:?} overlap with plugin hooks)",
                matching_keywords
            ));
        }
    }

    assert!(
        duplicates.is_empty(),
        "[{label}] settings.json duplicates hooks already provided by plugins:\n{}\n\n\
         Remove from settings.json — plugins handle these via hooks.json.\n\
         If the overlap is only in the filename keywords and the jobs are unrelated,\n\
         add the script to KNOWN_DISTINCT_SETTINGS_SCRIPTS with the distinction.\n\
         {hint}",
        duplicates.join("\n")
    );
}

/// Parse main.rs to extract which HookEvent each subcommand uses.
/// Returns a map of "plugin subcommand" -> "PreToolUse" or "PostToolUse".
fn main_rs_event_types() -> BTreeMap<String, String> {
    let main_rs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/main.rs");
    let content =
        std::fs::read_to_string(&main_rs).unwrap_or_else(|e| panic!("failed to read main.rs: {e}"));

    let mut result = BTreeMap::new();

    // Find each `check_plan` row, `CheckPlan::new(Box::new(module::Check), pre)`,
    // or the legacy `run_check_from_stdin(&..., pre)` form. The event variable
    // (`pre`/`post`/`session`) is the last argument in both. We correlate with
    // the match arm above to get the subcommand.
    //
    // Strategy: scan for lines containing the dispatch call, extract the event
    // variable, then look backwards for the enum variant.

    let lines: Vec<&str> = content.lines().collect();
    // A dispatch site is a `check_plan` row (`CheckPlan::new(`, the table
    // both the standalone and the `group` dispatch read), or a legacy direct
    // `run_logged_check` / `run_check_from_stdin` call.
    let is_dispatch_site = |line: &str| {
        line.contains("CheckPlan::new(")
            || line.contains("run_logged_check")
            || line.contains("run_check_from_stdin")
    };
    for (i, line) in lines.iter().enumerate() {
        if !is_dispatch_site(line) {
            continue;
        }

        // Determine event type from the last argument. After rustfmt, the event
        // variable (pre/post) may be on the same line, or up to 2 lines below
        // when the call is split across multiple lines. Collapse whitespace so
        // `,\n                pre,` becomes `, pre,`.
        //
        // The window runs to the *arm boundary*, not a fixed line count. A
        // fixed 3-line window failed in both directions: it spilled into the
        // following arm when rustfmt collapsed a short one onto a single line
        // (and since `post`/`session` are tested before `pre`, the neighbour's
        // event won), and it fell short of a struct-variant arm whose event
        // argument lands four lines down — which is how `cadence
        // platform-drift` dropped out of this map entirely, unnoticed because
        // the consuming assertion skips any command it cannot find.
        // A top-level item (column-0 `fn`/`}`/doc comment) also ends the window:
        // the last arm's window must not spill past its dispatch function into
        // unrelated code, where an argument like `, session_id` reads as an event.
        let arm_end = ((i + 1)..lines.len())
            .find(|k| {
                let l = lines[*k];
                is_command_arm_line(l)
                    || l.contains("=> match")
                    || l.starts_with("fn ")
                    || l.starts_with("pub fn ")
                    || l.starts_with("}")
                    || l.starts_with("///")
            })
            .unwrap_or(lines.len());
        let window: String = lines[i..arm_end]
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        // `pre_model_switch` first: `, pre_model_switch` also contains `, pre`.
        let event = if window.contains(", pre_model_switch") || window.contains("pre_model_switch)")
        {
            "PreModelSwitch"
        } else if window.contains(", post") || window.contains("post)") {
            "PostToolUse"
        } else if window.contains(", session") || window.contains("session)") {
            "SessionStart"
        } else if window.contains(", pre") || window.contains("pre)") {
            "PreToolUse"
        } else if window.contains(", prompt") || window.contains("prompt)") {
            "UserPromptSubmit"
        } else if window.contains(", stop") || window.contains("stop)") {
            "Stop"
        } else {
            continue;
        };

        // Look backwards for the enum variant (e.g., `GuardrailsCommands::WarnUntracked`).
        //
        // Only an *arm* line ends the search. `Commands::Metrics(cmd) => match
        // cmd {` also contains `Commands::`, but it is the dispatcher above the
        // arms, not an arm — telling the two apart is the character right
        // before `Commands::`: an arm's is the tail of its group identifier
        // (`MetricsCommands`), the dispatcher's is whitespace.
        for j in (0..=i).rev() {
            let prev = lines[j];
            if is_command_arm_line(prev) {
                // Extract the variant name, convert to kebab-case subcommand.
                //
                // rustfmt collapses a single-expression arm onto one line
                // (`CadenceCommands::Terminology => CheckPlan::new(`), so the arm
                // line also carries the `CheckPlan::new` call —
                // `split("::").last()` would grab the call token. Take the
                // identifier immediately after the FIRST `Commands::` instead;
                // this reads the variant cleanly from both the collapsed form and
                // the older `Variant => {` block form.
                // The pattern side only (before `=>`), then the identifier after
                // its LAST `Commands::`: that reads a group arm
                // (`CadenceCommands::Terminology => …`) and a nested pattern
                // (`Commands::Metrics(MetricsCommands::WarnStale) => …`) alike.
                let pattern = prev.split("=>").next().unwrap_or(prev);
                let after = pattern.rsplit("Commands::").next().unwrap_or("");
                let variant: String = after
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                let subcmd = to_kebab_case(&variant);

                // Determine plugin group from the Commands enum.
                //
                // Most metrics hooks are logger-dispatched (run_logged_logger)
                // and carry no HookEvent, so they never reach this scan — but
                // `metrics warn-stale` is a SessionStart *check* and does, so
                // the group has to be mapped here like any other.
                let plugin = if prev.contains("CadenceCommands") {
                    "cadence"
                } else if prev.contains("GuardrailsCommands") {
                    "guardrails"
                } else if prev.contains("RulesCommands") {
                    "rules"
                } else if prev.contains("ObsidianCommands") {
                    "obsidian"
                } else if prev.contains("MetricsCommands") {
                    "metrics"
                } else if prev.contains("SessionCommands") {
                    "session"
                } else {
                    // An arm line whose group this scan does not know. It used
                    // to keep walking backwards and adopt the *previous* arm's
                    // variant, overwriting its event: `metrics warn-stale`
                    // (SessionStart) silently rewrote `obsidian trash-guard`,
                    // and the audit asserted a mismatch the binary does not
                    // have. Dropping the mapping instead trades that falsehood
                    // for a silent coverage hole — `hook_event_types_match_hooks_json`
                    // skips any command absent from this map — so the group
                    // must be added here rather than either.
                    panic!(
                        "main.rs line {} declares a hook dispatch under a Commands group this \
                         scan does not map:\n  {}\nAdd the group to the if-chain in \
                         main_rs_event_types(); leaving it unmapped removes every one of its \
                         hooks from the event-type check with nothing going red.",
                        j + 1,
                        prev.trim()
                    );
                };

                result.insert(format!("{plugin} {subcmd}"), event.to_string());
                break;
            }
        }
    }

    // Exact coverage, not a floor. The old floor was a constant (10) against a
    // real count of 58, so it could not see a single dropped hook — and a
    // single dropped hook is precisely what went wrong: `cadence
    // platform-drift` fell outside a fixed window and vanished from this map,
    // silently exempting it from the event-type check because the consumer
    // skips any command it cannot find. Counting the dispatch sites in the
    // file and demanding a mapping for each closes that by construction, and
    // needs no maintenance as hooks land.
    let dispatch_sites = lines.iter().filter(|line| is_dispatch_site(line)).count();
    assert_eq!(
        result.len(),
        dispatch_sites,
        "src/main.rs has {dispatch_sites} Check dispatch sites but only {} produced an \
         event mapping. A dispatch this scanner cannot read is silently exempt from \
         hook_event_types_match_hooks_json, which skips any command absent from this \
         map. Mapped: {result:?}",
        result.len()
    );
    assert!(
        result.len() > 10,
        "expected more than 10 event type mappings, found {}: {result:?}",
        result.len()
    );
    result
}

/// Does this `matcher` fire on a Bash tool call?
///
/// Claude Code treats a matcher as a regex, so exact equality with `"Bash"`
/// sees only the simplest spelling. `bash_hooks_have_if_filter` exists to
/// catch a hook that spawns a process on *every* Bash command, and that cost
/// is identical whether the matcher reads `Bash`, `^Bash$|^Edit$|…`, or `*` —
/// so the check has to see all three. `cadence-obsidian` was the case that
/// made this material: its regex alternation matched Bash while reading as
/// "not a Bash matcher" here.
///
/// Deliberately conservative — it recognizes the alternation and wildcard
/// forms the estate's manifests actually use rather than interpreting regex.
/// A matcher it cannot classify is treated as not-Bash, which under-reports;
/// over-reporting would block legitimate wiring on a guess.
fn matcher_matches_bash(matcher: &str) -> bool {
    if matcher == "*" {
        return true;
    }
    matcher.split('|').any(|alt| {
        alt.trim()
            .trim_start_matches('^')
            .trim_end_matches('$')
            .eq_ignore_ascii_case("bash")
    })
}

/// Is this line a **match arm** naming a command variant, as opposed to the
/// `Commands::<Plugin>(cmd) => match cmd {` dispatcher that introduces a group?
///
/// Three shapes carry `Commands::` in `src/main.rs`:
///
/// - `GuardrailsCommands::WarnUntracked => …` — a group arm. The character
///   before `Commands::` is the tail of the group identifier.
/// - `Commands::Doctor => …` — a **top-level** arm. Nothing precedes
///   `Commands::`, same as the dispatcher, so the preceding character alone
///   cannot tell them apart. Today no top-level arm dispatches a check, but
///   one that did would be skipped by the backwards scan, which would then
///   walk into the previous group's last arm and overwrite that hook's event —
///   the falsehood-about-production-code failure again, and silent whenever
///   the overwritten value happens to match.
/// - `Commands::Guardrails(cmd) => match cmd {` — the dispatcher. It is the
///   only shape that binds a variable and delegates, so a trailing `=> match`
///   identifies it positively.
fn is_command_arm_line(line: &str) -> bool {
    let Some(idx) = line.find("Commands::") else {
        return false;
    };

    // A group arm: the identifier tail is right there.
    if line[..idx]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return true;
    }

    // Bare `Commands::` — an arm unless it is the delegating dispatcher.
    !line.contains("=> match")
}

/// Convert PascalCase to kebab-case (e.g., "WarnMainBranch" -> "warn-main-branch").
fn to_kebab_case(s: &str) -> String {
    let mut result = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                result.push('-');
            }
            result.push(c.to_lowercase().next().unwrap());
        } else {
            result.push(c);
        }
    }
    result
}

#[test]
fn hook_event_types_match_hooks_json() {
    let main_events = main_rs_event_types();
    for subject in audit_subjects() {
        check_hook_event_types_match_hooks_json(&subject, &main_events);
    }
}

/// Subcommands deliberately wired on **more than one** hook event.
///
/// Their dispatch resolves the event it reports from the payload's own
/// `hook_event_name`, so the single `HookEvent` main.rs passes is only the
/// fallback for an unmodeled event — comparing it for equality would report a
/// mismatch the binary does not have. Each entry lists every event the
/// subcommand models, and the wiring is checked against that set instead.
///
/// Derived from the binary's own registry (`manifest --format json`, the
/// `events` array), so a second multi-event hook needs only its `events:` row
/// in `src/registry.rs` — there is no table here to keep in step
/// (cameronsjo/cadence-hooks#957).
///
/// (`<plugin> <subcommand>` -> allowed hooks.json event keys)
fn multi_event_hooks() -> BTreeMap<String, Vec<String>> {
    let out = Command::new(env!("CARGO_BIN_EXE_cadence-hooks"))
        .env_remove("CLAUDE_CODE_REMOTE")
        .args(["manifest", "--format", "json"])
        .output()
        .expect("run `cadence-hooks manifest --format json`");
    assert!(out.status.success(), "manifest exited non-zero");
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("manifest is JSON");
    let mut map = BTreeMap::new();
    for hook in doc["hooks"].as_array().expect("hooks array") {
        let events: Vec<String> = hook["events"]
            .as_array()
            .expect("every manifest row carries `events`")
            .iter()
            .map(|e| e.as_str().expect("event name").to_string())
            .collect();
        if events.len() > 1 {
            map.insert(
                format!(
                    "{} {}",
                    hook["plugin"].as_str().expect("plugin"),
                    hook["name"].as_str().expect("name")
                ),
                events,
            );
        }
    }
    map
}

/// The derivation is live: a single-event hook must not appear, and every
/// derived hook carries more than one event (cameronsjo/cadence-hooks#957).
#[test]
fn multi_event_hooks_derive_from_the_registry() {
    let derived = multi_event_hooks();
    assert!(!derived.contains_key("cadence terminology"));
    for (command, events) in &derived {
        assert!(events.len() > 1, "{command}: {events:?}");
    }
}

fn check_hook_event_types_match_hooks_json(
    subject: &AuditSubject,
    main_events: &BTreeMap<String, String>,
) {
    let AuditSubject {
        label,
        hint,
        refs: all_refs,
        ..
    } = subject;

    let multi_event = multi_event_hooks();
    let mut mismatches = Vec::new();
    // Events actually wired for each multi-event command in this subject. A
    // half-wiring — the subcommand on one of its two events — is the failure
    // this repo keeps hitting ("a fully-tested subcommand can ship and do
    // nothing"), and set-membership alone cannot see it.
    let mut multi_event_seen: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for refs in all_refs.values() {
        for r in refs {
            // A multi-event subcommand reports the event from the payload, so
            // the one event main.rs passes is a fallback and equality would
            // report a mismatch the binary does not have. Its wiring is still
            // checked — against the set of events it models.
            if let Some((command, allowed)) = multi_event.get_key_value(&r.command) {
                if !allowed.contains(&r.event_type) {
                    mismatches.push(format!(
                        "  `{}`: hooks.json wires it on {} but the subcommand models only {}",
                        r.command,
                        r.event_type,
                        allowed.join(", ")
                    ));
                }
                multi_event_seen
                    .entry(command.as_str())
                    .or_default()
                    .insert(r.event_type.clone());
                continue;
            }
            if let Some(main_event) = main_events.get(&r.command)
                && main_event != &r.event_type
            {
                mismatches.push(format!(
                    "  `{}`: hooks.json says {} but main.rs passes HookEvent::{}",
                    r.command, r.event_type, main_event
                ));
            }
        }
    }

    // Wired on one of its events but not the others: the missing half is dead,
    // and nothing else in this file can see it. Skipped entirely while the
    // command appears in no hooks.json at all — that state is
    // `PENDING_WIRING_HOOKS`' to police, and `pending_wiring_hooks_are_still_unwired`
    // forces the row out the moment any wiring lands.
    for (command, allowed) in &multi_event {
        let Some(seen) = multi_event_seen.get(command.as_str()) else {
            continue;
        };
        let missing: Vec<&str> = allowed
            .iter()
            .map(String::as_str)
            .filter(|event| !seen.contains(*event))
            .collect();
        if !missing.is_empty() {
            mismatches.push(format!(
                "  `{command}`: wired on {} but not on {}. The subcommand models all of \
                 [{}]; an unwired half never fires",
                seen.iter().cloned().collect::<Vec<_>>().join(", "),
                missing.join(", "),
                allowed.join(", ")
            ));
        }
    }

    assert!(
        mismatches.is_empty(),
        "[{label}] hook event type mismatch between hooks.json and main.rs:\n{}\n\n\
         The HookEvent passed to run_check_from_stdin must match the event key \
         in hooks.json. PreToolUse hooks emit PreToolUse JSON, PostToolUse hooks \
         emit PostToolUse JSON — using the wrong one means additionalContext \
         won't reach the model.\n\
         {hint}",
        mismatches.join("\n")
    );
}

// The namespace-parity test against the plugin's `redact-check.sh` was
// deleted with the script itself (cadence-hooks#390): the `redact-scan` CLI
// subcommand is now the single engine, so there is no second namespace list
// to drift.

/// Interpreters whose argv[0] — or the command that follows a leading `env`
/// invocation — is never itself a checkable script path. The actual script is
/// the interpreter's first NON-FLAG argument, not necessarily argv[1]:
/// `python3 -u /path/hook.py` has a flag in between.
const SCRIPT_INTERPRETERS: &[&str] = &[
    "python3", "python", "bash", "sh", "zsh", "node", "ruby", "perl",
];

/// Skip a leading `env` invocation — and its own flags / `VAR=value`
/// assignments — to the command it actually runs.
///
/// `/usr/bin/env python3 /path/hook.py` must be judged as a python3
/// invocation, not as `env` itself: `env` isn't in [`SCRIPT_INTERPRETERS`], so
/// without unwrapping it, `/usr/bin/env` (which always exists) would be the
/// checked target and the audit would pass having never looked at the script
/// at all (cadence-hooks#464 review — the same bug in a different spelling).
fn skip_env_prefix(tokens: &[String]) -> &[String] {
    let Some(first) = tokens.first() else {
        return tokens;
    };
    if cadence_hooks_core::shell::basename(first) != "env" {
        return tokens;
    }
    let mut i = 1;
    while let Some(t) = tokens.get(i) {
        if t.starts_with('-') || t.contains('=') {
            i += 1;
        } else {
            break;
        }
    }
    &tokens[i..]
}

/// Pick the token in a settings.json hook `command` that names a script path
/// to existence-check.
///
/// - `Some(Some(path))` — check `path` for existence.
/// - `Some(None)` — an interpreter-led command (argv[0], or the command after
///   unwrapping a leading `env`) with no resolvable non-flag script argument
///   at all (`python3 -u -O`). This must FAIL the audit, not skip it — an
///   interpreter invocation with nothing to check is cadence-hooks#464's bug
///   in a different spelling: silently unaudited, not proven safe.
/// - `None` — a bare, non-interpreter command with no path-shaped token
///   (`bd prime`) — nothing to check, a legitimate skip.
///
/// A quoted interpreter+script command (`"/usr/bin/python3" "/path/hook.py"
/// args`) naively PathBuf'd as one raw string never exists — quotes and args
/// never form a real path. Tokenizing (quote-aware,
/// [`cadence_hooks_core::shell::tokenize`]) splits it into argv first.
fn script_check_target(command: &str) -> Option<Option<String>> {
    let tokens = cadence_hooks_core::shell::tokenize(command);
    let rest = skip_env_prefix(&tokens);
    let first = rest.first()?;

    let is_interpreter = SCRIPT_INTERPRETERS.contains(&cadence_hooks_core::shell::basename(first));

    if is_interpreter {
        let script = rest.iter().skip(1).find(|t| !t.starts_with('-'));
        return Some(script.cloned());
    }

    if first.contains('/') || first.starts_with('~') {
        Some(Some(first.clone()))
    } else {
        None
    }
}

/// Does the script a settings.json hook `command` names exist on disk, after
/// expanding a LEADING `~` against `home` (via
/// [`cadence_hooks_core::paths::expand_tilde_with`] — never a blind
/// `str::replace('~', home)`, which would mangle a real path like
/// `/opt/a~b/hook.sh` into a false missing-script report)?
///
/// `None` — a bare command with no checkable path, a legitimate skip.
/// `Some(false)` covers both "the script is missing" AND "an interpreter-led
/// command resolved no script argument at all" — the latter must fail the
/// audit, not silently pass (see [`script_check_target`]).
fn shell_script_exists(command: &str, home: &str) -> Option<bool> {
    match script_check_target(command)? {
        Some(target) => Some(cadence_hooks_core::paths::expand_tilde_with(&target, home).exists()),
        None => Some(false),
    }
}

#[test]
fn settings_json_shell_scripts_exist() {
    let (shell_scripts, _) = settings_json_hooks();
    // Empty means no registered hooks to verify (live mode with no
    // `~/.claude/settings.json`, or no resolvable home) — nothing to assert.
    if shell_scripts.is_empty() {
        return;
    }
    let home = audit_settings_home()
        .expect("settings_json_hooks returned scripts, so a home dir resolved")
        .to_string_lossy()
        .into_owned();

    let mut missing = Vec::new();
    for script in &shell_scripts {
        if shell_script_exists(script, &home) == Some(false) {
            missing.push(format!("  {script} (file not found)"));
        }
    }

    assert!(
        missing.is_empty(),
        "settings.json references shell scripts that don't exist:\n{}",
        missing.join("\n")
    );
}

#[test]
fn shell_script_exists_quoted_interpreter_and_script() {
    // Cargo.toml is a file this test binary already knows exists at compile
    // time — no tempdir/write needed just to get an existing path.
    let script_path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let cmd = format!("\"/usr/bin/python3\" \"{script_path}\" --flag value");

    assert_eq!(shell_script_exists(&cmd, "/home/nobody"), Some(true));
}

#[test]
fn shell_script_exists_bare_path() {
    let script_path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");

    assert_eq!(shell_script_exists(script_path, "/home/nobody"), Some(true));
}

#[test]
fn shell_script_exists_interpreter_with_missing_script() {
    let cmd = "\"/usr/bin/python3\" \"/definitely/does/not/exist/hook.py\" --flag";

    assert_eq!(shell_script_exists(cmd, "/home/nobody"), Some(false));
}

#[test]
fn shell_script_exists_none_for_bare_command() {
    // "bd prime" has no `/` or `~` in either token — nothing to check.
    assert_eq!(shell_script_exists("bd prime", "/home/nobody"), None);
}

#[test]
fn shell_script_exists_interpreter_flag_before_script() {
    // `python3 -u /path/hook.py`: the naive "argv[1] is the script" logic
    // would pick `-u`, a flag, as the "script" and always report missing. The
    // real script is the interpreter's first NON-FLAG argument.
    let script_path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let cmd = format!("python3 -u {script_path}");

    assert_eq!(shell_script_exists(&cmd, "/home/nobody"), Some(true));
}

#[test]
fn shell_script_exists_env_wrapped_interpreter() {
    // `/usr/bin/env python3 /path/hook.py`: `env` is not in
    // SCRIPT_INTERPRETERS, so without unwrapping it, `/usr/bin/env` itself —
    // which always exists — would be the checked target, passing the audit
    // having never touched the script.
    let script_path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let cmd = format!("/usr/bin/env python3 {script_path}");

    assert_eq!(shell_script_exists(&cmd, "/home/nobody"), Some(true));
}

#[test]
fn shell_script_exists_interpreter_no_resolvable_script_fails() {
    // An interpreter-led command whose every argument is a flag has no
    // resolvable script at all — this must FAIL the audit (Some(false)), not
    // silently skip it (None). A skip here is the same #464 bug in a
    // different spelling: a hook wired to an interpreter with nothing to
    // check would go unaudited rather than flagged.
    let cmd = "python3 -u -O";

    assert_eq!(shell_script_exists(cmd, "/home/nobody"), Some(false));
}

// ---------- Resolver + parser unit tests ----------
//
// Hermetic: they build their own fixture layouts and parse fixed strings, so
// they assert the same thing on a developer machine and on a bare CI runner —
// unlike the cross-repo assertions above, which depend on a sibling checkout.

/// Create `<root>/<relative>` and every parent directory, with `hooks.json`-ish
/// placeholder content (the resolver only probes existence).
fn touch_fixture(root: &Path, relative: &str) -> PathBuf {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().expect("fixture path has a parent"))
        .expect("failed to create fixture directory");
    std::fs::write(&path, "{}").expect("failed to write fixture file");
    path
}

#[test]
fn plugin_hooks_json_prefers_monorepo_over_legacy() {
    // The direct regression guard for the shadowing hazard: a retired
    // standalone checkout is FROZEN at its split-off commit, so if it won the
    // resolution it would report every hook added since as unregistered.
    let tmp = tempfile::TempDir::new().expect("failed to create tempdir");
    let root = tmp.path();

    let monorepo = touch_fixture(root, "cadence/plugins/cadence-metrics/hooks/hooks.json");
    touch_fixture(root, "cadence-metrics/hooks/hooks.json");

    assert_eq!(
        plugin_hooks_json(root, "cadence-metrics").as_deref(),
        Some(monorepo.as_path()),
        "with both layouts present the monorepo manifest must win"
    );
}

#[test]
fn plugin_hooks_json_falls_back_to_legacy_then_none() {
    let tmp = tempfile::TempDir::new().expect("failed to create tempdir");
    let root = tmp.path();

    assert_eq!(
        plugin_hooks_json(root, "cadence-rules"),
        None,
        "neither layout present must resolve to None, not a nonexistent path"
    );

    let legacy = touch_fixture(root, "cadence-rules/hooks/hooks.json");
    assert_eq!(
        plugin_hooks_json(root, "cadence-rules").as_deref(),
        Some(legacy.as_path()),
        "a legacy-only checkout must still resolve"
    );
}

#[test]
fn hook_list_parse_groups_by_plugin_and_excludes_cli_actions() {
    // Grouping round-trip, including the two column-0 lines that are NOT group
    // headers — the bypass banner and the trailing disable summary. Neither
    // must capture the lines that follow it.
    let fixture = [
        "CADENCE_BYPASS=1 — all hooks bypassed",
        "",
        "cadence:",
        "  terminology                  PreToolUse    Block inclusive terminology violations",
        "  git-safety                   PreToolUse    Block dangerous git operations (disabled)",
        "",
        "session:",
        "  start                        SessionStart  Register this session",
        "  heartbeat                    logger        Touch this session's registry file",
        "",
        "Disabled via CADENCE_DISABLE: git-safety",
    ]
    .join("\n");

    let parsed = parse_hook_list(&fixture);
    let expected: BTreeSet<String> = [
        "cadence terminology",
        "cadence git-safety",
        "session start",
        "session heartbeat",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(parsed, expected, "hook list grouping did not round-trip");

    // Against the real binary: `list` renders the HOOKS registry, `--help`
    // renders the whole clap surface, so every hook is a subcommand but the
    // CLI actions are subcommands that are not hooks.
    let hooks = binary_hooks();
    let subcommands = binary_subcommands();

    assert!(
        hooks.is_subset(&subcommands),
        "`list` reported hooks absent from the `--help` surface: {:?}",
        hooks.difference(&subcommands).collect::<Vec<_>>()
    );
    assert!(
        hooks.len() < subcommands.len(),
        "expected `list` ({}) to be a STRICT subset of `--help` ({}) — the CLI \
         actions (declare/status/dismiss-*/record-polish) have no hook wiring",
        hooks.len(),
        subcommands.len()
    );
    assert!(
        !hooks.contains("guardrails dismiss-enforce-worktree"),
        "`guardrails dismiss-enforce-worktree` is a CLI action and must not be \
         treated as a hook awaiting hooks.json registration"
    );
    assert!(
        subcommands.contains("guardrails dismiss-enforce-worktree"),
        "the fixture for this assertion is stale — `guardrails \
         dismiss-enforce-worktree` is no longer a subcommand at all"
    );
}

/// Session liveness rides `session persist-plan-approval` (the throttled
/// heartbeat in `crates/session/src/heartbeat.rs`, cameronsjo/cadence-hooks#902),
/// so that entry must stay on every `PostToolUse`: matcher `*`, no `if:`.
/// Narrowing it to `ExitPlanMode` — which its name invites — would make busy
/// sessions read as stale and let `doctor --prune --apply` delete plugin dirs
/// under them, with every other test green.
#[test]
fn persist_plan_approval_stays_on_every_post_tool_use() {
    for subject in audit_subjects() {
        let label = subject.label;
        let hint = subject.hint;
        let path = plugin_hooks_json(&subject.root, "cadence")
            .unwrap_or_else(|| panic!("[{label}] cadence hooks.json not found\n\n{hint}"));
        let manifest = read_json(&path);
        let catch_all = manifest["hooks"]["PostToolUse"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|entry| matches!(entry["matcher"].as_str(), None | Some("*") | Some("")))
            .flat_map(|entry| entry["hooks"].as_array().into_iter().flatten())
            .any(|hook| {
                hook["command"].as_str().is_some_and(|c| {
                    extract_dispatches(c)
                        .iter()
                        .any(|d| d == "session persist-plan-approval")
                }) && hook.get("if").is_none()
            });
        assert!(
            catch_all,
            "[{label}] `session persist-plan-approval` must be wired on PostToolUse \
             with matcher `*` and no `if:` — session liveness depends on it \
             (#902). {}\n\n{hint}",
            path.display()
        );
    }
}

/// One required entry for a [`MULTI_MATCHER_HOOKS`] row: `(event, probe)`.
type MatcherEntry = (&'static str, Option<&'static str>);

/// Hooks wired under more than one `(event, matcher)` entry, with every entry
/// each one needs.
///
/// A guard registered under several matchers is easy to half-unwire: drop one
/// entry and every other assertion in this file still passes, because the
/// command is still registered *somewhere* (#1246). `guard-runbook-scrub` was
/// the motivating case, when it also judged shell commands under the Bash
/// matcher (until cameronsjo/cadence-hooks#1442).
///
/// Each requirement is `(event, probe)`. `Some(tool)` means some entry for this
/// command under `event` must have a matcher that fires on `tool` (as
/// [`matcher_fires`] reads it); `None` means any entry under `event` will do,
/// for events whose matcher is not a tool name.
///
/// [`every_multi_matcher_hook_is_pinned`] keeps the table complete: a command
/// that gains a second entry must be added here with all of its entries.
/// A hook already in the table that gains another entry is NOT caught by
/// that test: add the new entry to its row by hand, or losing it later
/// passes every assertion.
const MULTI_MATCHER_HOOKS: &[(&str, &[MatcherEntry])] = &[
    (
        "cadence memory-guard",
        &[
            ("PreToolUse", Some("Write")),
            ("PreToolUse", Some("Edit")),
            ("PreToolUse", Some("mcp__fs__write_file")),
        ],
    ),
    (
        "cadence prevent-secret-leaks",
        &[
            ("PreToolUse", Some("Bash")),
            ("PreToolUse", Some("Read")),
            ("PreToolUse", Some("Grep")),
        ],
    ),
    (
        "cadence prevent-secret-writes",
        &[
            ("PreToolUse", Some("Bash")),
            ("PreToolUse", Some("Write")),
            ("PreToolUse", Some("Edit")),
            ("PreToolUse", Some("mcp__fs__write_file")),
        ],
    ),
    (
        "cadence redact-external-content",
        &[
            ("PreToolUse", Some("Bash")),
            ("PreToolUse", Some("Write")),
            ("PreToolUse", Some("Edit")),
        ],
    ),
    (
        "cadence terminology",
        &[
            ("PreToolUse", Some("Write")),
            ("PreToolUse", Some("Edit")),
            ("PreToolUse", Some("mcp__fs__write_file")),
        ],
    ),
    (
        "cadence warn-overshare",
        &[
            ("PreToolUse", Some("Bash")),
            ("PreToolUse", Some("Write")),
            ("PreToolUse", Some("Edit")),
            ("PreToolUse", Some("mcp__fs__write_file")),
        ],
    ),
    (
        "guardrails enforce-worktree",
        &[
            ("PreToolUse", Some("Bash")),
            ("PreToolUse", Some("Edit")),
            ("PreToolUse", Some("Write")),
            ("PreToolUse", Some("mcp__fs__write_file")),
        ],
    ),
    (
        "guardrails guard-dotfiles",
        &[
            ("PreToolUse", Some("Edit")),
            ("PreToolUse", Some("Write")),
            ("PreToolUse", Some("mcp__fs__write_file")),
        ],
    ),
    (
        "guardrails guard-runbook-scrub",
        &[
            ("PreToolUse", Some("Edit")),
            ("PreToolUse", Some("Write")),
            ("PreToolUse", Some("MultiEdit")),
            ("PreToolUse", Some("mcp__fs__write_file")),
        ],
    ),
    (
        "guardrails warn-main-branch",
        &[
            ("PreToolUse", Some("Edit")),
            ("PreToolUse", Some("Write")),
            ("PreToolUse", Some("mcp__fs__write_file")),
        ],
    ),
    (
        "session guard",
        &[
            ("PreToolUse", Some("Bash")),
            ("PreToolUse", Some("Edit")),
            ("PreToolUse", Some("Write")),
        ],
    ),
    (
        "guardrails warn-agent-dispatch",
        &[("PreToolUse", Some("Agent")), ("PreToolUse", Some("Task"))],
    ),
    (
        "obsidian trash-guard",
        &[
            ("PreToolUse", Some("Bash")),
            ("PreToolUse", Some("Write")),
            ("PreToolUse", Some("mcp__obsidian__delete_note")),
        ],
    ),
    (
        "rules validate-frontmatter",
        &[("PreToolUse", Some("Edit")), ("PreToolUse", Some("Write"))],
    ),
    (
        "metrics log-ask-user-question",
        &[
            ("PreToolUse", Some("AskUserQuestion")),
            ("PostToolUse", Some("AskUserQuestion")),
        ],
    ),
    (
        "metrics log-subagent",
        &[("SubagentStart", None), ("SubagentStop", None)],
    ),
];

/// Does `matcher` fire on the literal name `probe`?
///
/// Reads only the forms the estate's manifests use: empty or `*` (everything)
/// and `|`-separated literal alternatives, optionally `^…$`-anchored. A regex
/// alternative such as `mcp__.*(write|edit)` never equals a plain tool name, so
/// it neither matches nor breaks the literal alternatives beside it. Unlike
/// [`matcher_matches_bash`] the comparison is exact: matchers are
/// case-sensitive, and a pin should not pass on a spelling the platform would
/// not fire on.
fn matcher_covers(matcher: &str, probe: &str) -> bool {
    if matcher.is_empty() || matcher == "*" {
        return true;
    }
    matcher
        .split('|')
        .any(|alt| alt.trim().trim_start_matches('^').trim_end_matches('$') == probe)
}

#[test]
fn matcher_covers_reads_literal_alternatives_only() {
    assert!(matcher_covers("", "Bash"));
    assert!(matcher_covers("*", "Write"));
    assert!(matcher_covers("Bash", "Bash"));
    assert!(matcher_covers("^Bash$|^Edit$", "Edit"));
    assert!(matcher_covers(
        "Write|Edit|MultiEdit|mcp__.*(write|edit|create).*",
        "MultiEdit"
    ));
    assert!(!matcher_covers("Write|Edit", "Bash"));
    assert!(!matcher_covers("bash", "Bash"));
    assert!(!matcher_covers("mcp__.*(write|edit).*", "Edit"));
}

/// MCP tools that post or publish, one or two per server family the
/// redaction hook must see (CAM-714): GitHub, Linear, Slack, Gmail and the
/// docs tool. A name the wiring's own word list would miss (`save_issue`,
/// `send_message`, `update`) is the point.
const MCP_POSTING_PROBES: &[&str] = &[
    "mcp__github__create_issue",
    "mcp__github__add_issue_comment",
    "mcp__plugin_linear_linear__save_issue",
    "mcp__plugin_linear_linear__save_comment",
    "mcp__slack__slack_post_message",
    "mcp__claude_ai_Gmail__send_message",
    "mcp__claude_ai_Claude_Docs__update",
];

/// Local tools that skip the identity tier (`IDENTITY_EXEMPT_MCP_TOOLS` and
/// rea in `redact_external_content.rs`). The wiring routes them like any MCP
/// call; the binary still runs the credential tier on them.
const MCP_LOCAL_PROBES: &[&str] = &[
    "mcp__c3__compact",
    "mcp__easel__chart",
    "mcp__herdr-bridge__read",
    "mcp__rea__set_comment",
];

/// Does `matcher` fire on `probe`, read as the platform reads it: literal
/// alternatives exactly ([`matcher_covers`]), anything else as a regex over
/// the whole name.
fn matcher_fires(matcher: &str, probe: &str) -> bool {
    matcher_covers(matcher, probe)
        || regex::Regex::new(&format!("^(?:{matcher})$")).is_ok_and(|re| re.is_match(probe))
}

#[test]
fn matcher_fires_reads_regex_alternatives() {
    assert!(matcher_fires(
        "Write|Edit|mcp__.*",
        "mcp__github__create_issue"
    ));
    assert!(matcher_fires("Write|Edit|mcp__.*", "Edit"));
    assert!(!matcher_fires(
        "mcp__.*(write|edit).*",
        "mcp__linear__save_issue"
    ));
    assert!(!matcher_fires("mcp__.*", "Bash"));
}

#[test]
fn every_mcp_call_reaches_redact_external_content_once() {
    for subject in audit_subjects() {
        let label = subject.label;
        let hint = &subject.hint;
        let matchers: Vec<&str> = subject
            .refs
            .values()
            .flatten()
            .filter(|r| {
                r.command == "cadence redact-external-content" && r.event_type == "PreToolUse"
            })
            .map(|r| r.matcher.as_str())
            .collect();
        let mut wrong = Vec::new();
        // `Write` and `Edit` share the entry, so a matcher edit that drops
        // them is caught here too.
        let file_tools = ["Write", "Edit"];
        for probe in MCP_POSTING_PROBES
            .iter()
            .chain(MCP_LOCAL_PROBES)
            .chain(file_tools.iter())
        {
            let runs = matchers.iter().filter(|m| matcher_fires(m, probe)).count();
            if runs != 1 {
                wrong.push(format!("{probe}: {runs} runs"));
            }
        }
        assert!(
            wrong.is_empty(),
            "[{label}] redact-external-content must run exactly once on every MCP call, Write and Edit:\n  {}\n{hint}",
            wrong.join("\n  ")
        );
    }
}

#[test]
fn routed_mcp_calls_are_judged_local_tools_included() {
    // The binary leg of the routing: a token in any routed tool's input
    // blocks, local tools included. The credential tier needs no term source.
    // The term source comes from the account's home, not HOME, so the
    // identity tier is not driven here (the unit tests cover it); a clean
    // body to a local tool, which skips that tier, is the positive control.
    let home = tempfile::tempdir().unwrap();
    let metrics = tempfile::tempdir().unwrap();
    let token = ["gh", "p_"].concat() + &"aB3dE5gH7jK9mN1pQ2sT4vW6yZ8cF0hL".repeat(2)[..36];
    let verdict = |tool: &str, body: &str| {
        let payload = serde_json::json!({
            "tool_name": tool,
            "tool_input": {"body": body},
        });
        let mut child = Command::new(env!("CARGO_BIN_EXE_cadence-hooks"))
            .args(["cadence", "redact-external-content"])
            .env("HOME", home.path())
            .env("CADENCE_METRICS_DIR", metrics.path())
            .env_remove("CADENCE_DISABLE")
            .env_remove("CADENCE_BYPASS")
            .env_remove("CADENCE_ALLOW_MAIN")
            .env_remove("CADENCE_REDACTION_TERMS")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn cadence-hooks");
        use std::io::Write as _;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        child.wait().unwrap().code()
    };
    let tokened = format!("see {token}");
    let mut wrong = Vec::new();
    for tool in MCP_POSTING_PROBES.iter().chain(MCP_LOCAL_PROBES) {
        if verdict(tool, &tokened) != Some(2) {
            wrong.push(format!("{tool}: token, expected block (2)"));
        }
    }
    for tool in MCP_LOCAL_PROBES {
        if verdict(tool, "see the parser") != Some(0) {
            wrong.push(format!("{tool}: clean, expected allow (0)"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn multi_matcher_hooks_keep_every_entry() {
    for subject in audit_subjects() {
        let label = subject.label;
        let hint = &subject.hint;
        let refs: Vec<&HookRef> = subject.refs.values().flatten().collect();
        let mut missing = Vec::new();
        for (command, required) in MULTI_MATCHER_HOOKS {
            for (event, probe) in *required {
                let wired = refs.iter().any(|r| {
                    r.command == *command
                        && r.event_type == *event
                        && probe.is_none_or(|tool| matcher_fires(&r.matcher, tool))
                });
                if !wired {
                    missing.push(format!(
                        "  `{command}`: no {event} entry{}",
                        probe.map_or(String::new(), |t| format!(" whose matcher fires on `{t}`"))
                    ));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "[{label}] a hook wired under several matchers lost one of its entries (#1246):\n{}\n\n\
             Restore the entry in the plugin's hooks.json, or, if the narrowing is \
             deliberate, update MULTI_MATCHER_HOOKS in the same change.\n\n{hint}",
            missing.join("\n")
        );
    }
}

#[test]
fn every_multi_matcher_hook_is_pinned() {
    for subject in audit_subjects() {
        let label = subject.label;
        let hint = &subject.hint;
        let mut entries: BTreeMap<&str, BTreeSet<(&str, &str)>> = BTreeMap::new();
        for r in subject.refs.values().flatten() {
            entries
                .entry(r.command.as_str())
                .or_default()
                .insert((r.event_type.as_str(), r.matcher.as_str()));
        }
        let unpinned: Vec<String> = entries
            .iter()
            .filter(|(command, seen)| {
                seen.len() > 1 && !MULTI_MATCHER_HOOKS.iter().any(|(c, _)| c == *command)
            })
            .map(|(command, seen)| format!("  `{command}`: {seen:?}"))
            .collect();
        assert!(
            unpinned.is_empty(),
            "[{label}] these hooks are wired under more than one (event, matcher) \
             entry but MULTI_MATCHER_HOOKS does not pin them, so losing one entry \
             would pass every assertion here (#1246):\n{}\n\n\
             Add each with every entry it needs.\n\n{hint}",
            unpinned.join("\n")
        );
    }
}

#[test]
fn settings_audit_reads_the_fixture_unless_live_is_opted_in() {
    // Guards #1406: with the opt-in unset, the audited settings come from the
    // checked-in fixture, whatever the developer's real home registers.
    if std::env::var(LIVE_SETTINGS_ENV).as_deref() == Ok("1") {
        return;
    }
    let (shell_scripts, binary_dispatches) = settings_json_hooks();
    assert_eq!(
        shell_scripts,
        vec!["bash ~/.claude/hooks/fixture-greeter.sh".to_string()],
        "settings audit must read tests/fixtures/settings-home, not the real home"
    );
    assert!(binary_dispatches.is_empty());
}

#[test]
#[should_panic(expected = "duplicates hooks already provided")]
fn settings_dispatch_duplicating_a_plugin_hook_panics() {
    let command = "guardrails warn-untracked";
    let mut refs = BTreeMap::new();
    refs.insert(
        "cadence-guardrails".to_string(),
        vec![HookRef {
            command: command.to_string(),
            plugin: "guardrails".to_string(),
            expected_plugin: "guardrails".to_string(),
            is_bash_matcher: false,
            matcher: String::new(),
            has_if_filter: false,
            shares_unfiltered_group_anchor: false,
            event_type: "PreToolUse".to_string(),
            matcher_index: 0,
        }],
    );
    let subject = AuditSubject {
        label: "synthetic",
        hint: String::new(),
        refs,
        root: PathBuf::new(),
    };
    check_no_plugin_hooks_duplicated_in_settings_json(&subject, &[], &[command.to_string()]);
}
