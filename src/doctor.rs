//! Scan installed plugin `hooks.json` files for shell-expansion bugs
//! and subcommand version-skew (issue #39 P1).
//!
//! The single-quoted `${CLAUDE_PLUGIN_ROOT}` pattern survived in production
//! for months because the failure mode is silent: hooks return non-zero,
//! the harness logs "non-blocking", and nothing surfaces to the user.
//! Only `cadence-hooks doctor` exposes it, and most users never run it.
//!
//! This subcommand reads `~/.claude/plugins/installed_plugins.json` and scans
//! each active install's `hooks/hooks.json` (falling back to a recursive walk
//! of `~/.claude/plugins/cache/` when the manifest is absent). It flags known
//! shell-expansion patterns and unknown subcommand references, and exits
//! non-zero when violations are found so it's usable as a CI check or a
//! one-shot diagnostic.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

use crate::orphan_sizes::{Measured, OrphanSizes};
use crate::registry;
use cadence_hooks_core::capability::on_path;
use cadence_hooks_core::display::shell_single_quote;
use cadence_hooks_core::paths::cloud_sync_marker;
use cadence_hooks_metrics::log_failopen::LEDGER_WRITE_FAILED_REASON;
// The session crate's `registry` (peer-session liveness) — aliased because the
// bare name is already taken by the binary's hook-catalog `registry` above.
use cadence_hooks_session::identity as session_identity;
use cadence_hooks_session::registry as session_registry;

/// Severity of a finding: errors block (shell bugs), warnings advise (version skew).
#[derive(Debug, PartialEq)]
enum Severity {
    /// Shell-expansion bug — the command will silently misbehave.
    Error,
    /// Version skew — subcommand reference unknown to this binary.
    Warning,
    /// Context only: printed in verbose mode, never nags in `--quiet`, never
    /// moves the exit code.
    Note,
}

/// Whether a finding means wired hooks are not running — the only class
/// `doctor --quiet` reports at SessionStart. Everything else waits for a full
/// `doctor` run (the `cadence:outro` step).
///
/// Set by the construction site, never derived from `diagnosis` text: a
/// diagnosis interpolates plugin-controlled `hooks.json` names, so matching on
/// it would let a plugin promote or demote its own finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Blocker {
    /// Advisory. Full `doctor` reports it; SessionStart does not.
    No,
    /// A wired hook is not running as wired.
    Yes,
    /// As [`Blocker::Yes`], and a binary upgrade is the fix: the wiring names
    /// a subcommand this binary does not have.
    YesUpgrade,
}

/// One detected issue in a hook command.
struct Finding {
    severity: Severity,
    blocker: Blocker,
    plugin: String,
    file: PathBuf,
    line: Option<usize>,
    snippet: String,
    diagnosis: String,
    remediation: String,
}

/// Character ceiling applied to every field [`Finding::render`] sanitizes.
/// `snippet` is a raw `hooks.json` command with no bounded length of its own
/// (cameronsjo/cadence-hooks#440); `diagnosis`/`remediation` can compose
/// prose around an already-`display_safe_bounded`-clamped 200-char error
/// string from `log_failopen` (`MAX_ERROR_CHARS`), so 500 leaves real
/// content intact while still bounding a pathological one.
/// Cap on how many live peers the prune refusal NAMES. The count it reports is
/// the true total; this only bounds the rendered list, so a directory seeded
/// with records cannot flood an operator's terminal.
const MAX_NAMED_PEERS: usize = 10;

const MAX_FINDING_FIELD_CHARS: usize = 500;

impl Finding {
    /// Render this finding for terminal display. Sanitizes every
    /// file-sourced field ONCE, here, rather than at each construction site
    /// (cameronsjo/cadence-hooks#440). A `hooks.json` command snippet, an
    /// `installed_plugins.json` label, or a directory name any of them
    /// interpolated into a diagnosis/remediation string, can all carry ANSI
    /// escapes, C1 controls, or Trojan-Source bidi/Tags primitives — printed
    /// verbatim, those reorder or overwrite the rest of the terminal line.
    /// Per-call-site sanitizing is the wrong shape long-term: every future
    /// check would have to remember, and the one that forgets is invisible
    /// until someone reads the output closely. Pure and side-effect-free so
    /// completeness is testable without capturing real stdout — [`print`]
    /// is the only thing that writes it out, and it is a one-line wrapper,
    /// so no second path can bypass this sanitization.
    ///
    /// **Scope: this covers `Finding` output only.** The `--prune` route,
    /// the other `doctor` print path over third-party-influenced text, is
    /// sanitized separately by [`display_safe_path`] to the same ceiling
    /// (cameronsjo/cadence-hooks#498); a new print site outside both still
    /// has to sanitize itself.
    ///
    /// [`print`]: Finding::print
    fn render(&self) -> String {
        let level = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
        };
        let location_raw = match self.line {
            Some(n) => format!("{}:{n}", self.file.display()),
            None => self.file.display().to_string(),
        };
        let sanitize = |s: &str| {
            cadence_hooks_metrics::common::display_safe_bounded(s, MAX_FINDING_FIELD_CHARS)
        };
        let plugin = sanitize(&self.plugin);
        let location = sanitize(&location_raw);
        let snippet = sanitize(&self.snippet);
        let diagnosis = sanitize(&self.diagnosis);
        let remediation = sanitize(&self.remediation);
        // <level> [<plugin>] <file>[:line]: <diagnosis>
        //   command: <snippet>
        //   fix: <remediation>
        format!(
            "{level} [{plugin}] {location}: {diagnosis}\n  command: {snippet}\n  fix: {remediation}"
        )
    }

    fn print(&self) {
        cadence_hooks_core::outln!("{}", self.render());
    }
}

/// Whether `finding` belongs in the SessionStart (`--quiet`) report. Reads the
/// typed [`Blocker`] only — see its doc for why never the diagnosis text.
fn is_session_start_blocker(finding: &Finding) -> bool {
    finding.blocker != Blocker::No
}

/// Single-quoted env-var pattern: `'${SOMETHING}'` or `'$SOMETHING'` won't
/// expand in `/bin/sh`. Returns the matched substring for diagnostics.
fn detect_single_quoted_envvar(command: &str) -> Option<&str> {
    // Walk the string and look for `'$` that opens a single-quoted region
    // containing an env-var expansion. We don't try to be a real shell
    // parser — just match the most common failure pattern.
    let bytes = command.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\'' && bytes[i + 1] == b'$' {
            // Find the closing single quote.
            if let Some(close_offset) = command[i + 1..].find('\'') {
                let end = i + 1 + close_offset + 1;
                let span = &command[i..end];
                // Only flag if the dollar sign is followed by a var-name char
                // or an open brace (the actual expansion form). `$5 charge`
                // and similar literals should not fire.
                let after_dollar = bytes.get(i + 2).copied();
                let is_expansion = match after_dollar {
                    Some(b'{') | Some(b'_') => true,
                    Some(c) => c.is_ascii_alphabetic(),
                    None => false,
                };
                if is_expansion {
                    return Some(span);
                }
            }
        }
        i += 1;
    }
    None
}

/// Extracted `(namespace, subcommand)` from a hook command string.
/// Returns `None` when the command doesn't invoke cadence-hooks or
/// doesn't yield at least two non-flag tokens after the dispatcher.
///
/// Handles all invocation forms:
/// - `"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" ns sub ...`
/// - `'${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh' ns sub ...`
/// - `${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh ns sub ...`
/// - `cadence-hooks ns sub ...`
/// - `/opt/homebrew/bin/cadence-hooks ns sub ...`
fn extract_invocation(command: &str) -> Option<(String, String)> {
    // Tokenise on whitespace. For each token, strip outer quotes and check
    // if the basename is our dispatcher or binary name.
    let tokens: Vec<&str> = command.split_whitespace().collect();

    let dispatcher_idx = tokens.iter().enumerate().position(|(i, tok)| {
        // Strip one layer of surrounding quotes (single or double).
        let tok = tok.trim_matches(|c| c == '\'' || c == '"');
        // Take the basename (after the last '/').
        let basename = tok.rsplit('/').next().unwrap_or(tok);
        if basename == "run-cadence-hooks.sh" {
            return true;
        }
        if basename == "cadence-hooks" {
            // Skip `command -v cadence-hooks` / `which cadence-hooks` probes
            // used by inline fast-path hook commands so the subsequent
            // `exec cadence-hooks <ns> <subcmd>` is extracted.
            let prev = i
                .checked_sub(1)
                .map(|p| tokens[p].trim_matches(|c| c == '\'' || c == '"'));
            return !matches!(prev, Some("-v" | "-V" | "which"));
        }
        false
    })?;

    // The two tokens immediately after the dispatcher (skip flags starting with '-').
    // Strip outer quotes from each so a quoted namespace/subcommand doesn't
    // produce a spurious registry mismatch.
    let after = &tokens[dispatcher_idx + 1..];
    let mut non_flags = after
        .iter()
        .map(|t| t.trim_matches(|c| c == '\'' || c == '"'))
        .filter(|t| !t.starts_with('-'));

    let namespace = non_flags.next()?.to_string();
    let subcommand = non_flags.next()?.to_string();

    Some((namespace, subcommand))
}

/// The raw member tokens of a `cadence-hooks group ...` hook command, or
/// `None` when the command is not a group. Tokens run up to the first shell
/// operator or redirection (`||`, `;`, `2>/dev/null`), which the shell consumes
/// before the binary sees argv. Everything else comes back as written, flags
/// and stray quotes included, for [`judge_group_member`] to rule on.
fn group_members(command: &str) -> Option<Vec<String>> {
    let (namespace, _) = extract_invocation(command)?;
    if namespace != "group" {
        return None;
    }
    let tokens: Vec<&str> = command.split_whitespace().collect();
    let group_idx = tokens
        .iter()
        .position(|t| t.trim_matches(|c| c == '\'' || c == '"') == "group")?;
    let is_shell_syntax = |t: &str| {
        t.starts_with(['|', '&', ';', '>', '<'])
            || t.trim_start_matches(|c: char| c.is_ascii_digit())
                .starts_with(['>', '<'])
    };
    Some(
        tokens[group_idx + 1..]
            .iter()
            .take_while(|t| !is_shell_syntax(t))
            .map(|t| (*t).to_string())
            .collect(),
    )
}

/// Judge one `group` member token the way the binary will: through
/// [`crate::group::resolve`], the same resolution a group run uses, so doctor
/// cannot pass a member the binary then refuses.
fn judge_group_member(token: &str, channel: InstallChannel) -> Option<SkewDiagnosis> {
    // `<namespace>/<hook>=<value>` carries the member's one path option, and the
    // value is what a hooks.json entry quotes (`="${CLAUDE_PLUGIN_ROOT}/x.json"`).
    // Judge the name part on its own and the value's quoting on its own.
    let (name_part, option_part) = match token.split_once('=') {
        Some((name, value)) if !token.starts_with('-') => (name, Some(value)),
        _ => (token, None),
    };
    let option_unquoted = option_part.map(|v| v.trim_matches(|c| c == '\'' || c == '"'));
    let unquoted_name = name_part.trim_matches(|c| c == '\'' || c == '"');
    let unquoted_owned = match option_unquoted {
        Some(value) => format!("{unquoted_name}={value}"),
        None => unquoted_name.to_string(),
    };
    let unquoted = unquoted_owned.as_str();
    let value_quoting_unbalanced =
        option_part.is_some_and(|v| v.starts_with(['\'', '"']) != v.ends_with(['\'', '"']));
    if token.starts_with('-') {
        return Some(SkewDiagnosis {
            blocker: Blocker::Yes,
            diagnosis: format!(
                "group entry carries the flag '{token}'; `group` takes no flags, so the \
                 whole entry fails to parse and none of its checks run"
            ),
            remediation: "remove the flag from the group entry".to_string(),
        });
    }
    if unquoted_name.contains(char::is_whitespace)
        || value_quoting_unbalanced
        || (option_part.is_none() && token.starts_with(['\'', '"']) != token.ends_with(['\'', '"']))
    {
        return Some(SkewDiagnosis {
            blocker: Blocker::Yes,
            diagnosis: format!(
                "group member '{token}' is split or joined by quoting; each member must be \
                 its own unquoted <namespace>/<hook> argument"
            ),
            remediation: "write each member as a separate, unquoted argument".to_string(),
        });
    }
    match crate::group::resolve(unquoted) {
        Ok(_) => None,
        Err(crate::group::Rejected::NotAToolCheck) => Some(SkewDiagnosis {
            blocker: Blocker::Yes,
            diagnosis: format!(
                "group member '{unquoted}' is not a tool-event or SessionStart check or a \
                 lifecycle logger (a CLI action, or another logger), so a group run skips it"
            ),
            remediation: "wire it as its own hooks.json entry".to_string(),
        }),
        Err(crate::group::Rejected::BypassExempt) => Some(SkewDiagnosis {
            blocker: Blocker::Yes,
            diagnosis: format!(
                "group member '{unquoted}' must keep running under CADENCE_BYPASS, but a \
                 group stops at the bypass before its members run, so a group run skips it"
            ),
            remediation: "wire it as its own hooks.json entry".to_string(),
        }),
        Err(crate::group::Rejected::AsyncRewake) => Some(SkewDiagnosis {
            blocker: Blocker::Yes,
            diagnosis: format!(
                "group member '{unquoted}' is an asyncRewake hook; a group runs it in the \
                 foreground and never wakes Claude with its report, so a group run skips it"
            ),
            remediation: "wire it as its own hooks.json entry with asyncRewake: true".to_string(),
        }),
        Err(_) => match unquoted.split_once('/') {
            Some((ns, sub)) => judge_invocation(ns, sub, channel),
            None => Some(SkewDiagnosis {
                blocker: Blocker::Yes,
                diagnosis: format!("group member '{unquoted}' is not in <namespace>/<hook> form"),
                remediation: "write the member as <namespace>/<hook>, e.g. cadence/terminology"
                    .to_string(),
            }),
        },
    }
}

/// Diagnosis for a version-skew finding.
#[derive(Debug, PartialEq)]
struct SkewDiagnosis {
    blocker: Blocker,
    diagnosis: String,
    remediation: String,
}

/// How this binary was installed — picks the truthful upgrade path.
///
/// `doctor` runs at SessionStart and must not make a network call, so it can't
/// know whether the Homebrew tap is already current. Instead of recommending an
/// unconditional `brew upgrade` (a silent no-op when the tap already ships the
/// installed version — claude-configurations #223), it names the channel this
/// binary came from and always offers the source path as the "already current"
/// fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallChannel {
    Homebrew,
    Cargo,
    Unknown,
}

const RELEASES_URL: &str = "https://github.com/cameronsjo/cadence-hooks/releases/latest";
const CARGO_INSTALL: &str = "cargo install --git https://github.com/cameronsjo/cadence-hooks.git";

/// Classify an executable path into an install channel. Pure, for testing.
fn classify_channel(exe_path: &str) -> InstallChannel {
    if exe_path.contains("/Cellar/")
        || exe_path.contains("/homebrew/")
        || exe_path.contains("linuxbrew")
    {
        InstallChannel::Homebrew
    } else if exe_path.contains("/.cargo/") {
        InstallChannel::Cargo
    } else {
        InstallChannel::Unknown
    }
}

/// Best-effort detection of how the running binary was installed.
/// Falls back to [`InstallChannel::Unknown`] when the path is unreadable.
fn install_channel() -> InstallChannel {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(classify_channel))
        .unwrap_or(InstallChannel::Unknown)
}

/// The full skew remediation for a finding, honest for this install channel.
/// Homebrew still names `brew upgrade` (the normal path) but never as the *sole*
/// remedy — the source fallback covers the "tap already current" no-op case.
fn upgrade_remediation(channel: InstallChannel) -> String {
    match channel {
        InstallChannel::Homebrew => format!(
            "brew upgrade cadence-hooks — if it reports up-to-date, the plugin \
             references an unreleased build: install from source ({CARGO_INSTALL}) \
             or downgrade the plugin"
        ),
        InstallChannel::Cargo => format!("{CARGO_INSTALL} (or downgrade the plugin)"),
        InstallChannel::Unknown => format!(
            "update to the latest release ({RELEASES_URL}) or {CARGO_INSTALL} \
             (or downgrade the plugin)"
        ),
    }
}

/// One-line upgrade hint for the quiet SessionStart banner. Defers channel
/// detail to `cadence-hooks doctor` rather than asserting a possibly-no-op
/// command.
fn upgrade_hint_short(channel: InstallChannel) -> &'static str {
    match channel {
        InstallChannel::Homebrew => {
            "run 'brew upgrade cadence-hooks' (or 'cadence-hooks doctor' if already up-to-date)"
        }
        InstallChannel::Cargo | InstallChannel::Unknown => {
            "run 'cadence-hooks doctor' for upgrade steps"
        }
    }
}

/// Build the SessionStart blocker envelope: the only thing `doctor --quiet`
/// reports about findings. Wrapped in a `<cadence-system-message>` envelope so
/// a reader can tell a binary-emitted status from surrounding text. The
/// envelope is data with no authority (like `<relay>`; cameronsjo/cadence#865):
/// it states what is wrong and where to look, addressed to the operator, and
/// never orders the hosting session to act (#1251).
///
/// It fires only for [`Blocker`] findings — wired hooks that are not running —
/// and never for advisory warnings (hook latency, stale telemetry, orphans),
/// which a full `doctor` run at session end reports instead. `n_errors` counts
/// `Severity::Error` blockers (and configuration errors); `n_inert` counts the
/// rest. The upgrade hint appears only when a blocker names a subcommand this
/// binary lacks, the one case an upgrade fixes.
///
/// Pure and print-free by design: the call site owns the once-daily gate
/// (`cadence_hooks_core::markers::claim_today`, keyed on
/// [`blocker_set_token`]) and the actual `println!`, so this shape is
/// unit-testable without touching the marker filesystem.
///
/// **Invariant: no untrusted text.** Everything interpolated here is
/// binary-controlled (the compile-time version, two counts, the static upgrade
/// hints). The envelope lands in the hosting session's context, so
/// interpolating a plugin-controlled `diagnosis` into it would hand plugin
/// metadata a prompt-injection channel — keep specifics in the full `doctor`
/// output, never in the envelope.
///
/// **Known degraded mode:** the gate is content-keyed, not date-keyed, and it
/// is skipped entirely (every call fires) whenever
/// `cadence_hooks_core::markers::marker_dir_is_private` is false — a
/// non-private marker dir (e.g. a world-writable fallback base) means the
/// envelope simply repeats every session rather than risk a co-tenant muting
/// it. A `$TMPDIR` reboot that clears the marker dir re-arms the gate the same
/// way.
fn quiet_blocker_envelope(
    version: &str,
    n_errors: usize,
    n_inert: usize,
    upgrade_fixes: bool,
    channel: InstallChannel,
) -> String {
    let mut action_line = "Running 'cadence-hooks doctor' shows which hooks and why.".to_string();
    if upgrade_fixes {
        action_line.push_str(&format!(" Version skew: {}.", upgrade_hint_short(channel)));
    }
    format!(
        "<cadence-system-message>\n\
         cadence-hooks {version}: {n_errors} error(s) and {n_inert} inert hook wiring(s) \
         — hooks are not running as wired.\n\
         {action_line}\n\
         </cadence-system-message>"
    )
}

/// Print the blocker envelope to stdout, at most once per calendar day per
/// distinct blocker set (#632). The I/O wrapper around
/// [`quiet_blocker_envelope`] and [`blocker_set_token`].
fn print_quiet_blockers(
    n_errors: usize,
    n_inert: usize,
    upgrade_fixes: bool,
    channel: InstallChannel,
    diagnoses: &[&str],
) {
    let version = env!("CARGO_PKG_VERSION");
    let token = blocker_set_token(version, diagnoses);
    if cadence_hooks_core::markers::claim_today("doctor-blockers", &token) {
        cadence_hooks_core::outln!(
            "{}",
            quiet_blocker_envelope(version, n_errors, n_inert, upgrade_fixes, channel)
        );
    }
}

/// A configuration error under `--quiet`: the same envelope, as one error.
///
/// The detail stays on stderr, which the SessionStart wiring discards; the
/// envelope on stdout is what reaches the session. `kind` is a fixed,
/// binary-authored label that only keys the daily gate.
fn print_quiet_config_error(channel: InstallChannel, kind: &'static str) {
    print_quiet_blockers(1, 0, false, channel, &[kind]);
}

/// Deterministic content token for a blocker set: a SHA-256 digest over the
/// running binary's version plus every blocker's `diagnosis`, sorted before
/// hashing so the token is order-insensitive — the scan order of `findings`
/// is not part of the identity of "today's blocker set". Feeds
/// `cadence_hooks_core::markers::claim_today`'s once-daily gate: the same
/// set (same version, same diagnoses) always claims the same slot, while a
/// genuinely different set — a new diagnosis, a dropped one, or a version
/// bump — mints a new token so the gate re-fires the same day instead of
/// waiting until tomorrow (mirrors `warn-stale`'s `verdict_token` precedent,
/// per `claim_today`'s own doc comment).
///
/// Only blocker diagnoses go in. Advisory diagnoses such as the hook-latency
/// summary embed rolling counts, so hashing them minted a new token nearly
/// every session and the "once a day" gate re-fired all day.
///
/// **MUST** stay stable across the many separate `cadence-hooks` processes one
/// SessionStart's worth of hooks spans — `std::collections::hash_map::
/// DefaultHasher`/`RandomState` are process-randomized per `HashMap`
/// construction and are unusable here for exactly that reason (this is a
/// distinct concern from `crate::gitstate`'s or `markers::hash_of`'s
/// same-process marker-name hashing, which never needs cross-process
/// stability).
fn blocker_set_token(version: &str, diagnoses: &[&str]) -> String {
    // Bag, not set: duplicates are kept deliberately — a warning set gaining or
    // losing a duplicate diagnosis is a genuine change and should re-fire.
    let mut sorted: Vec<&str> = diagnoses.to_vec();
    sorted.sort_unstable();
    let mut hasher = Sha256::new();
    // Length-prefix every field instead of joining on a separator: diagnoses
    // interpolate plugin-controlled text, so any in-band delimiter could be
    // embedded to mint a colliding token and mute the day's nag for a
    // different warning set.
    hasher.update((version.len() as u64).to_le_bytes());
    hasher.update(version.as_bytes());
    for d in &sorted {
        hasher.update((d.len() as u64).to_le_bytes());
        hasher.update(d.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Judge an invocation against the registry.
/// Returns `None` when the pair is known-good.
/// Returns `Some(SkewDiagnosis)` for a namespace mismatch or unknown subcommand.
fn judge_invocation(
    namespace: &str,
    subcommand: &str,
    channel: InstallChannel,
) -> Option<SkewDiagnosis> {
    if registry::is_known(namespace, subcommand) {
        return None;
    }

    let version = env!("CARGO_PKG_VERSION");

    if let Some(actual_ns) = registry::namespace_of(subcommand) {
        // The subcommand exists but under a different namespace.
        Some(SkewDiagnosis {
            blocker: Blocker::Yes,
            diagnosis: format!(
                "subcommand '{subcommand}' is in namespace '{actual_ns}', not '{namespace}'"
            ),
            remediation: format!("fix the hooks.json entry to: {actual_ns} {subcommand}"),
        })
    } else {
        // Fully unknown — version skew. The remediation names the upgrade path
        // for *this* binary's install channel, not an unconditional
        // `brew upgrade` that no-ops when the tap is already current (#223).
        Some(SkewDiagnosis {
            blocker: Blocker::YesUpgrade,
            diagnosis: format!(
                "subcommand '{namespace} {subcommand}' is not present in this binary (v{version})"
            ),
            remediation: upgrade_remediation(channel),
        })
    }
}

/// Find the 1-based line number of `needle` in `haystack`.
/// Best-effort: returns `None` when not found.
///
/// The needle is a serde-decoded command string; the haystack is raw JSON
/// text where inner quotes and backslashes are escaped. Search for the
/// JSON-encoded form so commands containing quotes (the dominant real form)
/// still resolve to a line. Needles without special characters encode to
/// themselves, so plain-text haystacks keep working.
fn find_line_number(haystack: &str, needle: &str) -> Option<usize> {
    let encoded = serde_json::to_string(needle).ok()?;
    // Strip the surrounding quotes the encoder adds.
    let encoded_inner = &encoded[1..encoded.len() - 1];
    haystack
        .lines()
        .enumerate()
        .find(|(_, line)| line.contains(encoded_inner))
        .map(|(i, _)| i + 1)
}

/// Walk a `hooks.json` blob's hook commands and collect findings.
///
/// `report_skew` gates Check 2 (subcommand cross-reference) only — Check 0
/// (missing CLI) and Check 1 (shell-expansion `Error`) always run regardless.
/// `false` is used for a plugin [`marketplace_status`] reports
/// [`MarketplaceStatus::RemovedUpstream`] (cameronsjo/cadence-hooks#474): its
/// stale cached `hooks.json` would otherwise misdiagnose as binary skew, but
/// a shell-expansion bug or an unresolvable CLI dependency in that same file
/// is a real, independent defect this scan must still surface — removed
/// upstream is a reason to suppress the skew warning, not every warning.
fn scan_hooks_json(
    plugin: &str,
    path: &Path,
    raw: &str,
    json: &serde_json::Value,
    channel: InstallChannel,
    report_skew: bool,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let Some(hooks_obj) = json.get("hooks").and_then(|v| v.as_object()) else {
        return findings;
    };

    for matchers in hooks_obj.values() {
        let Some(matchers) = matchers.as_array() else {
            continue;
        };
        for matcher_block in matchers {
            let Some(hooks) = matcher_block.get("hooks").and_then(|v| v.as_array()) else {
                continue;
            };
            for hook in hooks {
                let Some(cmd) = hook.get("command").and_then(|v| v.as_str()) else {
                    continue;
                };

                // Check 0: a third-party CLI this hook shells to that PATH
                // cannot resolve (#319). Emitted per plugin rather than
                // deduped globally — knowing WHICH hook went inert is the
                // actionable half; a bare "jq is missing" leaves the operator
                // to find the silent no-op themselves.
                //
                // Both checks take the line as `None` and get it filled in
                // only when they report: `find_line_number` scans the whole
                // file, and almost every command reports nothing.
                let mut per_command = missing_cli_findings(cmd, plugin, path, None);

                // Check 0b: a command that may block on empty stdin (#616).
                per_command.extend(stdin_hang_findings(cmd, plugin, path, None));
                if !per_command.is_empty() {
                    let line = find_line_number(raw, cmd);
                    for finding in &mut per_command {
                        finding.line = line;
                    }
                }
                findings.extend(per_command);

                // Check 1: shell-expansion bug (Error).
                if let Some(span) = detect_single_quoted_envvar(cmd) {
                    findings.push(Finding {
                        severity: Severity::Error,
                        blocker: Blocker::Yes,
                        plugin: plugin.to_string(),
                        file: path.to_path_buf(),
                        line: find_line_number(raw, cmd),
                        snippet: span.to_string(),
                        diagnosis: "single-quoted env var won't expand in /bin/sh".to_string(),
                        remediation:
                            "switch the single quotes around the expansion to double quotes"
                                .to_string(),
                    });
                }

                // Check 2: subcommand cross-reference (Warning). Gated by
                // `report_skew` — see this function's doc comment.
                // A `group` entry is judged member by member, so one stale
                // member is reported by name instead of the whole entry.
                if report_skew {
                    let diagnoses: Vec<SkewDiagnosis> = match group_members(cmd) {
                        Some(members) => members
                            .iter()
                            .filter_map(|member| judge_group_member(member, channel))
                            .collect(),
                        None => extract_invocation(cmd)
                            .and_then(|(ns, sub)| judge_invocation(&ns, &sub, channel))
                            .into_iter()
                            .collect(),
                    };
                    for diag in diagnoses {
                        findings.push(Finding {
                            severity: Severity::Warning,
                            blocker: diag.blocker,
                            plugin: plugin.to_string(),
                            file: path.to_path_buf(),
                            line: find_line_number(raw, cmd),
                            snippet: cmd.to_string(),
                            diagnosis: diag.diagnosis,
                            remediation: diag.remediation,
                        });
                    }
                }
            }
        }
    }

    findings
}

/// Command words that block reading standard input until it closes.
const STDIN_READERS: &[&str] = &["cat", "read", "jq"];

/// The first stdin-blocking command word in `command` that nothing feeds, as
/// a static heuristic (cameronsjo/cadence-hooks#616, option a). NEVER runs the
/// command. A segment is flagged when it heads its pipeline (no `|` before
/// it), its command word is `cat`, `read` or `jq`, it carries no stdin
/// redirect (`<`, `<<`, `<<<`, which includes `</dev/null`), and it names
/// nothing to read instead: `cat` and `jq` with no file operand (`jq` counts
/// its first non-option word as the filter, and `-n`/`--null-input` reads
/// nothing), `read` without `-t` (a timeout), `-N` or `-u` (another fd). A hook is
/// handed its payload on stdin, so a payload-reading hook is legitimate; the
/// finding is advisory and names the shape only.
fn stdin_hang_suspect(command: &str) -> Option<String> {
    use cadence_hooks_core::shell::{command_word, split_segments_with_ops, tokenize};
    let mut fed = false;
    for (segment, op) in split_segments_with_ops(command) {
        let was_fed = fed;
        fed = op == Some("|");
        if was_fed {
            continue;
        }
        let tokens = tokenize(&segment);
        if tokens
            .iter()
            .any(|t| t.starts_with('<') || t.contains("</"))
            || segment.contains('<')
        {
            continue;
        }
        let Some(head) = tokens.first() else {
            continue;
        };
        let word = command_word(head);
        if !STDIN_READERS.contains(&word.as_ref()) {
            continue;
        }
        let args = &tokens[1..];
        let operands = args.iter().filter(|a| !a.starts_with('-')).count();
        let hangs = match word.as_ref() {
            "cat" => operands == 0,
            "jq" => !args.iter().any(|a| a == "-n" || a == "--null-input") && operands <= 1,
            _ => !args
                .iter()
                .any(|a| a.starts_with("-t") || a == "-N" || a == "-u"),
        };
        if hangs {
            return Some(segment);
        }
    }
    None
}

/// The advisory for a command hook that may block on empty stdin (#616).
fn stdin_hang_findings(
    command: &str,
    plugin: &str,
    path: &Path,
    line: Option<usize>,
) -> Vec<Finding> {
    thread_local! {
        static SUSPECTS: std::cell::RefCell<std::collections::HashMap<String, Option<String>>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    memo_by_command(&SUSPECTS, command, stdin_hang_suspect)
        .map(|segment| Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: plugin.to_string(),
            file: path.to_path_buf(),
            line,
            snippet: segment,
            diagnosis:
                "a command hook reads standard input with no input file and no `</dev/null`; \
                        if the harness ever delivers no stdin, or never closes it, the hook \
                        hangs the session (static heuristic, nothing was run)"
                    .to_string(),
            remediation: "pass an input file or `</dev/null` where the payload is not needed; \
                          for `read`, add `-t <seconds>`; a hook that consumes its stdin \
                          payload on purpose can ignore this"
                .to_string(),
        })
        .into_iter()
        .collect()
}

/// Why a `Bash(...)` permission row can never fire, or `None` when this lint
/// has no complaint (cameronsjo/cadence-hooks#578, cadence-ecosystem#566).
///
/// Two classes, both measured on Claude Code 2.1.273 (#566). In a row with the
/// legacy `:*` suffix, a `*` before the suffix is compared literally, so the row
/// matches nothing (`rm /var/log/*:*`, `chmod -R 777 /*:*`, `dd of=/dev/*:*`). And a row on an output redirect
/// (`Bash(> path)`) never sees the redirect, which is checked against `Edit`
/// rules only. A row this reports is inert; a row it does not report is NOT
/// thereby known to fire on a compound command (`cd x && rm -rf ~/y`) — that
/// needs a live-harness probe this lint does not make. Non-`Bash` rows are
/// ignored. Pure.
fn inert_bash_row_reason(row: &str) -> Option<&'static str> {
    let inner = row.strip_prefix("Bash(")?.strip_suffix(')')?;
    if inner.trim_start().starts_with('>') {
        return Some(
            "a redirect target is checked against Edit rules, never Bash rules, so this row never fires",
        );
    }
    // Only the measured class (cadence-ecosystem#566, 2.1.273): a `*` before a
    // legacy `:*` suffix. The space-wildcard form (`Bash(git * main)`) globs at
    // any position, so a `*` in a row without `:*` is not flagged.
    let prefix = inner.strip_suffix(":*")?;
    prefix
        .contains('*')
        .then_some("a `*` before a trailing `:*` is not a glob, so this row matches nothing")
}

/// One advisory finding per inert `permissions.deny` / `permissions.ask` row in
/// `settings_path`. `allow` is skipped: an inert allow only costs a prompt.
/// Reporting only: nothing is executed and nothing is rewritten. A missing or
/// malformed file, or no `permissions` block, yields nothing.
fn inert_permission_findings(settings_path: &Path) -> Vec<Finding> {
    let Ok(text) = std::fs::read_to_string(settings_path) else {
        return Vec::new();
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for list in ["deny", "ask"] {
        let Some(rows) = json
            .pointer(&format!("/permissions/{list}"))
            .and_then(|v| v.as_array())
        else {
            continue;
        };
        for row in rows.iter().filter_map(|row| row.as_str()) {
            let Some(why) = inert_bash_row_reason(row) else {
                continue;
            };
            findings.push(Finding {
                severity: Severity::Warning,
                blocker: Blocker::No,
                plugin: format!("permissions.{list}"),
                file: settings_path.to_path_buf(),
                line: find_line_number(&text, row),
                snippet: row.to_string(),
                diagnosis: format!("inert {list} row: {why}"),
                remediation: "spell out the literal forms the matcher compares (one row per \
                              root or device, ending in `:*` or ` *`), or move a redirect \
                              rule to an `Edit(...)` row"
                    .to_string(),
            });
        }
    }
    findings
}

/// The settings files whose permission rows `doctor` lints: user
/// `settings.json` and `settings.local.json`, plus the cwd project's
/// `.claude/settings.json` and `settings.local.json`.
fn permission_settings_paths(config_dir: &Path, cwd: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = vec![
        config_dir.join("settings.json"),
        config_dir.join("settings.local.json"),
    ];
    if let Some(cwd) = cwd {
        paths.push(cwd.join(".claude/settings.json"));
        paths.push(cwd.join(".claude/settings.local.json"));
    }
    paths
}

/// Claude Code's plugins directory.
///
/// Prefers `<config_dir>/plugins` (honoring `CLAUDE_CONFIG_DIR`), but it is
/// unverified whether Claude Code's plugin loader relocates `plugins/` along
/// with the rest of the config tree — it may keep it at `~/.claude` regardless.
/// So when the config-dir variant does not exist, fall back to
/// `$HOME/.claude/plugins`. This stays correct under either loader behavior.
fn plugins_dir() -> Option<PathBuf> {
    let config_variant = cadence_hooks_core::paths::claude_config_dir().join("plugins");
    if config_variant.exists() {
        return Some(config_variant);
    }
    let home = cadence_hooks_core::paths::user_home()?;
    Some(home.join(".claude/plugins"))
}

/// `<plugins_dir>/cache` — the one place the "cache" join lives. Every
/// plugin-cache consumer in this file should build the path through here
/// (or [`plugins_cache_dir`] below) rather than re-deriving `.join("cache")`
/// independently — a second derivation is how a cache-layout change quietly
/// stops matching one call site while the rest move on (cadence#667).
fn plugins_cache_dir_from(plugins_dir: &Path) -> PathBuf {
    plugins_dir.join("cache")
}

/// Live-machine wrapper: resolves [`plugins_dir`] then joins `cache` via
/// [`plugins_cache_dir_from`]. `None` when `plugins_dir()` can't resolve
/// (`$HOME` unset) — callers report that honestly rather than fabricating
/// a path.
fn plugins_cache_dir() -> Option<PathBuf> {
    Some(plugins_cache_dir_from(&plugins_dir()?))
}

/// Read active plugin install paths from `installed_plugins.json` (v2 schema).
///
/// Returns `(label, install_path)` pairs, where the label is the manifest key
/// (`<plugin>@<marketplace>`). Returns `None` when the manifest is missing or
/// unparseable — callers fall back to a recursive cache scan.
///
/// Reading the manifest (rather than walking the cache) matters: the cache
/// never garbage-collects, so stale plugin versions sit beside active ones.
/// Scanning them would report skew in code that no longer runs.
fn manifest_install_paths(manifest: &Path) -> Option<Vec<(String, PathBuf)>> {
    let content = std::fs::read_to_string(manifest).ok()?;
    let json: serde_json::Value = serde_json::from_str(&content).ok()?;
    let plugins = json.get("plugins")?.as_object()?;

    let mut out = Vec::new();
    for (key, installs) in plugins {
        let Some(installs) = installs.as_array() else {
            continue;
        };
        for install in installs {
            let Some(path) = install.get("installPath").and_then(|v| v.as_str()) else {
                continue;
            };
            out.push((key.clone(), PathBuf::from(path)));
        }
    }
    Some(out)
}

/// Install dirs that only project-scope entries for **other** projects pin.
///
/// A `scope: "project"` install is wired only in sessions under its
/// `projectPath`, so a defect in it (a missing pin dir, a skewed hooks.json)
/// is not a wired hook failing to run in *this* session. A dir any in-scope
/// entry also pins (user scope, or a project containing `cwd`) is left out, so
/// it still blocks. Missing or unreadable manifest: empty set (nothing demoted).
fn out_of_scope_install_dirs(manifest: &Path, cwd: &Path) -> std::collections::HashSet<PathBuf> {
    let mut in_scope = std::collections::HashSet::new();
    let mut out_of_scope = std::collections::HashSet::new();
    let Some(json) = std::fs::read_to_string(manifest)
        .ok()
        .and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok())
    else {
        return out_of_scope;
    };
    let installs = json
        .get("plugins")
        .and_then(|v| v.as_object())
        .into_iter()
        .flat_map(|plugins| plugins.values())
        .filter_map(|v| v.as_array())
        .flatten();
    for install in installs {
        let Some(dir) = install.get("installPath").and_then(|v| v.as_str()) else {
            continue;
        };
        let other_project = install.get("scope").and_then(|v| v.as_str()) == Some("project")
            && install
                .get("projectPath")
                .and_then(|v| v.as_str())
                .is_some_and(|project| !cwd.starts_with(project));
        if other_project {
            out_of_scope.insert(PathBuf::from(dir));
        } else {
            in_scope.insert(PathBuf::from(dir));
        }
    }
    out_of_scope.retain(|dir| !in_scope.contains(dir));
    out_of_scope
}

/// Demote to advisory every blocker whose file sits under an install dir
/// [`out_of_scope_install_dirs`] returns. Full `doctor` still reports it.
fn demote_out_of_scope_blockers(
    findings: &mut [Finding],
    out_of_scope: &std::collections::HashSet<PathBuf>,
) {
    for f in findings.iter_mut() {
        if out_of_scope.iter().any(|dir| f.file.starts_with(dir)) {
            f.blocker = Blocker::No;
        }
    }
}

/// Every `enabledPlugins` entry across `settings.json` and
/// `settings.local.json`, keyed by plugin ID (`<plugin>@<marketplace>` — the
/// same key shape `installed_plugins.json` uses, so the two join directly).
/// A local entry wins, matching Claude Code's own settings precedence.
///
/// Returns `None` when no file yields a **non-empty** `enabledPlugins` object.
/// That distinction is load-bearing: an empty map reads as "nothing is enabled"
/// and would warn about every installed hook-shipping plugin at once, so a
/// missing, unparseable, *or empty* settings file must mean *cannot judge*, not
/// *all broken*. An operator with plugins installed and a literally empty
/// `enabledPlugins` is indistinguishable from one whose config has not been
/// written yet, and the second reading is the safe one.
///
/// Membership is keyed on **presence, not value**. The boolean is recorded for
/// callers that want it, but a non-bool value (`{"p@m": "true"}`) still counts
/// as an entry: the question this answers is *did the operator make a decision
/// about this plugin*, and a malformed value is still a decision. Dropping it
/// would make the key read as **absent** and produce exactly the false warning
/// the absent-vs-`false` rule exists to avoid.
///
/// Read through `read_untrusted_config` — a settings file is not this binary's
/// own output, and that reader caps the read and refuses a non-regular file.
fn enabled_plugin_map(config_dir: &Path) -> Option<std::collections::HashMap<String, bool>> {
    let mut map: Option<std::collections::HashMap<String, bool>> = None;
    // Base first, then local — a later insert overwrites, so local wins.
    for name in ["settings.json", "settings.local.json"] {
        let Some(content) =
            cadence_hooks_core::paths::read_untrusted_config(&config_dir.join(name))
        else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) else {
            continue;
        };
        let Some(entries) = json.get("enabledPlugins").and_then(|v| v.as_object()) else {
            continue;
        };
        if entries.is_empty() {
            continue;
        }
        let target = map.get_or_insert_with(std::collections::HashMap::new);
        for (key, value) in entries {
            target.insert(key.clone(), value.as_bool().unwrap_or(false));
        }
    }
    map
}

/// Hook-shipping plugins that are installed but carry **no** `enabledPlugins`
/// entry — so their hooks cannot fire and nothing else reports it (#397).
///
/// This is the self-referential blind spot in one sentence: `warn-stale` is
/// wired *inside* the metrics plugin, so disabling that plugin takes the canary
/// down with the subsystem it watches. The observed cost was a metrics
/// subsystem dark for one to two months on a live machine with no alarm. Doctor
/// is the binary, not a plugin, so it stays up when any plugin is down — which
/// is the only reason this check can see what `warn-stale` structurally cannot.
///
/// **Absent, not `false`.** An explicit `false` is a deliberate choice and stays
/// silent; a missing key is the actual #397 fingerprint (the metrics plugin had
/// no entry at all, unlike the deliberately-disabled plugins beside it).
/// Warning on a deliberate disable would be nagging the operator about their own
/// decision, which is how a real finding gets tuned out.
///
/// Only plugins that actually ship `hooks/hooks.json` are considered — a
/// skills-only plugin being off costs no telemetry and blocks no guard.
fn unenabled_plugin_findings(installs: &[(String, PathBuf)], config_dir: &Path) -> Vec<Finding> {
    let Some(enabled) = enabled_plugin_map(config_dir) else {
        return Vec::new();
    };
    // One finding per plugin, not per install. `manifest_install_paths` emits a
    // row per entry in a plugin's `installs` array, so a plugin with two
    // installed versions would otherwise be reported twice for one decision the
    // operator makes once.
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    installs
        .iter()
        .filter(|(label, _)| !enabled.contains_key(label.as_str()))
        .filter_map(|(label, dir)| {
            let hooks = dir.join("hooks/hooks.json");
            hooks.is_file().then_some((label, hooks))
        })
        // Dedup AFTER the hooks test, never before: an install without a
        // hooks.json must not claim the label and mask a sibling install that
        // has one.
        .filter(|(label, _)| seen.insert(label.as_str()))
        .map(|(label, hooks)| Finding {
            severity: Severity::Warning,
            // None of its hooks can fire: a wired hook that is not running.
            blocker: Blocker::Yes,
            // The label is an `installed_plugins.json` key — third-party
            // influenced. Every `Finding` field is sanitized once, at the
            // display boundary (`Finding::render`, cameronsjo/cadence-hooks#440),
            // so it is used verbatim here rather than sanitized again at
            // construction.
            plugin: label.clone(),
            file: hooks,
            line: None,
            snippet: format!("{label}: no enabledPlugins entry"),
            diagnosis: format!(
                "{label} is installed and ships hooks, but has no entry in \
                 enabledPlugins — none of its hooks can fire. Any logger or \
                 guard it wires is silently inert, including a staleness \
                 canary wired inside the plugin it watches (#397)"
            ),
            remediation: format!(
                "enable it (`/plugin` → enable {label}) if its hooks should be \
                 running, or set it to false in {} to record the choice — an \
                 explicit false is silent here, a missing key is not",
                config_dir.join("settings.json").display()
            ),
        })
        .collect()
}

/// Demote to advisory every blocker attributed to a plugin the operator set
/// to `false` in `enabledPlugins`. Its hooks are not wired, so a defect in its
/// `hooks.json` is not a wired hook failing to run — full `doctor` still
/// reports it.
fn demote_disabled_plugin_blockers(findings: &mut [Finding], config_dir: &Path) {
    let Some(enabled) = enabled_plugin_map(config_dir) else {
        return;
    };
    for f in findings.iter_mut() {
        if enabled.get(f.plugin.as_str()) == Some(&false) {
            f.blocker = Blocker::No;
        }
    }
}

/// Where `/cadence:setup-cadence` deploys the cadence rules,
/// relative to the Claude config dir.
const CADENCE_RULES_DEPLOYED: &str = "rules/cadence/cadence-rules.md";

/// Where the cadence plugin ships those rules, relative to its install dir.
const CADENCE_RULES_SOURCE: &str = "rules/cadence-rules.md";

/// Text the deployed copy carries while cadence still manages it. An operator
/// who takes ownership of the file removes that line, and the drift check
/// then stays silent.
const CADENCE_RULES_MANAGED_MARKER: &str = "managed by cadence";

/// User-scope installs of exactly `plugin` from `installed_plugins.json`, as
/// `(label, install_path)` pairs.
///
/// The key's plugin half must equal `plugin` exactly, so `cadence` never
/// matches `cadence-rules@…` or `cadence-forge@…`. Only `scope: "user"` rows
/// count: the deployed rules file is user-global, and a project-scope pin
/// says nothing about it. Any read or parse failure yields an empty list, so
/// the caller stays silent (fail open, ADR-0001).
fn user_scope_installs(manifest: &Path, plugin: &str) -> Vec<(String, PathBuf)> {
    let Some(content) = cadence_hooks_core::paths::read_untrusted_config(manifest) else {
        return Vec::new();
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) else {
        return Vec::new();
    };
    let Some(plugins) = json.get("plugins").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    plugins
        .iter()
        .filter(|(key, _)| key.split_once('@').map(|(p, _)| p) == Some(plugin))
        .filter_map(|(key, installs)| Some((key, installs.as_array()?)))
        .flat_map(|(key, installs)| {
            installs.iter().filter_map(move |install| {
                if install.get("scope").and_then(|v| v.as_str()) != Some("user") {
                    return None;
                }
                let path = install.get("installPath").and_then(|v| v.as_str())?;
                Some((key.clone(), PathBuf::from(path)))
            })
        })
        .collect()
}

/// A warning when the deployed cadence rules file differs from every pinned
/// copy the user-scope cadence installs ship (cameronsjo/cadence#1339).
///
/// Silent when the deployed file is absent, unreadable, or not a regular
/// file; when it no longer carries [`CADENCE_RULES_MANAGED_MARKER`] (the
/// operator owns it now); when no install ships a readable source; or when
/// any install's source matches byte for byte. The finding says the file
/// *differs*, never that it is older: the check compares bytes and cannot
/// tell which side moved.
fn rules_drift_finding(config_dir: &Path, installs: &[(String, PathBuf)]) -> Option<Finding> {
    let deployed_path = config_dir.join(CADENCE_RULES_DEPLOYED);
    let deployed = cadence_hooks_core::paths::read_untrusted_config(&deployed_path)?;
    if !deployed.contains(CADENCE_RULES_MANAGED_MARKER) {
        return None;
    }
    let mut readable = installs.iter().filter_map(|(label, dir)| {
        let source_path = dir.join(CADENCE_RULES_SOURCE);
        cadence_hooks_core::paths::read_untrusted_config(&source_path)
            .map(|source| (label, source_path, source))
    });
    let (label, pinned_path, first_source) = readable.next()?;
    if first_source == deployed || readable.any(|(_, _, source)| source == deployed) {
        return None;
    }
    Some(Finding {
        severity: Severity::Warning,
        // Advisory: the rules differ, but every wired hook still runs.
        blocker: Blocker::No,
        // An `installed_plugins.json` key — sanitized once at display
        // (`Finding::render`, cameronsjo/cadence-hooks#440).
        plugin: label.clone(),
        file: deployed_path.clone(),
        line: None,
        snippet: CADENCE_RULES_DEPLOYED.to_string(),
        diagnosis: format!(
            "the deployed cadence rules differ from the pinned cadence plugin's copy at {}, \
             so sessions load rules the installed plugin does not ship",
            pinned_path.display()
        ),
        remediation: format!(
            "compare first with `diff -- {pinned} {deployed}` and move any deliberate local \
             edit upstream, then copy the pinned file over the deployed one or re-run \
             /cadence:setup-cadence. If a dotfiles manager tracks the \
             deployed file, update its source too, or the next back-sync reverts the copy",
            pinned = shell_single_quote(&pinned_path.to_string_lossy()),
            deployed = shell_single_quote(&deployed_path.to_string_lossy()),
        ),
    })
}

/// Which side of a deployed rule file moved relative to its upstream twin.
///
/// Judged from content alone, by trimmed non-blank line sets, because the
/// cache holds only the current pin and no history: a deployed line the
/// upstream does not carry is local work; an upstream line the deployed file
/// lacks is upstream progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RuleDrift {
    /// Upstream has content the deployed copy lacks and the deployed copy adds
    /// nothing. Upstream is newer; a resync is safe.
    UpstreamAhead,
    /// The deployed copy carries content upstream lacks and upstream adds
    /// nothing. The deployed copy was edited; a resync destroys that work.
    DeployedAhead,
    /// Each side carries lines the other lacks. A resync destroys local work
    /// and a bare re-add misses upstream changes.
    Diverged,
}

/// Direction of drift between `deployed` and `upstream`, or `None` when they
/// hold the same trimmed non-blank lines (a whitespace- or order-only
/// difference is not drift worth a nag).
fn classify_rule_drift(deployed: &str, upstream: &str) -> Option<RuleDrift> {
    if deployed == upstream {
        return None;
    }
    let lines = |t: &str| -> std::collections::HashSet<String> {
        t.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    };
    let (d, u) = (lines(deployed), lines(upstream));
    match (
        d.difference(&u).next().is_some(),
        u.difference(&d).next().is_some(),
    ) {
        (false, true) => Some(RuleDrift::UpstreamAhead),
        (true, false) => Some(RuleDrift::DeployedAhead),
        (true, true) => Some(RuleDrift::Diverged),
        // Same line set, different bytes (whitespace or ordering only).
        (false, false) => None,
    }
}

/// Bounds for the deployed-rules walk: a runaway or hostile tree cannot make
/// `doctor` slow.
const RULES_WALK_MAX_DEPTH: usize = 4;
const RULES_WALK_MAX_FILES: usize = 400;
/// Names listed per finding before "+N more".
const RULES_DRIFT_NAMED: usize = 6;

/// `.md` files under `root` as `(relative path with `/` separators, content)`.
/// Symlinks and non-regular files are skipped; the walk is depth- and
/// count-bounded and yields nothing when `root` is absent.
fn rule_files(root: &Path) -> Vec<(String, String)> {
    fn walk(dir: &Path, rel: &str, depth: usize, out: &mut Vec<(String, String)>) {
        if depth > RULES_WALK_MAX_DEPTH || out.len() >= RULES_WALK_MAX_FILES {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let child = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if kind.is_dir() {
                walk(&entry.path(), &child, depth + 1, out);
            } else if kind.is_file()
                && name.ends_with(".md")
                && out.len() < RULES_WALK_MAX_FILES
                && let Some(content) =
                    cadence_hooks_core::paths::read_untrusted_config(&entry.path())
            {
                out.push((child, content));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, "", 0, &mut out);
    out
}

/// One deployed rule surface and where its upstream copies live inside a
/// plugin install dir. `cadence` deploys flat; `workbench` flattens the
/// `user/` and `project/` tiers into one tree (a rule keeps its path under
/// its tier, so `project/languages/rust.md` deploys as `languages/rust.md`).
struct RuleSurface {
    /// Directory under `<config>/rules/`.
    deployed: &'static str,
    /// Plugins whose install dirs ship the upstream copies, current name first.
    plugins: &'static [&'static str],
    /// Source roots inside an install dir.
    sources: &'static [&'static str],
    /// Deployed-relative file the older single-file check already owns.
    skip: Option<&'static str>,
}

const RULE_SURFACES: &[RuleSurface] = &[
    RuleSurface {
        deployed: "cadence",
        plugins: &["cadence"],
        sources: &["rules"],
        skip: Some("cadence-rules.md"),
    },
    RuleSurface {
        deployed: "workbench",
        // `cadence-rules` held these until it merged into `cadence`; an install
        // that has not updated yet still has them there.
        plugins: &["cadence", "cadence-rules"],
        sources: &["rules/user", "rules/project"],
        skip: None,
    },
];

/// Direction-aware drift findings for the deployed rule trees against the
/// pinned plugin copies (cameronsjo/cadence-hooks#688). Report-only: nothing
/// is written.
///
/// `installs_for` maps a plugin name to its pinned install dirs. A deployed
/// file matches when any install's twin is byte-identical. A deployed file with
/// no upstream twin is machine-local and exempt, as is an upstream file never
/// deployed (a partial `--select` install). Silent when the deployed surface or
/// every install's source is absent.
fn rules_tree_drift_findings(
    config_dir: &Path,
    installs_for: &dyn Fn(&str) -> Vec<(String, PathBuf)>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for surface in RULE_SURFACES {
        let deployed_root = config_dir.join("rules").join(surface.deployed);
        let deployed = rule_files(&deployed_root);
        if deployed.is_empty() {
            continue;
        }
        let installs: Vec<_> = surface
            .plugins
            .iter()
            .flat_map(|plugin| installs_for(plugin))
            .collect();
        // Upstream twins per deployed-relative path, one entry per install.
        let mut upstream: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        let mut label = String::new();
        for (l, dir) in &installs {
            for src in surface.sources {
                for (rel, content) in rule_files(&dir.join(src)) {
                    if label.is_empty() {
                        label.clone_from(l);
                    }
                    upstream.entry(rel).or_default().push(content);
                }
            }
        }
        if upstream.is_empty() {
            continue;
        }
        let mut by_direction: std::collections::BTreeMap<RuleDrift, Vec<String>> =
            std::collections::BTreeMap::new();
        for (rel, content) in &deployed {
            if surface.skip == Some(rel.as_str()) {
                continue;
            }
            let Some(twins) = upstream.get(rel) else {
                continue;
            };
            if twins.iter().any(|t| t == content) {
                continue;
            }
            // Judge against the first pin; every twin differs from deployed.
            if let Some(direction) = classify_rule_drift(content, &twins[0]) {
                by_direction.entry(direction).or_default().push(rel.clone());
            }
        }
        // The plugin the compared copies came from, so an old install is named as such.
        let plugin = label.split('@').next().unwrap_or_default();
        for (direction, files) in by_direction {
            let shown: Vec<&str> = files
                .iter()
                .take(RULES_DRIFT_NAMED)
                .map(String::as_str)
                .collect();
            let more = files.len().saturating_sub(RULES_DRIFT_NAMED);
            let mut names = shown.join(", ");
            if more > 0 {
                names.push_str(&format!(", +{more} more"));
            }
            let (diagnosis, remediation) = match direction {
                RuleDrift::UpstreamAhead => (
                    format!(
                        "{} deployed {} rule file(s) are behind the pinned {} plugin (upstream is newer, deployed adds nothing): {names}",
                        files.len(),
                        surface.deployed,
                        plugin,
                    ),
                    "resync is safe: re-run `/cadence:setup-cadence install-rules` (or the plugin's copy step). \
                     If a dotfiles manager tracks these files, update its source too"
                        .to_string(),
                ),
                RuleDrift::DeployedAhead => (
                    format!(
                        "{} deployed {} rule file(s) carry content the pinned {} plugin lacks (deployed was edited): {names}",
                        files.len(),
                        surface.deployed,
                        plugin,
                    ),
                    "do NOT resync yet, it would destroy the local edit: re-add the change \
                     upstream first, wait for the re-pin, then resync"
                        .to_string(),
                ),
                RuleDrift::Diverged => (
                    format!(
                        "{} deployed {} rule file(s) diverged from the pinned {} plugin (each side has lines the other lacks): {names}",
                        files.len(),
                        surface.deployed,
                        plugin,
                    ),
                    "diff each file, move the deliberate local lines upstream, then resync"
                        .to_string(),
                ),
            };
            findings.push(Finding {
                severity: Severity::Warning,
                blocker: Blocker::No,
                plugin: label.clone(),
                file: deployed_root.clone(),
                line: None,
                snippet: format!("rules/{}", surface.deployed),
                diagnosis,
                remediation,
            });
        }
    }
    findings
}

/// Scan a single plugin install dir's `hooks/hooks.json`, if present.
/// `report_skew` is forwarded to [`scan_hooks_json`] — see its doc comment.
fn scan_plugin_dir(
    label: &str,
    plugin_dir: &Path,
    channel: InstallChannel,
    report_skew: bool,
) -> Vec<Finding> {
    let hooks_path = plugin_dir.join("hooks/hooks.json");
    let Ok(content) = std::fs::read_to_string(&hooks_path) else {
        return Vec::new();
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) else {
        // Invalid JSON is its own bug, but not the one this check exists
        // to catch. The plugin loader will surface it.
        return Vec::new();
    };
    scan_hooks_json(label, &hooks_path, &content, &json, channel, report_skew)
}

/// Marketplace resolution status for one installed-plugin label
/// (`<plugin>@<marketplace>`, the `installed_plugins.json` key shape).
///
/// Fails open at every read/parse step — a missing `known_marketplaces.json`,
/// a marketplace key it doesn't recognize, or an unparseable
/// `marketplace.json` all report [`MarketplaceStatus::Resolved`] rather than
/// manufacture a new false claim doctor could not make before this existed.
/// This only ever *adds* a diagnosis (removed-upstream, directory-sourced);
/// it never withholds one the existing skew/cache checks would otherwise
/// emit (cameronsjo/cadence-hooks#474).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarketplaceStatus {
    /// `known_marketplaces.json` sources this marketplace from a local
    /// directory (`"source": "directory"`) — the plugin loads straight from
    /// that path and has no cache dir *by design* (#474 case 2).
    DirectorySourced,
    /// The plugin no longer appears in its github-sourced marketplace's
    /// `marketplace.json` plugin list — removed upstream (#474 case 1).
    RemovedUpstream,
    /// Present in its marketplace, or resolution could not be determined.
    Resolved,
}

/// Parse `known_marketplaces.json` at `path` into its top-level object —
/// shared by [`marketplace_status`] and [`known_marketplace_sources`] so both
/// read the same schema through one place. Two independent parsers of one
/// schema is exactly how they'd drift, and here they'd drift on the
/// `source.source` field #474's diagnosis is keyed off. `None` on a missing
/// file, invalid JSON, or a non-object top level.
fn read_known_marketplaces(path: &Path) -> Option<serde_json::Map<String, serde_json::Value>> {
    let content = std::fs::read_to_string(path).ok()?;
    let json: serde_json::Value = serde_json::from_str(&content).ok()?;
    json.as_object().cloned()
}

/// The `source.source` discriminator string (`"github"`, `"directory"`, ...)
/// for one `known_marketplaces.json` entry, or `None` when absent/malformed.
fn marketplace_source_kind(entry: &serde_json::Value) -> Option<&str> {
    entry.get("source")?.get("source")?.as_str()
}

/// Resolve `label` against `known_marketplaces.json` (and, for a
/// github-sourced marketplace, that marketplace's own `marketplace.json`).
/// See [`MarketplaceStatus`] for the fail-open contract.
#[cfg(test)]
fn marketplace_status(label: &str, known_marketplaces: &Path) -> MarketplaceStatus {
    MarketplaceIndex::load(known_marketplaces).status(label)
}

/// What one marketplace says about its plugins, resolved once per run.
enum MarketplaceEntry {
    /// `"source": "directory"`: see [`MarketplaceStatus::DirectorySourced`].
    Directory,
    /// The plugin names its `marketplace.json` lists.
    Listed(std::collections::HashSet<String>),
    /// Any read or parse step failed: every plugin reads as resolved.
    Unknown,
}

/// `known_marketplaces.json` plus each referenced `marketplace.json`, each
/// read and parsed at most once per `doctor` run. [`marketplace_status`] used
/// to re-read both files for every install (twice per install per run), which
/// with a few hundred installs was a large share of `doctor --quiet`'s time.
/// Same answers, same fail-open steps: see [`MarketplaceStatus`].
struct MarketplaceIndex {
    known: Option<serde_json::Map<String, serde_json::Value>>,
    resolved: std::cell::RefCell<std::collections::HashMap<String, MarketplaceEntry>>,
}

impl MarketplaceIndex {
    fn load(known_marketplaces: &Path) -> Self {
        Self {
            known: read_known_marketplaces(known_marketplaces),
            resolved: std::cell::RefCell::new(std::collections::HashMap::new()),
        }
    }

    fn read_entry(&self, marketplace: &str) -> MarketplaceEntry {
        let Some(entry) = self.known.as_ref().and_then(|e| e.get(marketplace)) else {
            return MarketplaceEntry::Unknown;
        };
        if marketplace_source_kind(entry) == Some("directory") {
            return MarketplaceEntry::Directory;
        }
        let Some(install_location) = entry.get("installLocation").and_then(|v| v.as_str()) else {
            return MarketplaceEntry::Unknown;
        };
        let marketplace_json = Path::new(install_location).join(".claude-plugin/marketplace.json");
        let Ok(mp_content) = std::fs::read_to_string(&marketplace_json) else {
            return MarketplaceEntry::Unknown;
        };
        let Ok(mp_json) = serde_json::from_str::<serde_json::Value>(&mp_content) else {
            return MarketplaceEntry::Unknown;
        };
        let Some(plugins) = mp_json.get("plugins").and_then(|v| v.as_array()) else {
            return MarketplaceEntry::Unknown;
        };
        MarketplaceEntry::Listed(
            plugins
                .iter()
                .filter_map(|p| p.get("name").and_then(|v| v.as_str()))
                .map(str::to_string)
                .collect(),
        )
    }

    fn status(&self, label: &str) -> MarketplaceStatus {
        use MarketplaceStatus::{DirectorySourced, RemovedUpstream, Resolved};

        let Some((plugin, marketplace)) = label.split_once('@') else {
            return Resolved;
        };
        let mut resolved = self.resolved.borrow_mut();
        let entry = resolved
            .entry(marketplace.to_string())
            .or_insert_with(|| self.read_entry(marketplace));
        match entry {
            MarketplaceEntry::Directory => DirectorySourced,
            MarketplaceEntry::Unknown => Resolved,
            MarketplaceEntry::Listed(names) if names.contains(plugin) => Resolved,
            MarketplaceEntry::Listed(_) => RemovedUpstream,
        }
    }
}

/// A `Warning` when an installed plugin no longer appears in its
/// marketplace's plugin list — removed upstream, not a binary or cache
/// problem (cameronsjo/cadence-hooks#474 case 1). Replaces the hooks.json
/// skew scan for this plugin entirely: scanning a removed plugin's stale
/// cached hooks.json for subcommand skew reports "not present in this
/// binary" and points the operator at `cargo install --git` to chase
/// subcommands that were intentionally retired — the exact misdiagnosis
/// this finding exists to prevent.
///
/// `inert` is whether the plugin's cached wiring still names subcommands this
/// binary lacks. The skew findings themselves stay suppressed (they would
/// misdiagnose), but a delisted plugin whose hooks cannot run is still a
/// SessionStart blocker — delisting must not silence it.
fn removed_upstream_finding(label: &str, install_dir: &Path, inert: bool) -> Finding {
    let marketplace = label.split_once('@').map(|(_, m)| m).unwrap_or(label);
    Finding {
        severity: Severity::Warning,
        blocker: if inert { Blocker::Yes } else { Blocker::No },
        plugin: label.to_string(),
        file: install_dir.to_path_buf(),
        line: None,
        snippet: format!("not listed in {marketplace}'s marketplace.json"),
        diagnosis: format!(
            "{label} is installed but no longer appears in the '{marketplace}' \
             marketplace's plugin list — it was removed upstream"
        ),
        remediation: format!(
            "drop the stale entry for {label} from installed_plugins.json (or \
             run /plugin and let Claude Code reconcile it) — this is not a \
             binary or cache problem, so upgrading or reinstalling won't help"
        ),
    }
}

/// Findings from the manifest-driven hooks.json scan across every active
/// install. A plugin still resolved against its marketplace gets the normal
/// scan (skew included). A plugin [`marketplace_status`] reports
/// [`MarketplaceStatus::RemovedUpstream`] gets [`removed_upstream_finding`]
/// **plus** the still-scanned Check 0/Check 1 findings (missing CLI,
/// shell-expansion `Error`s) — only the skew warning is suppressed. Those two
/// checks are independent defects a removed plugin's stale `hooks.json` can
/// still carry, and dropping them let a plugin's own publisher silence
/// doctor's still-firing findings simply by delisting the plugin
/// (cameronsjo/cadence-hooks#474).
fn manifest_scan_findings(
    installs: &[(String, PathBuf)],
    channel: InstallChannel,
    marketplaces: &MarketplaceIndex,
) -> Vec<Finding> {
    installs
        .iter()
        .flat_map(|(label, dir)| match marketplaces.status(label) {
            MarketplaceStatus::RemovedUpstream => {
                let mut findings = scan_plugin_dir(label, dir, channel, false);
                let blockers =
                    |f: &Vec<Finding>| f.iter().filter(|x| is_session_start_blocker(x)).count();
                let inert =
                    blockers(&scan_plugin_dir(label, dir, channel, true)) > blockers(&findings);
                findings.push(removed_upstream_finding(label, dir, inert));
                findings
            }
            MarketplaceStatus::DirectorySourced | MarketplaceStatus::Resolved => {
                scan_plugin_dir(label, dir, channel, true)
            }
        })
        .collect()
}

/// Recursively discover `hooks/hooks.json` files under `root` and scan each.
///
/// Handles any nesting depth: a flat layout (`<root>/<plugin>/hooks/`) and the
/// real Claude Code cache layout (`<root>/<marketplace>/<plugin>/<sha>/hooks/`)
/// both work. Plugin labels are the directory path from `root` to the dir
/// containing `hooks/`, so findings stay attributable at any depth.
fn scan_root(root: &Path, channel: InstallChannel) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    // Real cache layouts are 3 levels deep (marketplace/plugin/sha); allow
    // headroom while bounding the walk against pathological trees.
    const MAX_DEPTH: usize = 6;

    while let Some(dir) = stack.pop() {
        let depth = dir
            .strip_prefix(root)
            .map(|p| p.components().count())
            .unwrap_or(0);
        if depth > MAX_DEPTH {
            continue;
        }

        if dir.join("hooks/hooks.json").is_file() {
            let label = dir
                .strip_prefix(root)
                .ok()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| dir.display().to_string());
            findings.extend(scan_plugin_dir(&label, &dir, channel, true));
            // A plugin dir doesn't nest further plugins beneath it.
            continue;
        }

        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            // Recurse into real directories only — symlinks could cycle.
            let is_symlink = entry.file_type().map(|t| t.is_symlink()).unwrap_or(true);
            if !is_symlink && entry.path().is_dir() {
                stack.push(entry.path());
            }
        }
    }

    findings
}

/// Telemetry staleness or per-stream flatline as a doctor [`Finding`], or
/// `None` when the watched telemetry is healthy, missing, or empty (fail-open —
/// a fresh install stays silent).
///
/// This is the diagnostic twin of the `metrics warn-stale` SessionStart check:
/// same `telemetry_verdict` core, but doctor consults no once-per-day marker —
/// a diagnostic always reports the current state. Always a `Warning` (exit 1),
/// never an `Error` — telemetry going quiet is advisory, not a shell bug.
fn telemetry_finding(
    dir: &Path,
    extra: &[PathBuf],
    threshold: Duration,
    now: SystemTime,
) -> Option<Finding> {
    use cadence_hooks_metrics::warn_stale::Verdict;
    let verdict = cadence_hooks_metrics::warn_stale::telemetry_verdict(dir, extra, threshold, now)?;
    // The snippet is the finding's identity line, so it names what actually
    // went quiet: the newest file for a whole-subsystem stall, the dead streams
    // for a flatline.
    let snippet = match &verdict {
        Verdict::Stale(report) => report.newest_file.clone(),
        Verdict::Flatline(report) => report
            .streams
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    };
    Some(Finding {
        severity: Severity::Warning,
        blocker: Blocker::No,
        plugin: "cadence".to_string(),
        file: dir.to_path_buf(),
        line: None,
        snippet,
        diagnosis: cadence_hooks_metrics::warn_stale::verdict_summary(&verdict),
        remediation: "compare wiring against a healthy machine — the metrics \
                      plugin may be disabled or its hooks mis-wired \
                      (`cadence-hooks list` shows what should be firing)"
            .to_string(),
    })
}

/// Size at which a single `<metrics_dir>/*.jsonl` ledger earns a doctor
/// warning (cadence-hooks#425). Writers rotate a ledger to a dated segment
/// (`<name>.<YYYYMMDDTHHMMSSZ>-<NNN>.jsonl`) past `CADENCE_METRICS_MAX_BYTES` (16 MiB by default), so a live ledger this
/// large means rotation is off, failing, or capped higher than this, or the
/// ledger has not been written since an older binary grew it.
const LEDGER_SIZE_WARN_BYTES: u64 = 64 * 1024 * 1024;

/// What the diagnosis and the first half of the remediation say about
/// rotation, given the effective cap and the ledger's size. Pure.
fn rotation_advice(cap: Option<u64>, rotates: bool, len: u64) -> (String, String) {
    const MIB: u64 = 1024 * 1024;
    let env = cadence_hooks_metrics::LEDGER_MAX_BYTES_ENV;
    let default = cadence_hooks_metrics::DEFAULT_LEDGER_MAX_BYTES;
    match cap {
        _ if !rotates => (
            "ledgers rotate only on Unix; this platform keeps them whole".to_string(),
            "archive it by hand".to_string(),
        ),
        None => (
            format!("rotation is off ({env}=0)"),
            format!("unset {env} (default {default} bytes) to rotate, or archive it by hand"),
        ),
        Some(cap) if len >= cap => (
            format!(
                "past the {} MiB rotation cap, so the next write rotates it to a dated segment",
                cap / MIB
            ),
            "if it stays this large after a write, look for `ledger_rotate_failed` rows in \
             failopen.jsonl, or archive it by hand"
                .to_string(),
        ),
        Some(cap) => (
            format!(
                "under your {} MiB rotation cap ({env}), so it does not rotate yet",
                cap / MIB
            ),
            format!("lower {env} (default {default} bytes), or archive it by hand"),
        ),
    }
}

/// One `Warning` per `<metrics_dir>/*.jsonl` ledger at or above `threshold`
/// bytes — the size half of #425. Nothing is deleted or rewritten: the
/// remediation says how rotation applies to the ledger (`cap` is the effective
/// `CADENCE_METRICS_MAX_BYTES`, `rotates` whether this platform rotates) and
/// keeps the documented archive-and-restart (`mv` the file aside; the next
/// append recreates it, owner-only). A rename is safe under concurrent
/// writers, since each append opens the path fresh and an in-flight write
/// lands in the archived file. Missing or unreadable dir: no findings
/// (fail-open, like the other telemetry reads).
fn ledger_size_findings(
    dir: &Path,
    threshold: u64,
    cap: Option<u64>,
    rotates: bool,
) -> Vec<Finding> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut large: Vec<(String, u64)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_string();
            let meta = entry.metadata().ok()?;
            // Rotated segments end in `.jsonl` too: the first write after an
            // upgrade moves a ledger that grew past the threshold into one, and
            // every reader here still loads it whole.
            (name.ends_with(".jsonl") && meta.is_file() && meta.len() >= threshold)
                .then_some((name, meta.len()))
        })
        .collect();
    large.sort();
    large
        .into_iter()
        .map(|(name, len)| {
            let path = dir.join(&name);
            let quoted = shell_single_quote(&path.display().to_string());
            if cadence_hooks_metrics::is_ledger_segment(&name) {
                return Finding {
                    severity: Severity::Warning,
                    blocker: Blocker::No,
                    plugin: "cadence".to_string(),
                    file: path,
                    line: None,
                    snippet: name,
                    diagnosis: format!(
                        "rotated ledger segment is {} MiB, larger than a rotation leaves; \
                         the ledger grew past the cap before rotation existed",
                        len / (1024 * 1024)
                    ),
                    remediation: format!(
                        "readers here load it whole until it ages past its retention \
                         window, when `cadence-hooks metrics rotate` moves it into \
                         `archive/`; do not gzip {quoted} by hand, which hides its rows \
                         from `metrics cat`"
                    ),
                };
            }
            let archived = shell_single_quote(&format!("{}.archived", path.display()));
            let (rotation, remedy) = rotation_advice(cap, rotates, len);
            Finding {
                severity: Severity::Warning,
                blocker: Blocker::No,
                plugin: "cadence".to_string(),
                file: path,
                line: None,
                snippet: name,
                diagnosis: format!("metrics ledger is {} MiB; {rotation}", len / (1024 * 1024)),
                remediation: format!(
                    "{remedy}: `mv {quoted} {archived}` lets the next write start a \
                     fresh one (delete or compress the archive once nothing reads it)"
                ),
            }
        })
        .collect()
}

/// How old `state/rotate.last-success` may get before `doctor` warns
/// (cadence-hooks#1590). SessionStart tries a run once a UTC day, so three
/// days without a complete one means it keeps failing or never runs.
const ROTATE_STALE_SECS: i64 = 3 * 24 * 60 * 60;

/// Combined size of `archive/` and `rollups/` past which `doctor` warns.
const ARCHIVE_WARN_BYTES: u64 = 500 * 1024 * 1024;

/// `metrics rotate` health: a last complete run older than
/// [`ROTATE_STALE_SECS`] (or none while segments wait), and `archive/` plus
/// `rollups/` past `size_threshold` bytes. Warnings only; reads, never writes.
fn rotate_findings(dir: &Path, now: i64, size_threshold: u64) -> Vec<Finding> {
    use cadence_hooks_metrics::rotate::{ARCHIVE_DIR, LAST_SUCCESS_FILE, ROLLUPS_DIR};
    let health = cadence_hooks_metrics::rotate::rotate_health(dir);
    let finding = |file: PathBuf, snippet: &str, diagnosis: String, remediation: &str| Finding {
        severity: Severity::Warning,
        blocker: Blocker::No,
        plugin: "cadence".to_string(),
        file,
        line: None,
        snippet: snippet.to_string(),
        diagnosis,
        remediation: remediation.to_string(),
    };
    let marker = dir.join("state").join(LAST_SUCCESS_FILE);
    let failopen = failopen_inspect_cmd(dir, cadence_hooks_metrics::rotate::FAILOPEN_REASON);
    // Until the quarantine has run, `denials` segments wait and no run can
    // complete, so the first thing to run is the quarantine itself.
    let remedy = if cadence_hooks_metrics::rotate::quarantine_has_run(dir) {
        format!(
            "run `cadence-hooks metrics rotate` and read its error; past failures: `{failopen}`"
        )
    } else {
        format!(
            "run `cadence-hooks metrics rotate --quarantine-test-rows --dry-run`, then without \
             `--dry-run` (`denials` segments wait for it), then `cadence-hooks metrics rotate`; \
             past failures: `{failopen}`"
        )
    };
    let mut findings = Vec::new();
    match health.last_success {
        Some(at) if now.saturating_sub(at) > ROTATE_STALE_SECS => findings.push(finding(
            marker,
            LAST_SUCCESS_FILE,
            format!(
                "the last complete `metrics rotate` run was {} days ago, so old segments are not being archived",
                now.saturating_sub(at) / 86_400
            ),
            &remedy,
        )),
        None if health.segments_present => findings.push(finding(
            marker,
            LAST_SUCCESS_FILE,
            "rotated ledger segments exist but `metrics rotate` has never completed a run".to_string(),
            &remedy,
        )),
        _ => {}
    }
    let size = dir_size_bytes(&dir.join(ARCHIVE_DIR)) + dir_size_bytes(&dir.join(ROLLUPS_DIR));
    if size > size_threshold {
        findings.push(finding(
            dir.join(ARCHIVE_DIR),
            ARCHIVE_DIR,
            format!(
                "metrics archives and rollups hold {} MiB, past the {} MiB warning size",
                size / (1024 * 1024),
                size_threshold / (1024 * 1024)
            ),
            "nothing drops archived rows; move old `archive/*.jsonl.gz` months to other storage once nothing reads them",
        ));
    }
    findings
}

/// A copy-pasteable command that lists the recent `failopen.jsonl` rows for one
/// `reason`. Replaces the bare "inspect failopen.jsonl" guidance, which named a
/// file but not a way to read it (cameronsjo/cadence-hooks#398).
///
/// `reason` is always a hardcoded literal from this module; the path is not, so
/// it goes through [`shell_single_quote`]. `grep` matches the serialized
/// key/value pair verbatim, since `serde_json` writes compact JSON with no
/// inner spaces.
fn failopen_inspect_cmd(dir: &Path, reason: &str) -> String {
    let path = shell_single_quote(&format!("{}/failopen.jsonl", dir.display()));
    format!(r#"grep '"reason":"{reason}"' {path} | tail -5"#)
}

/// Words that occupy command position while the thing that actually has to
/// exist is their ARGUMENT. [`referenced_clis`] walks past these.
///
/// `time` is here and also deliberately absent from [`NOT_A_PATH_LOOKUP`]:
/// stock macOS ships no `/usr/bin/time`, so treating it as a CLI would emit a
/// bogus "missing CLI: time" on every such machine.
const TRANSPARENT_PREFIXES: &[&str] = &[
    "sudo", "env", "time", "nice", "nohup", "command", "builtin", "exec", "stdbuf",
];

/// Shell builtins and control words that occupy command position but are never
/// a PATH lookup. Anything here is skipped by [`referenced_clis`].
const NOT_A_PATH_LOOKUP: &[&str] = &[
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac",
    "function", "return", "exit", "cd", "echo", "test", "true", "false", "set", "unset", "export",
    "local", "read", "shift", "eval", "exec", "source", ".", "[", "[[", ":",
];

/// External CLI names referenced in command position across `commands`.
///
/// Command position only — a bare word that is the first token of a segment. A
/// word appearing as an ARGUMENT (`--formatter markdownlint`) is not something
/// the hook shells to, and flagging it would produce noise the operator learns
/// to ignore, which is exactly how a real missing dependency gets skipped.
///
/// Skipped by construction: shell builtins ([`NOT_A_PATH_LOOKUP`]), anything
/// containing `/` (a path, resolved without PATH), anything containing `$` (an
/// unexpanded variable this cannot resolve), and assignment words.
fn referenced_clis(command: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for segment in cadence_hooks_core::shell::command_segments(command) {
        // Grouping punctuation first: a subshell like `(mytool --version)` is
        // one segment, and its first token is the garbage string `(mytool` —
        // which is never on PATH, so it would report a permanently-missing CLI
        // that does not exist while never checking the real command word.
        let segment = segment
            .trim_start_matches(['(', '{', ' ', '\t'])
            .trim_end_matches([')', '}', ';', ' ', '\t']);
        let tokens = cadence_hooks_core::shell::tokenize(segment);

        // Then transparent prefixes. `sudo mytool` / `env FOO=x mytool` /
        // `nice -n 10 mytool` otherwise name the PREFIX as the referenced CLI
        // and never see `mytool` — a false negative in exactly the case this
        // check exists for. `sudo` is included here though the guard-side
        // equivalent excludes it: this asks "will this hook run", and under
        // `sudo` the thing that must exist is the argument.
        let mut idx = 0;
        while let Some(word) = tokens.get(idx) {
            if TRANSPARENT_PREFIXES.contains(&word.as_str()) {
                idx += 1;
                // Skip the prefix's own flags and any assignment words it
                // carries, so `env FOO=x mytool` and `nice -n 10 mytool` both
                // land on `mytool`.
                while tokens
                    .get(idx)
                    .is_some_and(|t| t.starts_with('-') || t.contains('='))
                {
                    idx += 1;
                    // A flag taking a separate value (`nice -n 10`) consumes
                    // the value too; a numeric follower is that value.
                    if tokens.get(idx).is_some_and(|t| t.parse::<i64>().is_ok()) {
                        idx += 1;
                    }
                }
            } else {
                break;
            }
        }

        let Some(word) = tokens.get(idx) else {
            continue;
        };
        if word.contains('/')
            || word.contains('$')
            || word.contains('=')
            || word.is_empty()
            || NOT_A_PATH_LOOKUP.contains(&word.as_str())
        {
            continue;
        }
        out.insert(word.clone());
    }
    out
}

// `on_path` and `is_executable_at` moved to `cadence_hooks_core::capability`
// (imported at the top of this file) when the secret guards grew a second need
// for the same PATH walk. One copy, so the two consumers cannot drift on what
// "installed" means.

/// Warn once per CLI that an installed hook shells to but PATH cannot resolve.
///
/// The dependency-level sibling of the wrapper-level fail-open in #69. A hook
/// that shells to a third-party CLI and fails open when it is absent becomes a
/// **silent no-op**: no error, no nudge, just a pass — so a guardrail the
/// operator believes is enforcing is quietly inert (#319).
///
/// Setup-time, not per-invocation: the failure mode is a machine that never had
/// the CLI, so paying a PATH walk on every tool call would be pure overhead.
/// `doctor` catches it once.
///
/// Warning, not Error, and deliberately not fatal: this reads a *heuristic*
/// command-word extraction over arbitrary bash, so a false positive is possible
/// and must not be able to fail the run.
/// Per-thread memo for a pure parse of one hook command. Every pinned version
/// of a plugin carries the same commands, so one `doctor` run parses each
/// distinct command string once instead of once per install.
type CommandMemo<T> =
    std::thread::LocalKey<std::cell::RefCell<std::collections::HashMap<String, T>>>;

fn memo_by_command<T: Clone>(
    memo: &'static CommandMemo<T>,
    command: &str,
    parse: impl FnOnce(&str) -> T,
) -> T {
    if let Some(hit) = memo.with(|m| m.borrow().get(command).cloned()) {
        return hit;
    }
    let value = parse(command);
    memo.with(|m| m.borrow_mut().insert(command.to_string(), value.clone()));
    value
}

/// [`on_path`], remembered for the rest of this thread's run. One `doctor`
/// run asks about the same few CLIs once per hook across every installed
/// `hooks.json`, and each ask stats every `PATH` entry. Keyed on the `PATH`
/// value too, so a caller that changes `PATH` gets a fresh answer.
fn on_path_memo(name: &str) -> bool {
    thread_local! {
        static SEEN: std::cell::RefCell<
            std::collections::HashMap<(std::ffi::OsString, String), bool>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }
    let key = (
        std::env::var_os("PATH").unwrap_or_default(),
        name.to_string(),
    );
    if let Some(hit) = SEEN.with(|seen| seen.borrow().get(&key).copied()) {
        return hit;
    }
    let found = on_path(name);
    SEEN.with(|seen| seen.borrow_mut().insert(key, found));
    found
}

fn missing_cli_findings(
    command: &str,
    plugin: &str,
    path: &Path,
    line: Option<usize>,
) -> Vec<Finding> {
    thread_local! {
        static CLIS: std::cell::RefCell<
            std::collections::HashMap<String, std::collections::BTreeSet<String>>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }
    memo_by_command(&CLIS, command, referenced_clis)
        .into_iter()
        .filter(|name| !on_path_memo(name))
        .map(|name| Finding {
            severity: Severity::Warning,
            blocker: Blocker::Yes,
            plugin: plugin.to_string(),
            file: path.to_path_buf(),
            line,
            snippet: format!("missing CLI: {name}"),
            diagnosis: format!(
                "an installed hook shells to `{name}`, which PATH cannot \
                 resolve — that hook fails open silently, so a guardrail you \
                 believe is enforcing is inert (no error, no nudge, just a pass)"
            ),
            remediation: format!(
                "install `{name}` or put it on PATH; if the hook is no longer \
                 wanted, remove its entry rather than leaving it inert"
            ),
        })
        .collect()
}

/// Warn when a directory the guard suite reads on every hook sits inside a
/// cloud-synced tree.
///
/// This names a *cause* the existing `deadline` finding could only tell the
/// operator to go looking for. A synced working directory turns every `.git`
/// stat and read into a network round-trip, which is what drove the #271
/// latency to the point that git-backed checks degraded to fail-open — and it
/// is diagnosable up front from the path alone, months before the latency
/// becomes a P0 (#278).
///
/// Warning, not Error: a synced checkout is slow, not broken, and plenty of
/// people deliberately keep a config dir in one. The point is to name it.
fn cloud_sync_findings(candidates: &[(&str, PathBuf)]) -> Vec<Finding> {
    candidates
        .iter()
        .filter_map(|(label, path)| {
            let provider = cloud_sync_marker(path)?;
            Some(Finding {
                severity: Severity::Warning,
                blocker: Blocker::No,
                plugin: "cadence-hooks".to_string(),
                file: path.clone(),
                line: None,
                snippet: format!("{label}: {}", path.display()),
                diagnosis: format!(
                    "the {label} sits inside a {provider} synced tree — every \
                     .git stat and read a guard performs becomes a network \
                     round-trip, which is the precondition that drove git-backed \
                     checks to degrade to fail-open under a deadline (#271)"
                ),
                remediation: format!(
                    "move the {label} outside {provider}, or exclude it from \
                     sync; if it must stay, raise CADENCE_HOOK_DEADLINE_MS and \
                     watch the deadline count in this report"
                ),
            })
        })
        .collect()
}

/// The distribution half of a failopen diagnosis: how many distinct days of the
/// window the reason actually fired on.
///
/// A rolling count alone cannot tell a burst from a drip — 120 rows on one past
/// day and 120 spread across seven read identically, and only the second is the
/// "wiring problem" the remediation text used to assert unconditionally (#404).
/// Rendered only when the window is longer than a day, since `1 of 1 day` says
/// nothing.
fn shape_clause(distinct_days: u64, window_days: u64) -> String {
    match (distinct_days, window_days) {
        (_, w) if w <= 1 => String::new(),
        // Unreachable in practice: `windowed_rows` drops any row without a
        // parseable `ts`, so a `Some(FailopenRecency)` always carries at least
        // one dated row. Kept so the match is total without an `unwrap`-shaped
        // assumption about a helper in another crate.
        (0, _) => String::new(),
        (1, _) => "; all on ONE day".to_string(),
        (d, w) => format!("; spread over {d} of {w} days"),
    }
}

/// Remediation keyed to the shape [`shape_clause`] reports, rather than one
/// sentence asserting a sustained problem regardless of distribution.
///
/// The two shapes want genuinely different next actions: a single-day spike is
/// an episode to correlate against a release or a config change, while a drip
/// across most of the window is a live feed to chase. A count in between says
/// neither confidently, so it says nothing rather than guessing.
///
/// The `>= 5` floor is chosen for the **7-day** window this is called with —
/// "most days of the week". Should the window ever become configurable, derive
/// it from the window length rather than leaving this literal, or the split
/// silently misfires at the new scale.
fn shape_remediation(distinct_days: u64) -> String {
    match distinct_days {
        1 => " Every row landed on a single day — that is an episode, not a \
               steady feed: correlate the date with a release or a config change \
               rather than chasing live wiring."
            .to_string(),
        d if d >= 5 => format!(
            " Rows on {d} separate days is a sustained feed problem, not a \
             one-off burst — chase the wiring."
        ),
        _ => String::new(),
    }
}

/// How many windowed rows for a `reason` are on the running binary's own
/// version, next to that version — `none on current 1.2.3` or `4 on current
/// 1.2.3`. Shared by the `parse` finding and both `panic` arms, so the two
/// stay worded identically wherever they report the same fact.
fn current_version_clause(on_current: u64, current_version: &str) -> String {
    if on_current == 0 {
        format!("none on current {current_version}")
    } else {
        format!("{on_current} on current {current_version}")
    }
}

/// The search terms for a panic's `last_error`: the message without the
/// ` (at file:line)` location suffix the panic hook appends, cut back to whole
/// words within 60 characters. GitHub search ANDs its terms, so a token cut
/// mid-word would match nothing — not even the issue that reports this panic.
fn issue_search_excerpt(error: &str) -> String {
    const MAX_CHARS: usize = 60;
    let message = error.rfind(" (at ").map_or(error, |i| &error[..i]).trim();
    let mut excerpt = String::new();
    for word in message.split_whitespace() {
        let sep = usize::from(!excerpt.is_empty());
        if excerpt.chars().count() + sep + word.chars().count() > MAX_CHARS {
            break;
        }
        if sep == 1 {
            excerpt.push(' ');
        }
        excerpt.push_str(word);
    }
    if excerpt.is_empty() {
        // A first word longer than the cap: a cut token beats an empty query.
        return message.chars().take(MAX_CHARS).collect();
    }
    excerpt
}

/// Concatenate the files a hook command is usually wired from: each install's
/// `hooks/hooks.json`, the user `settings.json`, and the current project's
/// `.claude/settings.json` and `settings.local.json`. A missing file is
/// skipped. Any other read error returns `None`: partial wiring could demote
/// a wired invocation to a note, and `None` keeps the skew claim instead. The
/// result is only ever searched for substrings.
///
/// Not every source: another project's settings and managed policy settings
/// are not read, so a pair wired only there is demoted to a note. The note
/// still names it, so it is not lost, only no longer called a skew.
fn collect_wiring(
    installs: &[(String, PathBuf)],
    config_dir: &Path,
    cwd: Option<&Path>,
) -> Option<String> {
    let mut paths: Vec<PathBuf> = installs
        .iter()
        .map(|(_, dir)| dir.join("hooks/hooks.json"))
        .collect();
    paths.push(config_dir.join("settings.json"));
    if let Some(cwd) = cwd {
        paths.push(cwd.join(".claude/settings.json"));
        paths.push(cwd.join(".claude/settings.local.json"));
    }
    let mut texts = Vec::new();
    for path in &paths {
        match std::fs::read_to_string(path) {
            Ok(text) => texts.push(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    Some(texts.join("\n"))
}

/// `version_mismatch` pairs by who made the call ([`split_by_wiring`]).
struct MismatchSplit {
    /// A hooks.json or settings.json names the call.
    wired: Vec<String>,
    /// Hand-typed, and this binary has no such subcommand.
    unknown: Vec<String>,
    /// Hand-typed with arguments this binary refused; the subcommand exists.
    bad_arguments: Vec<String>,
}

/// Split `version_mismatch` pairs by whether any collected wiring names them
/// — `ns sub` as a standalone call, `ns/sub` as a `group` member. Without
/// wiring every pair stays wired: doctor cannot tell, so it keeps the skew
/// claim it made before #917.
///
/// A pair in `bad_arguments` is a standalone call to a subcommand this binary
/// has, and a `group` member never runs as one, so only the `ns sub` spelling
/// makes it wired. Otherwise `cadence platform-drift --typo`, typed once,
/// read as a broken plugin because every plugin calls it through a group
/// (cameronsjo/cadence-hooks#2063).
///
/// A substring test on purpose. A false match keeps a pair in the skew
/// warning, which is the pre-#917 behavior; only a pair no wiring mentions at
/// all is demoted, and the note still names it. A wired plugin invocation this
/// binary lacks is also caught independently by the hooks.json scan's own
/// cross-reference; one wired only in a settings file [`collect_wiring`] does
/// not read has no such second check.
fn split_by_wiring(
    pairs: &[String],
    bad_arguments: &[String],
    wiring: Option<&str>,
) -> MismatchSplit {
    let mut split = MismatchSplit {
        wired: Vec::new(),
        unknown: Vec::new(),
        bad_arguments: Vec::new(),
    };
    for pair in pairs {
        let refused = bad_arguments.contains(pair);
        let wired = wiring.is_none_or(|wiring| {
            wiring.contains(pair.as_str())
                || (!refused && wiring.contains(pair.replacen(' ', "/", 1).as_str()))
        });
        let list = match (wired, refused) {
            (true, _) => &mut split.wired,
            (false, true) => &mut split.bad_arguments,
            (false, false) => &mut split.unknown,
        };
        list.push(pair.clone());
    }
    split
}

/// The note for hooks a caller ran by hand with arguments they do not take
/// (cameronsjo/cadence-hooks#2063). Nothing is stale, so it is not a skew
/// warning.
fn adhoc_arguments_finding(dir: &Path, pairs: &[String]) -> Finding {
    Finding {
        severity: Severity::Note,
        blocker: Blocker::No,
        plugin: "cadence".to_string(),
        file: dir.to_path_buf(),
        line: None,
        snippet: format!("version_mismatch (bad arguments, ad hoc): {}", pairs.len()),
        diagnosis: format!(
            "called directly with an unknown or invalid argument, most likely by hand: no \
             installed hooks.json or settings.json makes that call: {}",
            pairs.join(", ")
        ),
        remediation: "nothing to fix in the wiring — this binary has the subcommand. \
                      `cadence-hooks <namespace> <subcommand> --help` shows the \
                      arguments it takes"
            .to_string(),
    }
}

/// The note for unknown subcommands no hooks.json or settings.json wires: a
/// caller typed them (#917). Nothing is stale, so it is not a skew warning.
fn adhoc_invocation_finding(dir: &Path, adhoc: &[String]) -> Finding {
    Finding {
        severity: Severity::Note,
        blocker: Blocker::No,
        plugin: "cadence".to_string(),
        file: dir.to_path_buf(),
        line: None,
        snippet: format!("version_mismatch (ad hoc): {}", adhoc.len()),
        diagnosis: format!(
            "unknown subcommand(s) invoked by hand, not wired in any installed \
             hooks.json or settings.json: {}",
            adhoc.join(", ")
        ),
        remediation: "nothing to fix in the wiring — these are guesses at a \
                      subcommand name from an interactive caller. \
                      `cadence-hooks list` shows the accepted set"
            .to_string(),
    }
}

/// The skew warning for `version_mismatch` rows on this binary's own version.
/// `split.wired` holds the pairs to name; empty falls back to generic guidance.
/// `bad_arguments` are the pairs whose subcommand this binary does have.
fn version_mismatch_finding(
    dir: &Path,
    split: &MismatchSplit,
    bad_arguments: &[String],
    count: u64,
    current_version: &str,
    days: u64,
    wiring_known: bool,
) -> Finding {
    let missing = &split.wired;
    // Name the invocations, not just the count (#183). The count alone
    // leaves the operator auditing every installed plugin by hand; the
    // pairs turn it into one grep. Absent for rows written before the
    // namespace/subcommand fields existed, so the clause simply drops.
    let (refused, unknown): (Vec<&str>, Vec<&str>) = missing
        .iter()
        .map(String::as_str)
        .partition(|pair| bad_arguments.iter().any(|bad| bad == pair));
    let mut missing_clause = String::new();
    if !unknown.is_empty() {
        missing_clause += &format!(" — this binary does not recognize: {}", unknown.join(", "));
    }
    if !refused.is_empty() {
        missing_clause += &format!(
            " — this binary does not accept the arguments passed to: {}",
            refused.join(", ")
        );
    }
    // The count covers every row, the hand-typed ones in the note included.
    let adhoc_clause = if !split.unknown.is_empty() || !split.bad_arguments.is_empty() {
        ", counting the hand-typed invocations noted separately"
    } else {
        ""
    };
    let remediation = if missing.is_empty() {
        "compare installed plugin hooks.json subcommand references \
         against 'cadence-hooks list' — this binary doesn't \
         recognize something a plugin expects"
            .to_string()
    } else {
        // EVERY pair, not just the first. The diagnosis names up to four,
        // and an operator following a one-pair grep fixes one inert
        // hooks.json and leaves the rest inert — the multi-pair case is
        // precisely the skew #183 exists to resolve.
        //
        // `-F` with repeated `-e`: fixed strings, so a subcommand carrying
        // a regex metacharacter cannot widen the search to everything, and
        // no alternation needs escaping. The full `namespace subcommand`
        // pair is the needle because that is how a hooks.json line spells
        // the invocation.
        let needles = missing
            .iter()
            .map(|pair| format!("-e {}", shell_single_quote(pair)))
            .collect::<Vec<_>>()
            .join(" ");
        // The RESOLVED cache dir, never a `~/.claude/...` literal.
        // `plugins_dir` honors CLAUDE_CONFIG_DIR precisely because the
        // config dir moves (the `claude-as` profile pattern), and a
        // remediation that greps the wrong tree returns zero hits and reads
        // as "no stale wiring" — a silent false negative inside the one
        // command #183 exists to hand the operator.
        //
        // The two branches quote DIFFERENTLY, on purpose. A resolved path
        // is data, so it is single-quoted. The fallback is a literal
        // authored here whose whole job is to expand — single-quoting it
        // would emit `'~/.claude/plugins/cache'`, and the shell does not
        // expand `~` inside single quotes, so the paste would search a
        // nonexistent relative directory and return zero hits: the same
        // silent "reads as no stale wiring" false negative this branch
        // exists to prevent, just wearing the other face. Double quotes
        // let `$HOME` expand while still surviving a spaced home dir.
        // The fallback is a BARE tilde, not `'~/…'` and not `"$HOME/…"`.
        // Single quotes suppress tilde expansion, so the paste would search
        // a nonexistent relative dir and read as "no stale wiring" — the
        // same false negative this branch exists to prevent. `$HOME` is no
        // better: this branch is reached only when `user_home()` fails,
        // which is precisely when `$HOME` is likely unset in the operator's
        // shell too, expanding to `/.claude/…`. A bare `~` falls back to the
        // passwd entry when `$HOME` is missing, so it is the one form that
        // still resolves here. Safe unquoted: a hardcoded literal with no
        // spaces and no metacharacters.
        let cache = match plugins_cache_dir() {
            Some(dir) => shell_single_quote(&dir.display().to_string()),
            None => "~/.claude/plugins/cache".to_string(),
        };
        format!(
            "grep the installed plugins for the named invocation(s) — \
             `grep -rlF {needles} {cache}` finds every hooks.json carrying \
             a named invocation; either upgrade this binary or drop the \
             stale wiring. `cadence-hooks list` shows the subcommands this \
             build has, and `--help` after one shows its arguments"
        )
    };
    Finding {
        severity: Severity::Warning,
        // A named pair some hooks.json or settings.json wires is a hook that
        // cannot run. The snippet carries no count, so the daily gate keys on
        // the pairs and stays stable as the count rolls.
        // Without collected wiring every pair counts as wired, hand-typed ones
        // included, so only a wiring-backed pair may block.
        blocker: if missing.is_empty() || !wiring_known {
            Blocker::No
        } else {
            Blocker::YesUpgrade
        },
        plugin: "cadence".to_string(),
        file: dir.to_path_buf(),
        line: None,
        snippet: if missing.is_empty() {
            format!("version_mismatch: {count}")
        } else {
            format!("version_mismatch (wired): {}", missing.join(", "))
        },
        // `count` is rows, not calls: the writer keeps one `version_mismatch`
        // row per (version, namespace, subcommand) pair per UTC day
        // (CAM-2420), so a pair firing all day still adds one.
        diagnosis: format!(
            "{} version_mismatch failopen row(s) on this binary's own version \
             ({current_version}) in the last {days} days (one row per pair per \
             UTC day, not per call){adhoc_clause} — a hooks.json/binary skew \
             that hasn't resolved{missing_clause}",
            count
        ),
        remediation,
    }
}

#[cfg(test)]
fn failopen_findings(
    dir: &Path,
    window: Duration,
    now: SystemTime,
    current_version: &str,
) -> Vec<Finding> {
    failopen_findings_with_wiring(dir, window, now, current_version, None, false)
}

/// Fail-open telemetry as doctor `Finding`s — up to 6 (one per `reason`), or
/// none when all counts are below their thresholds. `panic` and `parse` are
/// reported on any/moderate occurrence (`panic` as a Note when no row is on the
/// current version, see below); the #271 deadline pair is load-correlated
/// (`deadline` warns at 3+) except the suppressed-block row, which warns at 1
/// because each one is an enforcement block that did not fire;
/// `version_mismatch` only counts rows
/// tagged with the CURRENT binary's own version (see
/// `log_failopen::counts_from`'s doc) — an older-version row is the
/// sanctioned release-transition case and is excluded by construction.
///
/// Counts and the `parse`/`panic` recency come from a single
/// `recent_failopen_report` read. Both of those findings name the last recorded
/// `error` — the field that makes the "inspect failopen.jsonl" guidance
/// answerable (cameronsjo/cadence-hooks#398); rows written before that field
/// existed simply omit the clause. The `parse` finding additionally carries
/// recency + version context: when it last fired, on which binary version,
/// and how many of the windowed rows are on the CURRENT version. Its *count*
/// stays window-wide — unlike `version_mismatch`, a bad-stdin wiring problem is
/// not version-specific, so filtering the count would under-report a live one —
/// but zero on the current version disambiguates a burst whose fix already
/// shipped (aging out of the 7-day window) from an ongoing feed problem, which
/// the bare count could not. `panic` recency also selects the finding's
/// *severity*: a panic row on the current binary version still warns, while
/// one only from another version drops to a Note that says no action is
/// needed (cameronsjo/cadence-hooks#917, #956, #1007).
///
/// `wiring` is the raw text of every hooks.json and settings.json this
/// machine's hooks can come from, or `None` when doctor could not collect it.
/// It splits `version_mismatch` pairs into wired ones (a real skew) and ones no
/// wiring names (a hand-typed guess at a subcommand name, #917).
///
/// `blockers_only` (`--quiet`) reads only `version_mismatch` rows: its
/// finding is the only one here that can block, and the others are dropped
/// from a quiet report anyway.
fn failopen_findings_with_wiring(
    dir: &Path,
    window: Duration,
    now: SystemTime,
    current_version: &str,
    wiring: Option<&str>,
    blockers_only: bool,
) -> Vec<Finding> {
    // One read of failopen.jsonl yields the per-reason counts plus the recency
    // context for every reason whose finding shows one. Under `--quiet` only
    // the version_mismatch finding can block, so only its rows are read; the
    // other reasons then count zero and their advisory findings drop out.
    let (counts, recency) = cadence_hooks_metrics::log_failopen::recent_failopen_report(
        dir,
        window,
        now,
        current_version,
        &[
            "parse",
            "panic",
            "version_mismatch",
            LEDGER_WRITE_FAILED_REASON,
        ],
        blockers_only.then_some("version_mismatch"),
    );
    let days = window.as_secs() / 86_400;
    let mut findings = Vec::new();

    if counts.panic >= 1 {
        let panic_recency = recency.get("panic");
        let last_ts = panic_recency
            .map(|r| r.last_ts.as_str())
            .unwrap_or_default();
        let last_version = panic_recency
            .map(|r| r.last_version.as_str())
            .unwrap_or_default();
        // The Note describes the newest row of any version; the Warning is about
        // the current version, so it quotes and searches that version's error.
        let last_error_clause = panic_recency
            .and_then(|r| r.last_error.as_deref())
            .map(|e| format!("; last error: {e}"))
            .unwrap_or_default();
        let current_error = panic_recency.and_then(|r| r.last_current_error.as_deref());
        let current_error_clause = current_error
            .map(|e| format!("; last error on {current_version}: {e}"))
            .unwrap_or_default();
        // `recency["panic"]` is always present when `counts.panic >= 1`,
        // because both come from one `windowed_rows` pass. The `u64::MAX`
        // default is therefore unreachable; it only steers a missing entry
        // to the conservative Warning arm.
        let current_panics = panic_recency.map_or(u64::MAX, |r| r.on_current_version);

        let (severity, diagnosis, remediation) = if current_panics == 0 {
            (
                Severity::Note,
                format!(
                    "{} panic(s) in the last {days} days, {} (last: {last_ts} on \
                     {last_version}{last_error_clause})",
                    counts.panic,
                    current_version_clause(current_panics, current_version)
                ),
                format!(
                    "no action needed: these rows came from binaries other than \
                     {current_version} (latest: {last_version}) and age out of the \
                     {days}-day window; a fix for the last error is usually in the \
                     CHANGELOG between {last_version} and {current_version}. Do not file an \
                     issue unless doctor warns about a panic on {current_version}."
                ),
            )
        } else {
            // Search on the current version's own error: an older binary that
            // wrote after it would otherwise steer the search to a panic a
            // release already fixed. With no recorded error there is nothing to
            // search for, so the filing clause must not refer back to a search
            // it never offered.
            let (search_clause, file_condition) = current_error
                .map(|e| {
                    (
                        format!(
                            ", search open issues for the last error on {current_version} first \
                             (`gh issue list -R cameronsjo/cadence-hooks --search {}`)",
                            shell_single_quote(&issue_search_excerpt(e))
                        ),
                        " only if none matches",
                    )
                })
                .unwrap_or_default();
            (
                Severity::Warning,
                format!(
                    "{} panic(s) in the last {days} days (failopen.jsonl; last: {last_ts} on \
                     {last_version} — {}{current_error_clause})",
                    counts.panic,
                    current_version_clause(current_panics, current_version)
                ),
                format!(
                    "a panic in a check/logger is always a bug — list the rows with \
                     `{}`{search_clause}, and file one at \
                     https://github.com/cameronsjo/cadence-hooks/issues{file_condition}",
                    failopen_inspect_cmd(dir, "panic")
                ),
            )
        };

        findings.push(Finding {
            severity,
            blocker: Blocker::No,
            plugin: "cadence".to_string(),
            file: dir.to_path_buf(),
            line: None,
            snippet: format!("panic: {}", counts.panic),
            diagnosis,
            remediation,
        });
    }

    if counts.parse >= 3 {
        // Recency + version context so a burst whose fix already shipped reads
        // differently from a live wiring problem — see this fn's doc comment.
        let recency_clause = recency
            .get("parse")
            .map(|r| {
                let current_clause = current_version_clause(r.on_current_version, current_version);
                let error_clause = r
                    .last_error
                    .as_deref()
                    .map(|e| format!("; last error: {e}"))
                    .unwrap_or_default();
                format!(
                    "; last: {} on {} — {current_clause}{error_clause}{}",
                    r.last_ts,
                    r.last_version,
                    shape_clause(r.distinct_days, days)
                )
            })
            .unwrap_or_default();
        let shape_remediation = recency
            .get("parse")
            .map(|r| shape_remediation(r.distinct_days))
            .unwrap_or_default();
        findings.push(Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence".to_string(),
            file: dir.to_path_buf(),
            line: None,
            snippet: format!("parse: {}", counts.parse),
            diagnosis: format!(
                "{} stdin-parse failure(s) in the last {days} days (failopen.jsonl{recency_clause})",
                counts.parse
            ),
            remediation: format!(
                "occasional malformed payloads are tolerated.{shape_remediation} \
                 No failures on the current binary version usually means the \
                 feed was already fixed — check the CHANGELOG before chasing \
                 wiring. List the rows with `{}`",
                failopen_inspect_cmd(dir, "parse")
            ),
        });
    }

    if counts.version_mismatch >= 1 {
        let mismatch = recency.get("version_mismatch");
        let named = mismatch
            .map(|r| r.subcommands.as_slice())
            .unwrap_or_default();
        // A row with no pair is unclassified, so it may be the wired one.
        let unpaired = mismatch.is_some_and(|r| r.unpaired_on_current);
        let bad_arguments = mismatch
            .map(|r| r.bad_arguments.as_slice())
            .unwrap_or_default();
        let split = split_by_wiring(named, bad_arguments, wiring);
        if !split.unknown.is_empty() {
            findings.push(adhoc_invocation_finding(dir, &split.unknown));
        }
        if !split.bad_arguments.is_empty() {
            findings.push(adhoc_arguments_finding(dir, &split.bad_arguments));
        }
        // Every named pair is ad hoc, and the list is not at its cap (so no
        // unnamed pair can hide behind it): nothing is skewed. A capped list
        // stays a warning — the fifth pair could be the wired one. Exactly
        // four pairs looks the same as a capped list, so it warns too. So
        // does any current-version row that names no pair at all.
        let all_adhoc = !named.is_empty()
            && !unpaired
            && split.wired.is_empty()
            && named.len() < cadence_hooks_metrics::log_failopen::MAX_SUBCOMMANDS;
        if !all_adhoc {
            findings.push(version_mismatch_finding(
                dir,
                &split,
                bad_arguments,
                counts.version_mismatch,
                current_version,
                days,
                wiring.is_some(),
            ));
        }
    }

    if counts.deadline >= 3 {
        findings.push(Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence".to_string(),
            file: dir.to_path_buf(),
            line: None,
            snippet: format!("deadline: {}", counts.deadline),
            diagnosis: format!(
                "{} git-probe deadline hit(s) in the last {days} days (failopen.jsonl) \
                 — git-backed checks are degrading to fail-open under slow subprocess I/O",
                counts.deadline
            ),
            remediation: "git is stalling under this environment: check for a \
                          cloud-synced working directory (OneDrive/iCloud/Dropbox), \
                          endpoint-protection scanning, or heavy concurrent session \
                          load; CADENCE_HOOK_DEADLINE_MS tunes the budget (#271)"
                .to_string(),
        });
    }

    // Threshold 1, not 3: each row is an enforcement block that did not fire.
    if counts.deadline_block_suppressed >= 1 {
        findings.push(Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence".to_string(),
            file: dir.to_path_buf(),
            line: None,
            snippet: format!(
                "deadline_block_suppressed: {}",
                counts.deadline_block_suppressed
            ),
            diagnosis: format!(
                "{} fail-closed block(s) suppressed by the git-probe deadline in the \
                 last {days} days (failopen.jsonl) — ownership/branch enforcement was \
                 bypassed, not just slowed",
                counts.deadline_block_suppressed
            ),
            remediation: "inspect failopen.jsonl for the affected guards; until git \
                          latency is addressed, pass explicit targets (-R owner/repo, \
                          explicit push remotes) so those guards don't need git probes \
                          (#271)"
                .to_string(),
        });
    }

    // Threshold 1: the writer keeps one row per ledger per day, so each row
    // stands for a day on which that ledger lost rows (#1697).
    if counts.ledger_write_failed >= 1 {
        let last = recency
            .get(LEDGER_WRITE_FAILED_REASON)
            .map(|r| {
                let error = r.last_error.as_deref().unwrap_or("no error recorded");
                format!("; last: {} {error}", r.last_ts)
            })
            .unwrap_or_default();
        findings.push(Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence".to_string(),
            file: dir.to_path_buf(),
            line: None,
            snippet: format!("ledger_write_failed: {}", counts.ledger_write_failed),
            diagnosis: format!(
                "{} failed ledger write row(s) in the last {days} days (failopen.jsonl; one \
                 row per ledger per UTC day{last}) — the metrics rows of those writes are lost",
                counts.ledger_write_failed
            ),
            remediation: format!(
                "list the ledgers with `{}`, then make each one a regular file you can write: \
                 a ledger that is a symlink or a directory is never written",
                failopen_inspect_cmd(dir, LEDGER_WRITE_FAILED_REASON)
            ),
        });
    }

    // `schema_drift` has one owner: the telemetry health findings
    // ([`health_skew_findings`]), which count this binary's own rows (#1741).

    findings
}

/// A `Warning` when hooks cannot write ledgers under `dir` at all, the one
/// failure they cannot record in `failopen.jsonl` themselves (#1697).
fn metrics_write_findings(dir: &Path) -> Vec<Finding> {
    let Some(why) = cadence_hooks_metrics::ledger_canary::write_blocker(dir) else {
        return Vec::new();
    };
    vec![Finding {
        severity: Severity::Warning,
        blocker: Blocker::No,
        plugin: "cadence".to_string(),
        file: dir.to_path_buf(),
        line: None,
        snippet: "metrics cannot be written".to_string(),
        diagnosis: format!(
            "hooks cannot write metrics or record the failure, so rows are lost without a \
             trace: {why}"
        ),
        remediation: "make that path writable for this user, or point CADENCE_METRICS_DIR at a \
                      directory that is"
            .to_string(),
    }]
}

/// Ledger-health canary findings for `cadence-hooks doctor` (#1740):
/// - active core ledgers with zero rows during a window when sibling ledgers wrote;
/// - recent writes landing in the legacy metrics directory while the current one is active.
///
/// Unpriced models belong to [`health_skew_findings`], which re-checks each
/// listed model against the current price table (#1741).
fn ledger_canary_findings(
    metrics_dir: &Path,
    legacy_dir: Option<&Path>,
    window: Duration,
    now: SystemTime,
) -> Vec<Finding> {
    let report = cadence_hooks_metrics::ledger_canary::scan(metrics_dir, legacy_dir, window, now);
    let days = window.as_secs() / 86_400;
    let mut findings = Vec::new();

    if !report.zero_row_ledgers.is_empty() {
        let names = report.zero_row_ledgers.join(", ");
        findings.push(Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence".to_string(),
            file: metrics_dir.to_path_buf(),
            line: None,
            snippet: format!("zero-row ledgers: {names}"),
            diagnosis: format!(
                "active ledger(s) had zero rows in the last {days} days while sibling \
                 ledgers received writes: {names}"
            ),
            remediation: "check that the corresponding hooks are wired and enabled in \
                          `cadence`, and inspect `failopen.jsonl` for errors"
                .to_string(),
        });
    }

    if !report.legacy_recent_files.is_empty() {
        let names = report.legacy_recent_files.join(", ");
        let legacy_path = legacy_dir.unwrap_or(metrics_dir);
        findings.push(Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence".to_string(),
            file: legacy_path.to_path_buf(),
            line: None,
            snippet: format!("legacy metrics writes: {names}"),
            diagnosis: format!(
                "recent writes appeared in legacy metrics directory ({}) while {} is \
                 active: {names}",
                legacy_path.display(),
                metrics_dir.display()
            ),
            remediation: "a stale binary or env var is still writing to the legacy metrics \
                          directory; upgrade `cadence-hooks` and merge legacy rows into \
                          the active directory"
                .to_string(),
        });
    }

    findings
}

/// Cadence hook latency from Claude Code session logs as a doctor `Finding`
/// (cadence-hooks#271 prevention P2). The binary can't self-report an external
/// timeout kill — a killed process logs nothing — but Claude Code records every
/// hook's `durationMs`, so a scan of recent session logs surfaces guards that
/// are degrading (incl. pure-CPU guards the deadline telemetry never sees). A
/// `Warning`, never an `Error`: slow hooks are an environment problem to
/// diagnose, not a shell bug.
fn hook_latency_findings(projects: &Path, window: Duration, now: SystemTime) -> Vec<Finding> {
    let tallies = crate::hook_latency::scan_recent(projects, window, now);
    let days = window.as_secs() / 86_400;
    match crate::hook_latency::summary(&tallies, days) {
        None => Vec::new(),
        Some(diagnosis) => vec![Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence-hooks".to_string(),
            file: projects.to_path_buf(),
            line: None,
            snippet: "Claude Code session logs".to_string(),
            diagnosis,
            remediation: "git-backed guards are bounded by the internal deadline \
                          (CADENCE_HOOK_DEADLINE_MS); a pure-CPU guard that's still \
                          slow points at fork/exec contention — check for a \
                          cloud-synced working dir, endpoint-protection scanning, or \
                          heavy concurrent-session load (#271)"
                .to_string(),
        }],
    }
}

/// Per-hook 7-day p95 latency budget check against `sessions.jsonl`'s
/// `hookTime` rollup (cameronsjo/cadence-hooks#1742). Surfaces routine drag
/// under the 1 s `hooks.jsonl` / session-log slow threshold. A `Warning`,
/// never an `Error`, and never a `--quiet` blocker; strictly fail-open when
/// `sessions.jsonl` is absent or unreadable.
fn hook_time_budget_findings(
    metrics_dir: &Path,
    window: Duration,
    now: SystemTime,
    budgets: cadence_hooks_metrics::hook_time::LatencyBudgets,
) -> Vec<Finding> {
    let breaches =
        cadence_hooks_metrics::hook_time::recent_budget_breaches(metrics_dir, window, now, budgets);
    if breaches.is_empty() {
        return Vec::new();
    }
    let days = window.as_secs() / 86_400;
    let listed: Vec<String> = breaches
        .iter()
        .take(5)
        .map(|b| {
            format!(
                "{} [{}] (p95 {}ms > {}ms budget, {} calls, {}ms total across {} session(s))",
                b.hook, b.event, b.p95_ms, b.budget_ms, b.calls, b.total_ms, b.sessions
            )
        })
        .collect();
    let more = if breaches.len() > 5 {
        format!(" (+{} more)", breaches.len() - 5)
    } else {
        String::new()
    };
    vec![Finding {
        severity: Severity::Warning,
        blocker: Blocker::No,
        plugin: "cadence".to_string(),
        file: metrics_dir.join("sessions.jsonl"),
        line: None,
        snippet: format!("{} hook(s) over p95 budget", breaches.len()),
        diagnosis: format!(
            "{} hook(s) exceeded their {days}-day p95 latency budget in sessions.jsonl: {}{more}",
            breaches.len(),
            listed.join("; "),
        ),
        remediation: format!(
            "inspect hookTime rollups in sessions.jsonl; tune budgets with {}=<ms> \
             (default {}ms) and {}=<ms> (default {}ms), or disable rollup with \
             CADENCE_HOOK_TIMING_ROLLUP=0 (#1742)",
            cadence_hooks_metrics::hook_time::TOOL_BUDGET_ENV,
            cadence_hooks_metrics::hook_time::DEFAULT_TOOL_BUDGET_MS,
            cadence_hooks_metrics::hook_time::SESSION_START_BUDGET_ENV,
            cadence_hooks_metrics::hook_time::DEFAULT_SESSION_START_BUDGET_MS,
        ),
    }]
}

/// Shared with [`platform_drift_status_lines`]'s not-found message, so the two
/// can never independently drift the way two separately-typed literals would
/// (cadence#667): one names where [`find_baseline_in`] actually looked, the
/// other only *describes* that search for the operator, and a second
/// hand-copied literal is exactly how such a description quietly stops
/// matching the real join.
const CADENCE_CACHE_SUBDIR: &str = "workbench/cadence";
/// Shared with [`platform_drift_status_lines`] for the same reason as
/// [`CADENCE_CACHE_SUBDIR`].
const PLATFORM_BASELINE_REL: &str = "config/platform-baseline.json";

/// Find the plugin-shipped platform baseline in the marketplace cache, under
/// `cache_root` (cadence#667, never a hardcoded `~/.claude/plugins/cache`
/// literal): search `<cache_root>/<CADENCE_CACHE_SUBDIR>/*/<PLATFORM_BASELINE_REL>`.
/// Newest pin wins when more than one SHA-pinned copy exists (a mid-update
/// transient, or a stale sibling left behind) — `None` when the cadence
/// plugin's cache directory, or every pin's baseline file, is missing.
/// Pure and testable with a tempdir fixture — no live-machine env dependency;
/// [`print_platform_drift_status`] is the live-machine caller that resolves
/// `cache_root` via [`plugins_cache_dir`] — the same resolver every other
/// plugin-cache consumer in this file goes through (the #183 remediation
/// grep, `run_prune`, `run`'s scan, orphan/remote-drift), so the
/// `CLAUDE_CONFIG_DIR`-set-but-plugins-not-relocated fallback (see
/// [`plugins_dir`]'s own doc comment) stays intact here too.
fn find_baseline_in(cache_root: &Path) -> Option<PathBuf> {
    let cadence_dir = cache_root.join(CADENCE_CACHE_SUBDIR);
    let entries = std::fs::read_dir(&cadence_dir).ok()?;
    let mut newest: Option<(SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let candidate = entry.path().join(PLATFORM_BASELINE_REL);
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let is_newer = newest.as_ref().is_none_or(|(t, _)| modified > *t);
        if is_newer {
            newest = Some((modified, candidate));
        }
    }
    newest.map(|(_, path)| path)
}

/// The Claude Code platform version, via a local `claude --version` exec —
/// zero network, same as every other `doctor` data source. `doctor` is a
/// manual, interactive command, so a subprocess here (unlike the SessionStart
/// hook, which resolves the version from the transcript) is acceptable.
fn installed_claude_code_version() -> Option<String> {
    let output = std::process::Command::new("claude")
        .arg("--version")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .map(str::to_string)
}

/// Pure formatting core: given an explicit baseline path and a pre-resolved
/// Claude Code version, produce the doctor status lines. Unconditional and
/// unthresholded — unlike the SessionStart nudge (which only fires past a
/// gap), `doctor` always shows both current-state lines when a baseline is
/// found, so a `doctor` run never has to guess whether drift-checking ran at
/// all. Testable with a tempdir baseline fixture and an injected version —
/// no live-machine dependency (unlike [`installed_claude_code_version`] and
/// [`print_platform_drift_status`]'s `plugins_cache_dir` resolution, which
/// resolve those inputs).
///
/// `searched_dir` is `Some(cache_root)` — the EXACT same value
/// [`print_platform_drift_status`] passed to [`find_baseline_in`], not an
/// independently reconstructed path (cadence#667) — so the message can never
/// drift from the actual search the way a second copy of the path shape
/// eventually would. `None` means [`plugins_cache_dir`] itself couldn't
/// resolve (`$HOME` unset): the message says so honestly rather than
/// fabricating a path nothing ever searched.
fn platform_drift_status_lines(
    baseline_path: Option<&Path>,
    cc_version: Option<&str>,
    searched_dir: Option<&Path>,
) -> Vec<String> {
    let Some(baseline_path) = baseline_path else {
        return vec![match searched_dir {
            Some(dir) => format!(
                "cadence-hooks doctor: platform baseline not found under {}/{CADENCE_CACHE_SUBDIR}/*/{PLATFORM_BASELINE_REL}",
                dir.display()
            ),
            None => "cadence-hooks doctor: platform baseline not found — could not resolve the \
                      plugin cache dir (`$HOME` unset?)"
                .to_string(),
        }];
    };
    let Ok(content) = std::fs::read_to_string(baseline_path) else {
        return vec![format!(
            "cadence-hooks doctor: platform baseline unreadable: {}",
            baseline_path.display()
        )];
    };
    let Ok(baseline) =
        serde_json::from_str::<cadence_hooks_cadence::platform_drift::Baseline>(&content)
    else {
        return vec![format!(
            "cadence-hooks doctor: platform baseline malformed: {}",
            baseline_path.display()
        )];
    };

    let installed_hooks_version = env!("CARGO_PKG_VERSION");
    let mut lines = vec![format!(
        "cadence-hooks doctor: cadence-hooks {installed_hooks_version} (baseline expects {})",
        baseline.cadence_hooks.current_version
    )];
    lines.push(match cc_version {
        Some(v) => format!(
            "cadence-hooks doctor: Claude Code {v} (last platform sweep: {})",
            baseline.claude_code.last_swept_version
        ),
        None => "cadence-hooks doctor: Claude Code version unavailable (`claude --version` failed)"
            .to_string(),
    });
    lines
}

/// Report cadence-hooks and Claude Code version status against the
/// plugin-shipped baseline — the live-machine wrapper around
/// [`platform_drift_status_lines`]. Resolves the cache root once via
/// [`plugins_cache_dir`] — the same resolver every other plugin-cache
/// consumer in this file goes through — and passes that SAME value to both
/// [`find_baseline_in`] (the actual search) and [`platform_drift_status_lines`]
/// (the message), so the two can never independently drift (cadence#667).
///
/// `cc_version` is the `claude --version` that `run` started at the top.
fn print_platform_drift_status(cc_version: std::thread::JoinHandle<Option<String>>) {
    let cache_root = plugins_cache_dir();
    let baseline_path = cache_root.as_deref().and_then(find_baseline_in);
    let cc_version = cc_version.join().unwrap_or_default();
    for line in platform_drift_status_lines(
        baseline_path.as_deref(),
        cc_version.as_deref(),
        cache_root.as_deref(),
    ) {
        cadence_hooks_core::outln!("{line}");
    }
}

/// Prints the redaction identity tier's status, the same report as
/// `redact-scan --status` (cameronsjo/cadence-hooks#617, #1067).
///
/// This is where an unarmed tier is said out loud, once per `doctor` run: the
/// posting guard does not nudge per call, and `redact-scan` prints a single
/// stderr line, so a machine that never replicated the term source would
/// otherwise look identical to a clean one. A status line, not a `Finding` —
/// an unarmed tier is a per-machine state, not a defect in the checked tree.
fn print_redaction_status() {
    let (report, _unarmed) = cadence_hooks_cadence::redact_external_content::status_report();
    cadence_hooks_core::outln!("{report}");
}

/// Prints an informational (non-blocking, not a `Finding`) count of recent
/// registry-file reaps when nonzero. No threshold — reaping is normal
/// operation; this is visibility, not an alarm.
fn print_sweep_summary(dir: &Path, window: Duration, now: SystemTime) {
    let count = cadence_hooks_metrics::log_sweep::recent_sweep_count(dir, window, now);
    if count == 0 {
        return;
    }
    let days = window.as_secs() / 86_400;
    cadence_hooks_core::outln!(
        "cadence-hooks doctor: {count} session-registry sweep(s) in the last {days} days (sweeps.jsonl)"
    );
}

/// Sum the byte size of every regular file under `dir`, walking recursively.
///
/// Symlinks are skipped (mirrors [`scan_root`]'s cycle guard) — including
/// `dir` itself: a caller that hands us a symlinked top-level path (e.g. a
/// planted symlink masquerading as an orphaned cache dir) gets `0`, not a
/// recursive sum of whatever the link actually points at. The walk is also
/// best-effort: an unreadable subdirectory just contributes 0 rather than
/// failing the whole count. [`measure_dir`] also says whether that happened.
fn dir_size_bytes(dir: &Path) -> u64 {
    measure_dir(dir).bytes
}

/// [`dir_size_bytes`], plus whether every read succeeded.
fn measure_dir(dir: &Path) -> Measured {
    // `is_dir()`/`read_dir` follow symlinks; `symlink_metadata` does not, so
    // this catches a symlinked `dir` argument before ever following it.
    if std::fs::symlink_metadata(dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Measured {
            bytes: 0,
            complete: true,
        };
    }

    let mut total = 0u64;
    let mut complete = true;
    let mut stack = vec![dir.to_path_buf()];

    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            complete = false;
            continue;
        };
        for entry in entries {
            // The type comes with the dir listing. `Path::is_dir` would be one
            // more `stat` for every file.
            let Some((entry, file_type)) = entry.ok().and_then(|e| {
                let file_type = e.file_type().ok()?;
                Some((e, file_type))
            }) else {
                complete = false;
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if let Ok(meta) = entry.metadata() {
                total += meta.len();
            } else {
                complete = false;
            }
        }
    }

    Measured {
        bytes: total,
        complete,
    }
}

/// True when `path` resolves under `root` — delegates to
/// [`cadence_hooks_core::paths::is_within`], the shared lexical containment
/// primitive (existence-independent, rejects any `..` outright). Every pinned
/// `installPath` and every candidate orphan sibling is checked against the
/// plugin-cache root before it can influence a scan or a deletion, so a
/// manifest entry pointing outside the cache (`/etc`, a `..`-climbing
/// relative path) can never steer `remove_dir_all` anywhere but the cache.
fn is_contained(path: &Path, root: &Path) -> bool {
    cadence_hooks_core::paths::is_within(&path.to_string_lossy(), root)
}

/// Case-insensitive basename comparison. macOS/APFS default volumes are
/// case-insensitive, so a manifest basename that diverges only in case from
/// the on-disk directory name must still be recognized as the same pin —
/// otherwise the active dir is misjudged as an orphan. Deliberately applied
/// on every platform (not `cfg`-gated to macOS): a case-insensitive match is
/// never wrong on a case-sensitive filesystem — basenames written by Claude
/// Code's own installer never differ only in case — so the uniform
/// comparison is simpler than platform-conditional logic for the same result.
fn eq_ignore_case(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

/// Concrete orphaned version directories across every `(label, install_path)`
/// pair in `pinned` — siblings of a pinned dir's parent whose basename isn't
/// ANY pinned basename sharing that parent. Pure (no filesystem writes);
/// reused by both [`orphan_findings`] (advisory count/bytes) and the
/// `doctor --prune` flow (actual removal via [`prune_orphans`]), so the
/// sibling-scan + symlink + containment guards live in exactly one place.
///
/// `cache_root` bounds every pin: an `installPath` that does not resolve
/// under it (a bogus or malicious manifest entry) is skipped entirely — its
/// parent is never scanned, so nothing outside the plugin cache can ever be
/// nominated as an orphan. Pins are grouped by parent directory first, so
/// when two active pins share a parent (multi-scope installs, or two SHAs of
/// the same plugin key), scanning that parent excludes BOTH pinned
/// basenames — an active pin is never returned as an orphan just because a
/// sibling pin's own scan didn't know about it.
fn orphan_dirs(pinned: &[(String, PathBuf)], cache_root: &Path) -> Vec<PathBuf> {
    let mut pinned_by_parent: std::collections::HashMap<PathBuf, Vec<std::ffi::OsString>> =
        std::collections::HashMap::new();

    for (_label, install_path) in pinned {
        if !is_contained(install_path, cache_root) {
            continue;
        }
        let Some(parent) = install_path.parent() else {
            continue;
        };
        let Some(pinned_name) = install_path.file_name() else {
            continue;
        };
        pinned_by_parent
            .entry(parent.to_path_buf())
            .or_default()
            .push(pinned_name.to_os_string());
    }

    let mut out = Vec::new();

    for (parent, pinned_names) in &pinned_by_parent {
        let Ok(siblings) = std::fs::read_dir(parent) else {
            continue;
        };

        for sibling in siblings.flatten() {
            // `DirEntry::file_type()` does NOT follow symlinks (unlike
            // `sibling.path().is_dir()`, which does) — a symlinked sibling
            // must never be treated as an orphan version dir to recurse
            // into, or a planted symlink (e.g. pointing at `$HOME` or `/`)
            // gets summed/removed as if it were real cache content.
            let is_real_dir = sibling.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if !is_real_dir {
                continue;
            }
            let sibling_name = sibling.file_name();
            if pinned_names
                .iter()
                .any(|name| eq_ignore_case(name, &sibling_name))
            {
                continue;
            }
            out.push(sibling.path());
        }
    }

    out
}

/// Findings for orphaned and missing/empty pinned plugin-cache version dirs.
///
/// `pinned` is `(label, install_path)` from [`manifest_install_paths`] — the
/// version dir the manifest actually points at. Any sibling directory under
/// an `install_path`'s parent that isn't ANY pinned basename sharing that
/// parent is an orphan: a stale SHA-pinned version left behind by an update,
/// since the cache never garbage-collects.
///
/// The missing/empty-pinned-dir warning fires in both quiet and verbose modes
/// (it means the active plugin literally won't load). The orphan-count
/// warning is `quiet`-suppressed — orphans are cosmetic cache bloat, not a
/// functional break, and would otherwise nag every SessionStart forever.
///
/// Orphans are computed ONCE over the full `pinned` slice (never per-pin) —
/// calling [`orphan_dirs`] with a single-element slice per label would
/// reintroduce the exact multi-pin bug that function's own containment
/// guards against: when two active pins share a parent (multi-scope
/// installs, or two SHAs of one plugin key), a single-pin view can't see the
/// other pin's basename, so it would misreport a live install as "safe to
/// prune". `cache_root` is forwarded to [`orphan_dirs`] — see that
/// function's doc for the containment guarantee.
///
/// `known_marketplaces` resolves each `label` via [`marketplace_status`] so a
/// directory-sourced plugin's recorded (but never populated) cache path is
/// exempt from the missing/empty check (#474 case 2).
fn orphan_findings(
    pinned: &[(String, PathBuf)],
    quiet: bool,
    cache_root: &Path,
    marketplaces: &MarketplaceIndex,
    sizes: &mut OrphanSizes,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    // `installed_plugins.json` repeats one install dir across scopes, so the
    // emptiness answer is looked up once per dir. Findings stay one per row.
    let mut content_missing_by_dir: std::collections::HashMap<&Path, bool> =
        std::collections::HashMap::new();

    for (label, install_path) in pinned {
        // A directory-sourced marketplace's plugin loads straight from its
        // declared path and has no cache dir by design (#474 case 2) — the
        // `installPath` the manifest still records under plugins/cache/ is
        // bookkeeping only, and is EXPECTED to be missing/empty. Reporting
        // it as broken sends the operator toward a reinstall that fixes
        // nothing, because nothing is broken.
        if marketplaces.status(label) == MarketplaceStatus::DirectorySourced {
            continue;
        }

        let content_missing = *content_missing_by_dir
            .entry(install_path.as_path())
            .or_insert_with(|| match std::fs::read_dir(install_path) {
                Ok(mut entries) => entries.next().is_none(),
                Err(_) => true,
            });
        if content_missing {
            findings.push(Finding {
                severity: Severity::Warning,
                // Nothing loads from an empty pin, hooks included.
                blocker: Blocker::Yes,
                plugin: label.clone(),
                file: install_path.clone(),
                line: None,
                snippet: install_path.display().to_string(),
                diagnosis: "pinned cache dir missing or empty".to_string(),
                remediation: "reinstall the plugin (`cadence-hooks list` shows install state, \
                              or reload via the marketplace)"
                    .to_string(),
            });
        }
    }

    if quiet {
        return findings;
    }

    let orphans = orphan_dirs(pinned, cache_root);
    let mut orphans_by_parent: std::collections::BTreeMap<PathBuf, Vec<PathBuf>> =
        std::collections::BTreeMap::new();
    for dir in orphans {
        if let Some(parent) = dir.parent() {
            orphans_by_parent
                .entry(parent.to_path_buf())
                .or_default()
                .push(dir);
        }
    }

    for (parent, dirs) in &orphans_by_parent {
        // Attribute the finding to any label actually pinned at this parent
        // — arbitrary-but-deterministic among labels sharing it, since the
        // finding describes the parent directory, not a single pin.
        let Some((label, _)) = pinned
            .iter()
            .find(|(_, install_path)| install_path.parent() == Some(parent.as_path()))
        else {
            continue;
        };

        let orphan_count = dirs.len();
        let orphan_bytes: u64 = dirs.iter().fold(0, |total, d| {
            // Remembered sizes come from a file, so they can be any number.
            total.saturating_add(sizes.size_of(d, measure_dir))
        });
        let mib = orphan_bytes as f64 / (1024.0 * 1024.0);
        findings.push(Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: label.clone(),
            file: parent.clone(),
            line: None,
            snippet: format!("{orphan_count} orphaned version dir(s)"),
            diagnosis: format!(
                "{orphan_count} orphaned version dir(s) (~{mib:.1} MiB) left in cache"
            ),
            // Name the command that actually does this. The previous text sent
            // readers to `cadence:tend`, which has no plugin-cache handling at
            // all — so the one warning that also carries the safety
            // precondition pointed away from both the tool and the gate
            // (cameronsjo/cadence-hooks#803).
            //
            // Liveness IS enforced: `prune_liveness_gate` refuses `--apply`
            // while any non-stale peer is registered, names them, and offers
            // `CADENCE_DOCTOR_PRUNE_FORCE=1`. What it cannot see is the other
            // half of this line's own precondition — the registry is
            // repo-scoped, so sessions in OTHER checkouts sharing the same
            // global cache are invisible to it (cameronsjo/cadence-hooks#804).
            // That residue is why the text still asks the operator to look
            // across checkouts rather than trusting the refusal alone.
            remediation: "`cadence-hooks doctor --prune` previews; `--prune --apply` removes. \
                 Apply refuses while this repo has live sessions — but the registry is \
                 repo-scoped, so check other checkouts yourself"
                .to_string(),
        });
    }

    findings
}

/// Render an untrusted filesystem path without terminal control sequences.
///
/// Plugin-cache components can derive from third-party marketplace metadata,
/// so prune output has the same terminal-injection boundary as a `Finding`
/// field even though it is printed outside `Finding::render`. Bounded with the
/// same [`MAX_FINDING_FIELD_CHARS`] ceiling, for the same reason `Finding`
/// bounds its own `location` (also a path): filtering constrains the character
/// *set* and not the *length*, and each of the three attacker-influenceable
/// path components can be 255 bytes of chosen text — enough to push the size
/// figure and the `.orphaned_at` marker off the right edge of a non-wrapping
/// pager, where a forged size planted earlier in the name reads as the real one.
fn display_safe_path(path: &Path) -> String {
    cadence_hooks_metrics::common::display_safe_bounded(
        &path.to_string_lossy(),
        MAX_FINDING_FIELD_CHARS,
    )
}

/// Appended to a rendered path whose displayed text is not literally the path
/// on disk. Deliberately prose rather than a substitution character: the note
/// has to survive being read in a captured log by someone who cannot see the
/// original bytes.
const HIDDEN_CHARS_NOTE: &str = " [name contains hidden characters]";

/// Whether sanitizing `path` for display changes its character content — i.e.
/// the rendered string is not the name on disk.
///
/// `display_safe` is a filter: it **deletes** unsafe characters rather than
/// substituting a placeholder, so two distinct directories can render to one
/// identical line. That is the same non-injectivity `filename_safe`'s doc
/// argues against, and it lands here at the worst moment — a deletion listing.
/// Measured cases: a dir named `\u{200b}` + the active pinned SHA renders as
/// the active pin, which prune never touches; a dir whose name is *entirely*
/// strippable renders as its parent plugin directory. Flagging the line cannot
/// restore the bytes, but it tells the operator the string is not the path,
/// which is what a captured `--prune > log` otherwise loses.
///
/// Length is deliberately excluded — [`display_safe_bounded`] marks its own
/// truncation with an ellipsis, so a merely long name is not "hidden".
///
/// [`display_safe_bounded`]: cadence_hooks_metrics::common::display_safe_bounded
fn path_has_hidden_chars(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    cadence_hooks_metrics::common::display_safe(&raw) != raw
}

/// [`display_safe_path`] plus the [`HIDDEN_CHARS_NOTE`] marker when
/// sanitization changed the name. The note sits adjacent to the path it
/// describes rather than at the end of the line, so a message interpolating
/// two paths stays unambiguous about which one was mangled.
fn display_safe_path_flagged(path: &Path) -> String {
    let shown = display_safe_path(path);
    if path_has_hidden_chars(path) {
        format!("{shown}{HIDDEN_CHARS_NOTE}")
    } else {
        shown
    }
}

/// One human-readable `doctor --prune` listing row.
///
/// Kept pure so the separate stdout path has a direct sanitizer regression
/// test rather than relying on `Finding::render` tests that never reach it.
fn render_orphan_dir_line(dir: &Path, size: u64, marked: bool) -> String {
    let mib = size as f64 / (1024.0 * 1024.0);
    let marker_note = if marked { " [marked .orphaned_at]" } else { "" };
    format!(
        "  {} (~{mib:.1} MiB){marker_note}",
        display_safe_path_flagged(dir)
    )
}

/// Remove (or, when `apply` is false, merely size up) the given orphaned
/// version directories. Returns `(removed_count, freed_bytes)` — in dry-run
/// mode both reflect what *would* be removed, since nothing is deleted.
///
/// Each directory is re-verified with [`std::fs::symlink_metadata`]
/// immediately before [`std::fs::remove_dir_all`] — narrowing the TOCTOU
/// window between the scan that produced `dirs` and the removal itself, so a
/// path that became a symlink (or vanished) in between is never followed or
/// removed. Fails open per-directory: an unremovable dir is skipped with a
/// warning to stderr, never fatal to the batch.
///
/// `cache_root` is a second, independent containment check — defense in
/// depth alongside [`orphan_dirs`]'s own containment filtering, so a bug (or
/// future caller) that hands this function an uncontained path still can't
/// reach `remove_dir_all` on it; that dir is skipped with a stderr warning
/// instead.
fn prune_orphans(dirs: &[PathBuf], apply: bool, cache_root: &Path) -> (usize, u64) {
    let mut removed = 0usize;
    let mut freed = 0u64;

    for dir in dirs {
        if !is_contained(dir, cache_root) {
            eprintln!(
                "cadence-hooks doctor --prune: refusing to touch {} — outside the plugin cache root {}",
                display_safe_path_flagged(dir),
                display_safe_path_flagged(cache_root)
            );
            continue;
        }

        let is_real_dir = std::fs::symlink_metadata(dir)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false);
        if !is_real_dir {
            continue;
        }

        let size = dir_size_bytes(dir);
        if !apply {
            removed += 1;
            freed += size;
            continue;
        }

        match std::fs::remove_dir_all(dir) {
            Ok(()) => {
                removed += 1;
                freed += size;
            }
            Err(e) => {
                eprintln!(
                    "cadence-hooks doctor --prune: could not remove {}: {e}",
                    display_safe_path_flagged(dir)
                );
            }
        }
    }

    (removed, freed)
}

/// Whether `doctor --prune --apply` may proceed, or is blocked because live peer
/// sessions are still running and may be pinned to plugin-cache version dirs
/// that pruning would pull out from under them.
enum PruneGate {
    Proceed,
    Blocked(Vec<String>),
}

/// What listing a session registry directory says about it.
enum RegistryProbe {
    /// It does not exist: no sessions registered there.
    Absent,
    /// It lists; the registry readers can be trusted on it.
    Listable,
    /// It exists but cannot be listed. Carries a sanitized
    /// `unreadable registry <dir>` label for the refusal or notice.
    Unlistable(String),
}

/// Probe a registry directory before reading sessions from it. The registry
/// readers return nothing on ANY `read_dir` error, which reads an existing but
/// unlistable registry as "no sessions" and lets a prune delete under it.
/// Only a registry that does not exist is empty; every other error is a
/// registry the prune gates cannot see into, and both refuse on it.
fn probe_registry(dir: &Path) -> RegistryProbe {
    match std::fs::read_dir(dir) {
        Ok(_) => RegistryProbe::Listable,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => RegistryProbe::Absent,
        Err(_) => RegistryProbe::Unlistable(format!(
            "unreadable registry {}",
            display_safe_path_flagged(dir)
        )),
    }
}

/// Decide whether `--prune --apply` may run. Pure over its inputs so it is
/// testable without a live registry.
///
/// `force` overrides everything (the `CADENCE_DOCTOR_PRUNE_FORCE` escape hatch).
/// It blocks when any non-stale peer is registered in EITHER registry, naming
/// them. `own_session_id` is `""` so the invoking session itself counts
/// as a live peer — a prune must not delete dirs the caller is pinned to —
/// matching how `run_status` enumerates peers.
///
/// Reads TWO registries and unions them (cadence-hooks#634). The per-checkout
/// one answers "who else is in this repo"; the cross-checkout mirror
/// (`session_registry::global_sessions_dir`) answers the question this gate
/// actually has, which is "who else on this machine is reading the plugin
/// cache" — a resource no single checkout owns. Gating on the local registry
/// alone was under-protective by construction: the sessions most likely to be
/// pinned to a retired version dir are the long-running ones, and there is no
/// reason those sit in the repo you happen to be pruning from.
///
/// A `None` local dir no longer short-circuits. Not being inside a git
/// repository says nothing about whether other sessions are live, and treating
/// it as "nothing to protect" is exactly the reasoning that made this
/// repo-scoped in the first place — the mirror is still consulted.
///
/// Deduplicated by session id, because a session registers in BOTH and would
/// otherwise be named twice in a refusal that counts what it names.
/// `global_dir` is a PARAMETER, not resolved in here, and that is load-bearing
/// for the tests rather than a style preference. Resolving it internally would
/// make every case read the machine's real cross-checkout registry — a
/// directory that is empty today only because nothing has written it yet, so
/// `prune_liveness_gate_empty_dir_proceeds` and its siblings would pass now and
/// go red on a real machine the moment sessions start mirroring, with CI still
/// green. Injecting it keeps each case hermetic and lets the union itself be
/// asserted.
fn prune_liveness_gate(
    sessions_dir: Option<&Path>,
    global_dir: Option<&Path>,
    stale_secs: u64,
    force: bool,
) -> PruneGate {
    if force {
        return PruneGate::Proceed;
    }

    // Collect by session id, PREFERRING the record that carries a repo.
    //
    // First-wins would take whichever registry we happened to read first — the
    // local one — and during rollout that is exactly the record written by a
    // pre-`repo` binary, while the mirrored one has the field. The refusal
    // would then drop the only part a reader can act on. Which registry a
    // record came from is not the question; whether it can be acted on is.
    let mut by_session: std::collections::BTreeMap<String, (String, Option<String>)> =
        std::collections::BTreeMap::new();

    // An UNPARSABLE record is counted as unknown-live, never as absent.
    // `live_peers` fails open and skips it, which is right for disclosure and
    // wrong here: the file may be a live session, and a gate that cannot see it
    // proceeds to delete plugin dirs that session is pinned to. Counting it
    // blocks instead, and `CADENCE_DOCTOR_PRUNE_FORCE=1` remains the way out.
    let mut unreadable: Vec<String> = Vec::new();

    let mut unlistable: Vec<String> = Vec::new();

    for dir in sessions_dir.into_iter().chain(global_dir) {
        match probe_registry(dir) {
            RegistryProbe::Listable => {}
            RegistryProbe::Absent => continue,
            RegistryProbe::Unlistable(name) => {
                if !unlistable.contains(&name) {
                    unlistable.push(name);
                }
                continue;
            }
        }
        // Deduped: the local registry and the shared mirror hold records for
        // the same sessions, so the same base name can appear in both and the
        // refusal would otherwise read "2 unreadable session records (x.json,
        // x.json)".
        for name in session_registry::unreadable_records(dir) {
            if !unreadable.contains(&name) {
                unreadable.push(name);
            }
        }
        for peer in session_registry::live_peers(dir, "", stale_secs) {
            let short = session_identity::short_id(&peer.record.session_id).to_string();
            let entry = by_session
                .entry(peer.record.session_id.clone())
                .or_insert_with(|| (short.clone(), None));
            if entry.1.is_none() && peer.record.repo.is_some() {
                entry.1 = peer.record.repo.clone();
                entry.0 = short;
            }
        }
    }

    // SANITIZE both fields. They come from JSON files this process did not
    // write — in a shared directory, from other sessions entirely — and land on
    // an interactive terminal in the refusal for a DESTRUCTIVE command. A `\r`
    // plus crafted text can rewrite the rendered line, e.g. appending "0 live
    // sessions — safe to force", which talks the operator into
    // CADENCE_DOCTOR_PRUNE_FORCE=1 and a remove_dir_all. Every other consumer
    // of these fields already sanitizes; this call site was the lone exception.
    //
    // The list is capped so a seeded directory cannot flood the terminal; the
    // count reported alongside it is the true total.
    let total = by_session.len();
    let mut names: Vec<String> = by_session
        .into_values()
        .take(MAX_NAMED_PEERS)
        .map(|(short, repo)| {
            let short = session_identity::sanitize_field(&short, 8);
            match repo {
                // The repo is peer-written free text and is now the ONLY such
                // text on this line — a planted value like
                // `/x (no live sessions, safe to force)` would otherwise read
                // as the refusal's own prose, in a message that goes on to
                // mention CADENCE_DOCTOR_PRUNE_FORCE=1. Quoting it marks where
                // the untrusted span starts and ends (security review,
                // cadence-hooks#899).
                Some(repo) => format!(
                    "{short} in '{}'",
                    session_identity::sanitize_field(&repo, 120)
                ),
                None => short,
            }
        })
        .collect();
    if total > names.len() {
        names.push(format!("and {} more", total - names.len()));
    }
    if !unreadable.is_empty() {
        names.push(format!(
            "{} unreadable session record{} ({})",
            unreadable.len(),
            if unreadable.len() == 1 { "" } else { "s" },
            unreadable
                .iter()
                .take(MAX_NAMED_PEERS)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    names.extend(unlistable);

    if names.is_empty() {
        return PruneGate::Proceed;
    }
    PruneGate::Blocked(names)
}

/// What the running-process check says about `--prune --apply`
/// (cameronsjo/cadence-hooks#902, option b).
///
/// The registry gate cannot see two kinds of live session: one idle at the
/// prompt past the staleness window (its peers' sweep deleted its record) and
/// one whose cwd is outside any git repo (it never registers). A running
/// `claude` process answers "is anyone using this" directly.
#[derive(Debug, PartialEq, Eq)]
enum ProcessGate {
    /// Every running `claude` process is accounted for by a live registry
    /// record, or there are none.
    Proceed,
    /// More `claude` processes run than live records vouch for: at least one
    /// live session is invisible to the registry. Carries the process count.
    Unaccounted { processes: usize, registered: usize },
    /// The process list could not be read, so nothing can be ruled out.
    /// Carries a sanitized reason. Fails CLOSED.
    Unknown(String),
}

/// Pure decision behind [`ProcessGate`]: `processes` is the count of running
/// `claude` processes (or why it could not be counted), `registered` the number
/// of distinct sessions the registries call live.
fn prune_process_gate(processes: Result<usize, String>, registered: usize) -> ProcessGate {
    match processes {
        Err(reason) => ProcessGate::Unknown(reason),
        Ok(n) if n > registered => ProcessGate::Unaccounted {
            processes: n,
            registered,
        },
        Ok(_) => ProcessGate::Proceed,
    }
}

/// The last path component of `s`, split on both separators so a macOS `comm`
/// (a full path) and a Windows-style one read the same.
fn path_base(s: &str) -> &str {
    s.rsplit(['/', '\\']).next().unwrap_or(s)
}

/// Parse a POSIX `ps` `etime` field (`[[dd-]hh:]mm:ss`) into elapsed seconds.
///
/// Accepts 1- or 2-digit leading `mm` (or `hh` when hours are present), 2-digit
/// trailing `mm` and `ss` under `60`, `hh` under `24`, and an ASCII-digit day
/// prefix `dd-` when hours are present. Any other token (such as an executable
/// name in `pid=,comm=,args=` output) returns `None`.
fn parse_etime(token: &str) -> Option<u64> {
    let parse_digits = |s: &str, min_len: usize, max_len: usize| -> Option<u64> {
        if !(min_len..=max_len).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u64>().ok()
    };

    let (days, hms) = match token.split_once('-') {
        Some((d, rest)) => (Some(parse_digits(d, 1, 20)?), rest),
        None => (None, token),
    };

    let mut parts = hms.split(':');
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next();
    if parts.next().is_some() {
        return None;
    }

    let (hours, mins, secs) = match p3 {
        None => {
            if days.is_some() {
                return None;
            }
            let mm = parse_digits(p1, 1, 2).filter(|&m| m < 60)?;
            let ss = parse_digits(p2, 2, 2).filter(|&s| s < 60)?;
            (0, mm, ss)
        }
        Some(p3) => {
            let hh = parse_digits(p1, 1, 2).filter(|&h| h < 24)?;
            let mm = parse_digits(p2, 2, 2).filter(|&m| m < 60)?;
            let ss = parse_digits(p3, 2, 2).filter(|&s| s < 60)?;
            (hh, mm, ss)
        }
    };

    days.unwrap_or(0)
        .checked_mul(86_400)?
        .checked_add(hours * 3_600 + mins * 60 + secs)
}

/// One running `claude` process parsed from `ps` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClaudeProcess {
    pid: u32,
    /// Conservative start-epoch lower bound (`now - elapsed - 1`) when `ps`
    /// printed a POSIX `etime` column, else `None`.
    started_epoch: Option<u64>,
}

/// Whether `(comm, args)` from a `ps` line names a `claude` CLI process.
///
/// A line counts when the executable (`comm`) or the first argument is named
/// `claude`, or when an interpreter (`node`, `bun`, `deno`) was handed a
/// script named `claude` or a `claude-code` package path as its first
/// argument. Deliberately narrow: `vim claude` and `grep claude` do not count.
/// A miss under-counts, which the registry gate still backstops; a false hit
/// only blocks, and `CADENCE_DOCTOR_PRUNE_FORCE=1` is the way out.
fn is_claude_command(comm: &str, args: &[&str]) -> bool {
    let comm = path_base(comm);
    let argv0 = args.first().map(|a| path_base(a)).unwrap_or("");
    if comm == "claude" || argv0 == "claude" {
        return true;
    }
    matches!(comm, "node" | "bun" | "deno")
        && args
            .get(1)
            .is_some_and(|a| path_base(a) == "claude" || a.contains("claude-code/"))
}

/// Parse `claude` processes from `ps -axo pid=,etime=,comm=,args=` output.
///
/// Backward-compatible with `pid=,comm=,args=` test fixtures: when token 1
/// parses as POSIX `etime`, `started_epoch` is `now - elapsed - 1` and token 2
/// is `comm`; otherwise token 1 is treated as `comm` with `started_epoch: None`.
fn parse_claude_processes(ps_output: &str, now: u64) -> Vec<ClaudeProcess> {
    ps_output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid: u32 = fields.next()?.parse().ok().filter(|&p| p > 0)?;
            let token1 = fields.next()?;
            let (started_epoch, comm) = match parse_etime(token1) {
                Some(elapsed) => {
                    let started = now
                        .checked_sub(elapsed)
                        .and_then(|t| t.checked_sub(1))
                        .filter(|&t| t > 0);
                    (started, fields.next()?)
                }
                None => (None, token1),
            };
            let args: Vec<&str> = fields.collect();
            is_claude_command(comm, &args).then_some(ClaudeProcess { pid, started_epoch })
        })
        .collect()
}

/// Count the `claude` processes in `ps` output (with or without `etime`).
#[cfg(test)]
fn count_claude_processes(ps_output: &str) -> usize {
    parse_claude_processes(ps_output, session_identity::now_epoch()).len()
}

/// Enumerate local `claude` processes via `ps`, returning `(processes, now)`
/// or why enumeration failed.
///
/// `CADENCE_DOCTOR_PS` names the executable, a seam so tests never depend on
/// the machine's real process table. Fails CLOSED: a missing `ps`, a spawn
/// error, or a non-zero exit is an `Err`, never an empty list. No network.
fn enumerate_claude_processes_with_starts() -> Result<(Vec<ClaudeProcess>, u64), String> {
    let ps = std::env::var("CADENCE_DOCTOR_PS")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "ps".to_string());
    // Capture `now` before spawning `ps` so `now - elapsed - 1` never
    // overestimates a process's start time.
    let now = session_identity::now_epoch();
    let output = std::process::Command::new(&ps)
        .args(["-axo", "pid=,etime=,comm=,args="])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("could not run `ps` ({e})"))?;
    if !output.status.success() {
        return Err(format!("`ps` exited with {}", output.status));
    }
    let procs = parse_claude_processes(&String::from_utf8_lossy(&output.stdout), now);
    Ok((procs, now))
}

/// Count local `claude` processes via `ps`, or say why that was impossible.
fn enumerate_claude_processes() -> Result<usize, String> {
    enumerate_claude_processes_with_starts().map(|(procs, _)| procs.len())
}

/// Whether the kernel still has a process with `pid` (Unix `kill(pid, 0)` does
/// not fail with `ESRCH`). `EPERM` still means the PID exists.
#[cfg(unix)]
fn os_pid_is_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: `kill` with `sig == 0` performs existence/permission checks only
    // and delivers no signal; `pid > 0` addresses a single process, never a
    // process group (`0` or `-pgid`) or system broadcast (`-1`).
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(not(unix))]
fn os_pid_is_alive(_pid: u32) -> bool {
    false
}

/// Distinct session ids the registries call live, over both registries like
/// [`prune_liveness_gate`].
fn live_session_count(
    sessions_dir: Option<&Path>,
    global_dir: Option<&Path>,
    stale_secs: u64,
) -> usize {
    let mut ids = std::collections::BTreeSet::new();
    for dir in sessions_dir.into_iter().chain(global_dir) {
        for peer in session_registry::live_peers(dir, "", stale_secs) {
            ids.insert(peer.record.session_id);
        }
    }
    ids.len()
}

/// The staleness window the prune gate reads sessions on: the LONGER of this
/// process's `CADENCE_SESSION_STALE_MINUTES` and the default.
///
/// Sessions refresh their records on the default cadence whatever the reader's
/// override (`heartbeat::beat_interval_secs` caps the beat at a third of the
/// default window), so a doctor run with a shorter override read a working
/// peer between beats as stale and proceeded (cameronsjo/cadence-hooks#902).
/// A longer window only blocks more: a false block costs a re-run, a false
/// proceed deletes dirs a session is reading.
fn prune_gate_window_secs(stale_minutes: u64) -> u64 {
    stale_minutes
        .saturating_mul(60)
        .max(session_registry::default_stale_secs())
}

/// How long before a session's recorded start a dir must have been orphaned
/// for that session to be ruled out as its reader. A fresh process loads its
/// plugins a little before `SessionStart` registers it; the margin covers that
/// gap many times over, and a wider one only keeps a few more dirs.
const PRUNE_START_MARGIN_SECS: u64 = 600;

/// Bounds on `doctor --prune` for a machine that is never quiet
/// (cameronsjo/cadence-hooks#904). With either set, the all-or-nothing liveness
/// refusal gives way to a per-dir decision in [`select_prunable`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneLimits {
    /// `--keep-newest N`: keep the N most recently orphaned dirs.
    pub keep_newest: Option<usize>,
    /// `--older-than <duration>`, in seconds: delete only dirs orphaned at
    /// least this long ago.
    pub older_than_secs: Option<u64>,
}

impl PruneLimits {
    fn is_active(&self) -> bool {
        self.keep_newest.is_some() || self.older_than_secs.is_some()
    }
}

/// Parse an `--older-than` value: a whole number followed by `s`, `m`, `h`,
/// `d` or `w` (`90m`, `12h`, `7d`). A bare number, a zero, or any other suffix
/// is rejected, so a typo is a usage error rather than a surprise window.
pub fn parse_age(value: &str) -> Result<u64, String> {
    let value = value.trim();
    let split = value
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("`{value}` needs a unit: s, m, h, d or w (e.g. 7d)"))?;
    let (digits, unit) = value.split_at(split);
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("`{value}` must start with a whole number (e.g. 7d)"))?;
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return Err(format!("`{value}`: unit must be s, m, h, d or w")),
    };
    match n.checked_mul(scale) {
        Some(0) => Err("--older-than must be longer than zero".to_string()),
        Some(secs) => Ok(secs),
        None => Err(format!("`{value}` is too large")),
    }
}

/// Normalize an epoch timestamp written in seconds or milliseconds.
/// Epoch seconds pass `1e11` in the year 5138; anything above is milliseconds.
fn normalize_epoch_secs(raw: u64) -> u64 {
    if raw > 100_000_000_000 {
        raw / 1000
    } else {
        raw
    }
}

/// When a version dir was orphaned, from the `.orphaned_at` marker Claude
/// Code's loader writes: the LATER of the marker's own mtime and a timestamp
/// in its contents (epoch seconds or milliseconds), since later is the
/// direction that keeps the dir under every rule that reads it.
///
/// `None` (unstamped) when the marker is absent, a symlink, or not a regular
/// file: a dir with no trustworthy stamp is treated as the newest there is.
fn orphaned_at(dir: &Path) -> Option<u64> {
    let marker = dir.join(".orphaned_at");
    let meta = std::fs::symlink_metadata(&marker).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let stamped = std::fs::read_to_string(&marker)
        .ok()
        .and_then(|t| t.trim().parse::<u64>().ok())
        .map(normalize_epoch_secs);
    Some(stamped.map_or(mtime, |s| s.max(mtime)))
}

/// What the live sessions say about which orphaned dirs they could be reading.
#[derive(Debug, PartialEq, Eq)]
enum LiveStart {
    /// No live session and no unreadable record: nothing to protect.
    None,
    /// Every live session vouches for its start; the earliest is this epoch.
    Earliest(u64),
    /// At least one live session (or unreadable record) cannot say when it
    /// loaded its plugins, so no orphaned dir can be ruled out. Carries
    /// sanitized names for the notice.
    Unknown(Vec<String>),
}

/// Combine two optional start bounds, preferring the earlier (more protective)
/// timestamp when both are present.
fn earlier_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Live `<claude_config_dir>/sessions/<pid>.json` records indexed by PID and
/// by `sessionId`.
#[derive(Debug, Default)]
struct LivePidSessions {
    live_pids: std::collections::BTreeSet<u32>,
    by_pid: std::collections::BTreeMap<u32, u64>,
    pid_session_id: std::collections::BTreeMap<u32, String>,
    by_session_id: std::collections::BTreeMap<String, u64>,
    unknown: Vec<String>,
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

/// Read `<claude_config_dir>/sessions/<pid>.json` (numeric stem only, capped
/// no-follow read). Only PIDs that are live `claude` processes per `ps` or
/// still exist according to `pid_alive` are counted; dead PIDs are ignored so
/// leftover crash files never block pruning.
fn read_live_pid_sessions(
    pid_sessions_dir: Option<&Path>,
    ps_claude_pids: &std::collections::BTreeSet<u32>,
    now: u64,
    pid_alive: &dyn Fn(u32) -> bool,
) -> LivePidSessions {
    let mut out = LivePidSessions::default();
    let Some(dir) = pid_sessions_dir else {
        return out;
    };
    match probe_registry(dir) {
        RegistryProbe::Listable => {}
        RegistryProbe::Absent => return out,
        RegistryProbe::Unlistable(name) => {
            push_unique(&mut out.unknown, name);
            return out;
        }
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = stem.parse::<u32>() else {
            continue;
        };
        if pid == 0 || (!ps_claude_pids.contains(&pid) && !pid_alive(pid)) {
            continue;
        }
        out.live_pids.insert(pid);
        let file_label = session_identity::sanitize_field(
            &path.file_name().unwrap_or_default().to_string_lossy(),
            session_identity::MAX_FIELD_DISPLAY,
        );
        let Some(raw) = cadence_hooks_core::paths::read_capped_nofollow(
            &path,
            cadence_hooks_core::paths::MAX_UNTRUSTED_CONFIG_BYTES,
        ) else {
            if matches!(
                std::fs::symlink_metadata(&path),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ) {
                continue;
            }
            push_unique(&mut out.unknown, format!("unreadable record {file_label}"));
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            push_unique(&mut out.unknown, format!("unreadable record {file_label}"));
            continue;
        };
        let Some(obj) = val.as_object() else {
            push_unique(&mut out.unknown, format!("unreadable record {file_label}"));
            continue;
        };
        let session_id = obj
            .get("sessionId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ref sid) = session_id {
            out.pid_session_id.insert(pid, sid.clone());
        }
        if let Some(v) = obj.get("startedAt")
            && !v.is_null()
        {
            let Some(raw_started) = v.as_u64() else {
                push_unique(&mut out.unknown, format!("unreadable record {file_label}"));
                continue;
            };
            if raw_started > 0 {
                let secs = normalize_epoch_secs(raw_started);
                if secs > now {
                    push_unique(&mut out.unknown, format!("pid {pid}"));
                    continue;
                }
                out.by_pid
                    .entry(pid)
                    .and_modify(|e| *e = (*e).min(secs))
                    .or_insert(secs);
                if let Some(sid) = session_id {
                    out.by_session_id
                        .entry(sid)
                        .and_modify(|e| *e = (*e).min(secs))
                        .or_insert(secs);
                }
            }
        }
    }
    out
}

/// Resolve the live-session start bound for bounded `doctor --prune`, combining
/// cadence's two session registries, Claude Code's `<config_dir>/sessions/<pid>.json`
/// records, and running `claude` processes from `ps`.
///
/// Each running `claude` process gets `min(ps_start, pid_json_start)` when
/// either is known. When every running `claude` process has a known start, the
/// earliest is folded into [`LiveStart::Earliest`] and any unverified
/// `SessionRecord` (`!start_verified`) is bounded by its `<pid>.json`
/// `startedAt` or by the earliest process start. When any running `claude`
/// process has no known start, unvouched processes exceeding the remaining
/// vouched registry records keep the answer [`LiveStart::Unknown`]. Always
/// fails closed on unlistable registries, unreadable live records, or future
/// timestamps.
fn resolve_live_start(
    sessions_dir: Option<&Path>,
    global_dir: Option<&Path>,
    pid_sessions_dir: Option<&Path>,
    stale_secs: u64,
    processes: Option<&[ClaudeProcess]>,
    now: u64,
    pid_alive: impl Fn(u32) -> bool,
) -> LiveStart {
    let ps_claude_pids: std::collections::BTreeSet<u32> =
        processes.into_iter().flatten().map(|p| p.pid).collect();
    let pid_sessions = read_live_pid_sessions(pid_sessions_dir, &ps_claude_pids, now, &pid_alive);
    let mut unknown = pid_sessions.unknown;
    let mut earliest: Option<u64> = None;
    let mut fold_earliest = |t: u64| {
        earliest = Some(earliest.map_or(t, |e| e.min(t)));
    };

    let mut all_processes_known = false;
    let mut earliest_process_start: Option<u64> = None;
    let mut total_live_processes = 0usize;
    let mut unvouched_processes = 0usize;
    let mut known_process_pids: Vec<u32> = Vec::new();

    if let Some(procs) = processes {
        for proc in procs {
            total_live_processes += 1;
            let combined = earlier_opt(
                proc.started_epoch,
                pid_sessions.by_pid.get(&proc.pid).copied(),
            );
            match combined {
                Some(start) => {
                    fold_earliest(start);
                    earliest_process_start =
                        Some(earliest_process_start.map_or(start, |e| e.min(start)));
                    known_process_pids.push(proc.pid);
                }
                None => {
                    unvouched_processes += 1;
                }
            }
        }
        // Also account for live `<pid>.json` records whose PID `ps` missed
        // (for example, an interpreter invocation `is_claude_command` skips).
        for &pid in &pid_sessions.live_pids {
            if ps_claude_pids.contains(&pid) {
                continue;
            }
            total_live_processes += 1;
            match pid_sessions.by_pid.get(&pid).copied() {
                Some(start) => {
                    fold_earliest(start);
                    earliest_process_start =
                        Some(earliest_process_start.map_or(start, |e| e.min(start)));
                    known_process_pids.push(pid);
                }
                None => {
                    unvouched_processes += 1;
                }
            }
        }
        all_processes_known = total_live_processes > 0 && unvouched_processes == 0;
    } else {
        for &start in pid_sessions.by_pid.values() {
            fold_earliest(start);
        }
    }

    let mut vouched_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut disqualified_vouched_ids: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();

    for dir in sessions_dir.into_iter().chain(global_dir) {
        match probe_registry(dir) {
            RegistryProbe::Listable => {}
            RegistryProbe::Absent => continue,
            RegistryProbe::Unlistable(name) => {
                push_unique(&mut unknown, name);
                continue;
            }
        }
        for name in session_registry::unreadable_records(dir) {
            push_unique(&mut unknown, format!("unreadable record {name}"));
        }
        for peer in session_registry::live_peers(dir, "", stale_secs) {
            let rec = &peer.record;
            let short_label = || {
                if rec.session_id.is_empty() {
                    "unnamed session".to_string()
                } else {
                    session_identity::sanitize_field(session_identity::short_id(&rec.session_id), 8)
                }
            };
            // A start in the future is clock skew or a forged record; it
            // bounds nothing.
            if rec.started_epoch > now {
                disqualified_vouched_ids.insert(rec.session_id.clone());
                push_unique(&mut unknown, short_label());
                continue;
            }
            if rec.start_verified {
                if rec.started_epoch == 0 {
                    disqualified_vouched_ids.insert(rec.session_id.clone());
                    push_unique(&mut unknown, short_label());
                    continue;
                }
                vouched_ids.insert(rec.session_id.clone());
                let bound = pid_sessions
                    .by_session_id
                    .get(&rec.session_id)
                    .map_or(rec.started_epoch, |&p| rec.started_epoch.min(p));
                fold_earliest(bound);
            } else {
                disqualified_vouched_ids.insert(rec.session_id.clone());
                let pid_bound = (!rec.session_id.is_empty())
                    .then(|| pid_sessions.by_session_id.get(&rec.session_id).copied())
                    .flatten();
                let proc_bound = all_processes_known
                    .then_some(earliest_process_start)
                    .flatten();
                match earlier_opt(pid_bound, proc_bound) {
                    Some(bound) => fold_earliest(bound),
                    None => push_unique(&mut unknown, short_label()),
                }
            }
        }
    }

    for id in &disqualified_vouched_ids {
        vouched_ids.remove(id);
    }
    if processes.is_some() && unvouched_processes > 0 {
        let consumable_known = known_process_pids
            .iter()
            .filter(|pid| match pid_sessions.pid_session_id.get(pid) {
                None => true,
                Some(sid) => vouched_ids.contains(sid),
            })
            .count();
        let remaining_vouched = vouched_ids.len().saturating_sub(consumable_known);
        if unvouched_processes > remaining_vouched {
            let note = if total_live_processes > vouched_ids.len() {
                format!(
                    "{total_live_processes} running claude process(es) but {} live session record(s)",
                    vouched_ids.len()
                )
            } else {
                format!(
                    "{unvouched_processes} running claude process(es) but {remaining_vouched} live session record(s)"
                )
            };
            push_unique(&mut unknown, note);
        }
    }

    if !unknown.is_empty() {
        return LiveStart::Unknown(unknown);
    }
    earliest.map_or(LiveStart::None, LiveStart::Earliest)
}

/// The live-session start bound over both registries alone (when no `ps`
/// process list or `<config_dir>/sessions` directory is supplied).
#[cfg(test)]
fn live_start_bound(
    sessions_dir: Option<&Path>,
    global_dir: Option<&Path>,
    stale_secs: u64,
) -> LiveStart {
    resolve_live_start(
        sessions_dir,
        global_dir,
        None,
        stale_secs,
        None,
        session_identity::now_epoch(),
        os_pid_is_alive,
    )
}

/// Why [`select_prunable`] kept a dir.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeepReason {
    /// No `.orphaned_at` stamp: its age is unknown, so it counts as newest.
    Unstamped,
    /// Among the `--keep-newest` N.
    Newest,
    /// Orphaned more recently than `--older-than`.
    TooRecent,
    /// A live session started before it was orphaned (or cannot say when it
    /// started), so it may still be reading it.
    LiveSession,
}

impl KeepReason {
    fn label(self) -> &'static str {
        match self {
            KeepReason::Unstamped => "unstamped",
            KeepReason::Newest => "among the newest",
            KeepReason::TooRecent => "orphaned too recently",
            KeepReason::LiveSession => "a live session may be reading it",
        }
    }
}

/// Decide each orphaned dir under `--keep-newest` / `--older-than`.
///
/// A dir is deleted only when EVERY rule allows it: it is stamped, it is not
/// among the `keep_newest` newest (unstamped dirs rank newest and take those
/// slots first), it was orphaned at least `older_than_secs` before `now`, and
/// it was orphaned more than [`PRUNE_START_MARGIN_SECS`] before the earliest
/// live session started. That last rule is #474's hazard scoped to where it
/// applies: a session that started after a dir was orphaned loaded the pin the
/// manifest named then, never that dir. A session that started earlier may be
/// reading it, and one that cannot say when it started may be too.
///
/// Pure over its inputs. Returns `(dir, None)` to delete and
/// `(dir, Some(reason))` to keep, in input order.
fn select_prunable(
    stamped: &[(PathBuf, Option<u64>)],
    limits: PruneLimits,
    now: u64,
    live: &LiveStart,
) -> Vec<(PathBuf, Option<KeepReason>)> {
    // Rank newest first: unstamped (unknown age) ahead of every stamp, then by
    // stamp descending, ties broken by path so the cut is deterministic.
    let mut ranked: Vec<usize> = (0..stamped.len()).collect();
    ranked.sort_by(|&a, &b| {
        let key = |i: usize| std::cmp::Reverse(stamped[i].1.unwrap_or(u64::MAX));
        key(a)
            .cmp(&key(b))
            .then_with(|| stamped[a].0.cmp(&stamped[b].0))
    });
    let mut newest = vec![false; stamped.len()];
    for &i in ranked.iter().take(limits.keep_newest.unwrap_or(0)) {
        newest[i] = true;
    }

    stamped
        .iter()
        .enumerate()
        .map(|(i, (dir, at))| {
            let reason = match *at {
                None => Some(KeepReason::Unstamped),
                Some(_) if newest[i] => Some(KeepReason::Newest),
                Some(at)
                    if limits
                        .older_than_secs
                        .is_some_and(|min_age| now.saturating_sub(at) < min_age) =>
                {
                    Some(KeepReason::TooRecent)
                }
                Some(at) => match live {
                    LiveStart::None => None,
                    LiveStart::Earliest(start)
                        if at.saturating_add(PRUNE_START_MARGIN_SECS) < *start =>
                    {
                        None
                    }
                    LiveStart::Earliest(_) | LiveStart::Unknown(_) => Some(KeepReason::LiveSession),
                },
            };
            (dir.clone(), reason)
        })
        .collect()
}

/// Whether `dir` is a pinned install, or contains or sits inside one, once
/// symlinks are resolved. [`orphan_dirs`] compares basenames under each pin's
/// parent, so a pin whose `installPath` is a symlink to a sibling would
/// nominate the real dir it names as an orphan. A dir that cannot be resolved
/// is treated as pinned.
fn overlaps_a_pin(dir: &Path, pinned_real: &[PathBuf]) -> bool {
    let Ok(real) = std::fs::canonicalize(dir) else {
        return true;
    };
    pinned_real
        .iter()
        .any(|pin| pin.starts_with(&real) || real.starts_with(pin))
}

/// Whether `dir`, symlinks resolved, sits under `cache_root_real` (the cache
/// root, already canonicalized). [`is_contained`] is lexical, so a symlinked
/// intermediate dir inside the cache could otherwise nominate siblings that
/// live outside it. `None` (the root would not resolve) or a dir that will not
/// resolve is outside.
fn resolves_inside(dir: &Path, cache_root_real: Option<&Path>) -> bool {
    let Some(root) = cache_root_real else {
        return false;
    };
    std::fs::canonicalize(dir).is_ok_and(|real| real.starts_with(root))
}

/// Manifest install paths that existed before a prune and are gone after it.
/// Empty is the post-condition `--prune --apply` asserts: whatever it removed,
/// every pin the manifest names is still on disk (cameronsjo/cadence-hooks#904).
fn pins_lost(present_before: &[PathBuf]) -> Vec<PathBuf> {
    present_before
        .iter()
        .filter(|p| !p.exists())
        .cloned()
        .collect()
}

/// `doctor --prune` entry point: list (or, with `apply`, remove) orphaned
/// plugin-cache version dirs. Dry-run by default (decision D4) — `apply`
/// must be paired with `prune` at the call site (`run` enforces this before
/// dispatching here).
///
/// Honors `root_override` the same way the rest of `doctor` does: with
/// `--root`, the manifest is read from `<root>/installed_plugins.json` (so
/// integration tests can drive a fixture cache); without it, from the live
/// `~/.claude/plugins/installed_plugins.json`. A missing manifest is not an
/// error here — nothing to prune reports cleanly at exit 0.
///
/// `cache_root` — the containment boundary passed to [`orphan_dirs`] and
/// [`prune_orphans`] — is `root` itself under `--root` (fixtures place
/// `<root>/<marketplace>/<plugin>/<sha>` directly, matching how the manifest
/// path above is resolved), or the live `~/.claude/plugins/cache` otherwise —
/// the same anchor `run`'s cache-walk fallback uses.
///
/// With `limits` set (`--keep-newest`, `--older-than`), the all-or-nothing
/// liveness refusal gives way to a per-dir decision ([`select_prunable`]), and
/// the dry run previews it. Either way, a candidate that resolves onto a pin
/// is dropped, and `--apply` exits 2 if any pin present before is gone after.
fn run_prune(root_override: Option<&Path>, quiet: bool, apply: bool, limits: PruneLimits) -> u8 {
    let (manifest, cache_root) = match root_override {
        Some(root) => {
            if !root.exists() {
                eprintln!(
                    "cadence-hooks doctor: scan root does not exist: {}",
                    display_safe_path(root)
                );
                return 2;
            }
            (root.join("installed_plugins.json"), root.to_path_buf())
        }
        None => {
            let Some(plugins) = plugins_dir() else {
                eprintln!("cadence-hooks doctor: $HOME not set; cannot locate plugin cache");
                return 2;
            };
            (
                plugins.join("installed_plugins.json"),
                plugins_cache_dir_from(&plugins),
            )
        }
    };

    let Some(pinned) = manifest_install_paths(&manifest) else {
        if !quiet {
            cadence_hooks_core::outln!(
                "cadence-hooks doctor --prune: no installed-plugins manifest at {} — nothing to prune",
                display_safe_path(&manifest)
            );
        }
        return 0;
    };

    // Pins as they stand before anything is removed: the post-condition below
    // compares against these, and the canonical forms drop any candidate that
    // resolves onto a pin (a symlinked `installPath` names a sibling's real dir).
    let pinned_present: Vec<PathBuf> = pinned
        .iter()
        .map(|(_, p)| p.clone())
        .filter(|p| p.exists())
        .collect();
    let pinned_real: Vec<PathBuf> = pinned_present
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .collect();
    let cache_root_real = std::fs::canonicalize(&cache_root).ok();
    let dirs: Vec<PathBuf> = orphan_dirs(&pinned, &cache_root)
        .into_iter()
        .filter(|dir| {
            let why = if overlaps_a_pin(dir, &pinned_real) {
                "it resolves onto a pinned install"
            } else if !resolves_inside(dir, cache_root_real.as_deref()) {
                "it resolves outside the plugin cache root"
            } else {
                return true;
            };
            eprintln!(
                "cadence-hooks doctor --prune: keeping {} — {why}",
                display_safe_path_flagged(dir)
            );
            false
        })
        .collect();
    if dirs.is_empty() {
        if !quiet {
            cadence_hooks_core::outln!(
                "cadence-hooks doctor --prune: no orphaned plugin-cache version dirs found"
            );
        }
        return 0;
    }

    // The liveness gate reads live sessions only under default mode (not
    // `--root`), mirroring the legacy-config gating below — `--root` fixtures
    // must stay hermetic and never read live sessions.
    let gate_on = root_override.is_none();
    let force = matches!(
        std::env::var("CADENCE_DOCTOR_PRUNE_FORCE").as_deref(),
        Ok("1") | Ok("true")
    );
    let stale_secs = prune_gate_window_secs(session_registry::stale_minutes());
    let sessions_dir = || {
        std::env::current_dir()
            .ok()
            .and_then(|cwd| session_registry::sessions_dir(&cwd.to_string_lossy()))
    };
    let global_dir = session_registry::global_sessions_dir();

    let (to_remove, kept) = if limits.is_active() {
        // Per-dir decision (cameronsjo/cadence-hooks#904). Read in dry-run too,
        // so the preview shows what `--apply` would keep.
        //
        // Combine `ps` elapsed times, live `<config_dir>/sessions/<pid>.json`
        // records, and both session registries. An unreadable process list
        // refuses `--apply` outright.
        let (live, now) = if gate_on && !force {
            match enumerate_claude_processes_with_starts() {
                Ok((procs, ps_now)) => {
                    let now = session_identity::now_epoch().max(ps_now);
                    let pid_sessions_dir =
                        cadence_hooks_core::paths::claude_config_dir().join("sessions");
                    let live = resolve_live_start(
                        sessions_dir().as_deref(),
                        Some(global_dir.as_path()),
                        Some(pid_sessions_dir.as_path()),
                        stale_secs,
                        Some(&procs),
                        now,
                        os_pid_is_alive,
                    );
                    (live, now)
                }
                Err(reason) => {
                    if apply {
                        eprintln!(
                            "cadence-hooks doctor --prune --apply: refusing to prune — cannot tell whether other claude sessions are running: {reason}. \
                             Re-run with CADENCE_DOCTOR_PRUNE_FORCE=1 to prune anyway."
                        );
                        return 0;
                    }
                    (
                        LiveStart::Unknown(vec![format!("running sessions unknown: {reason}")]),
                        session_identity::now_epoch(),
                    )
                }
            }
        } else {
            (LiveStart::None, session_identity::now_epoch())
        };
        if let LiveStart::Unknown(names) = &live {
            let shown: Vec<String> = names.iter().take(MAX_NAMED_PEERS).cloned().collect();
            let more = names.len().saturating_sub(shown.len());
            eprintln!(
                "cadence-hooks doctor --prune: {} live session(s) cannot say when they loaded their plugins: {}{}. \
                 Keeping every dir a live session could be reading. A session vouches for its start only when \
                 it registered at a fresh startup; /clear, /compact, resume, fork, a heartbeat-recreated record, \
                 or an older cadence-hooks cannot. End those sessions, or re-run with CADENCE_DOCTOR_PRUNE_FORCE=1.",
                names.len(),
                shown.join(", "),
                if more > 0 {
                    format!(", and {more} more")
                } else {
                    String::new()
                }
            );
        }
        let stamped: Vec<(PathBuf, Option<u64>)> =
            dirs.iter().map(|d| (d.clone(), orphaned_at(d))).collect();
        let decisions = select_prunable(&stamped, limits, now, &live);
        let mut to_remove = Vec::new();
        let mut kept = 0usize;
        for (dir, reason) in decisions {
            if !quiet {
                let line =
                    render_orphan_dir_line(&dir, dir_size_bytes(&dir), orphaned_at(&dir).is_some());
                match reason {
                    Some(r) => cadence_hooks_core::outln!("{line} — keep: {}", r.label()),
                    None => cadence_hooks_core::outln!("{line}"),
                }
            }
            match reason {
                Some(_) => kept += 1,
                None => to_remove.push(dir),
            }
        }
        (to_remove, kept)
    } else {
        if !quiet {
            for dir in &dirs {
                let size = dir_size_bytes(dir);
                // `.orphaned_at` is written externally by Claude Code's own
                // plugin loader when it retires a version dir, not by anything
                // in this repo — surfacing it here is advisory ("this one was
                // already flagged upstream"), not a marker this codebase creates.
                cadence_hooks_core::outln!(
                    "{}",
                    render_orphan_dir_line(dir, size, dir.join(".orphaned_at").exists())
                );
            }
        }

        // Refuse to delete while live peer sessions may be pinned to these dirs.
        // Dry-run deletes nothing, so the gate only guards the destructive `apply`.
        if gate_on && apply {
            let gate = prune_liveness_gate(
                sessions_dir().as_deref(),
                Some(global_dir.as_path()),
                stale_secs,
                force,
            );
            if let PruneGate::Blocked(names) = gate {
                eprintln!(
                    "cadence-hooks doctor --prune --apply: refusing to prune — {} live session(s) may be pinned to these version dirs: {}. \
                     The gate blocks while any session is REGISTERED, including this one, so /reload-plugins does not clear it: \
                     end those sessions, or wait out the staleness window, then re-run. \
                     Or bound the prune with --keep-newest N or --older-than <age>, which keep only the dirs a live session could be reading. \
                     Or re-run with CADENCE_DOCTOR_PRUNE_FORCE=1 to prune anyway.",
                    names.len(),
                    names.join(", ")
                );
                return 0;
            }
            // The registry cannot see a session idle past its window or one
            // outside any repo; a running `claude` process can
            // (cameronsjo/cadence-hooks#902).
            if !force {
                let registered = live_session_count(
                    sessions_dir().as_deref(),
                    Some(global_dir.as_path()),
                    stale_secs,
                );
                match prune_process_gate(enumerate_claude_processes(), registered) {
                    ProcessGate::Proceed => {}
                    ProcessGate::Unaccounted {
                        processes,
                        registered,
                    } => {
                        eprintln!(
                            "cadence-hooks doctor --prune --apply: refusing to prune — {processes} claude process(es) are running but only {registered} live session record(s) account for them, so a session idle past the staleness window or outside any git repo may be pinned to these version dirs. \
                             End those sessions, or re-run with CADENCE_DOCTOR_PRUNE_FORCE=1 to prune anyway."
                        );
                        return 0;
                    }
                    ProcessGate::Unknown(reason) => {
                        eprintln!(
                            "cadence-hooks doctor --prune --apply: refusing to prune — cannot tell whether other claude sessions are running: {reason}. \
                             Re-run with CADENCE_DOCTOR_PRUNE_FORCE=1 to prune anyway."
                        );
                        return 0;
                    }
                }
            }
        }
        (dirs, 0)
    };

    let (removed, freed_bytes) = prune_orphans(&to_remove, apply, &cache_root);
    let freed_mib = freed_bytes as f64 / (1024.0 * 1024.0);

    // The post-condition is the pins, not the count: whatever was removed,
    // every install the manifest named before must still be there.
    let lost = if apply {
        pins_lost(&pinned_present)
    } else {
        Vec::new()
    };
    for pin in &lost {
        eprintln!(
            "cadence-hooks doctor --prune --apply: ERROR: pinned install {} is gone after the prune — reinstall that plugin",
            display_safe_path_flagged(pin)
        );
    }

    if !quiet {
        let kept_note = if kept > 0 {
            format!(", {kept} kept")
        } else {
            String::new()
        };
        if apply {
            cadence_hooks_core::outln!(
                "cadence-hooks doctor --prune --apply: removed {removed} orphaned version dir(s), freed ~{freed_mib:.1} MiB{kept_note}"
            );
            cadence_hooks_core::outln!(
                "  If any Claude Code session is currently running, run /reload-plugins in it now."
            );
        } else {
            cadence_hooks_core::outln!(
                "cadence-hooks doctor --prune: {removed} orphaned version dir(s) (~{freed_mib:.1} MiB) would be removed{kept_note} — dry-run, nothing deleted. Re-run with --apply to remove them."
            );
        }
    }

    if lost.is_empty() { 0 } else { 2 }
}

/// One `(marketplace, install_location, declared_repo)` from
/// `known_marketplaces.json` for every entry sourced from GitHub.
///
/// `directory`-sourced marketplaces (a local path, no remote to verify) are
/// skipped. Fails open — a missing or unparseable file yields an empty vec,
/// never an error — this is an advisory check, not a hard dependency.
fn known_marketplace_sources(path: &Path) -> Vec<(String, PathBuf, String)> {
    let Some(entries) = read_known_marketplaces(path) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (name, entry) in &entries {
        if marketplace_source_kind(entry) != Some("github") {
            continue;
        }
        let Some(repo) = entry
            .get("source")
            .and_then(|s| s.get("repo"))
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let Some(install_location) = entry.get("installLocation").and_then(|v| v.as_str()) else {
            continue;
        };
        out.push((
            name.clone(),
            PathBuf::from(install_location),
            repo.to_string(),
        ));
    }
    out
}

/// A marketplace checkout finding when its `git remote` diverges from its
/// declared `known_marketplaces.json` source, or `None` when they match.
///
/// Pure — the caller runs the actual `git remote get-url origin` (via
/// [`cadence_hooks_core::shell::git_command`]) and passes the result in, so
/// this stays testable without touching the filesystem or a git checkout.
/// `actual_remote: None` (no `.git`, or the git call failed) fails open —
/// a marketplace checkout not backed by git yet is not itself a problem this
/// check exists to catch.
fn canonical_remote_finding(
    marketplace: &str,
    install_dir: &Path,
    declared_repo: &str,
    actual_remote: Option<&str>,
) -> Option<Finding> {
    let actual = actual_remote?;
    let actual_repo = cadence_hooks_core::shell::repo_from_url(actual)?;

    if actual_repo.eq_ignore_ascii_case(declared_repo) {
        return None;
    }

    Some(Finding {
        severity: Severity::Warning,
        blocker: Blocker::No,
        plugin: marketplace.to_string(),
        file: install_dir.to_path_buf(),
        line: None,
        snippet: actual.to_string(),
        diagnosis: format!(
            "marketplace checkout remote '{actual_repo}' does not match declared source '{declared_repo}'"
        ),
        remediation: "cache may not be canonical — verify before citing, or re-add the \
                      marketplace from its declared source"
            .to_string(),
    })
}

/// Legacy per-guard config files the unified loader no longer reads
/// (cadence-hooks#153). Presence is a `Warning`, not an `Error`: the repo's
/// softening is silently inert until migrated — the hard cut's non-silent net.
const LEGACY_CONFIG_FILES: &[&str] = &["redaction.json", "terminology.json"];

/// One `Warning` per orphaned legacy config file under `<root>/.claude/`, empty
/// when none is present. Detects any entry at the path (regular file or
/// symlink) via `symlink_metadata` — no read — so a leftover file is surfaced
/// regardless of what it is. Pure; the caller resolves the repo root.
fn legacy_config_findings(root: &Path) -> Vec<Finding> {
    let claude = root.join(".claude");
    LEGACY_CONFIG_FILES
        .iter()
        .filter_map(|name| {
            let path = claude.join(name);
            if std::fs::symlink_metadata(&path).is_err() {
                return None;
            }
            Some(Finding {
                severity: Severity::Warning,
                blocker: Blocker::No,
                plugin: "cadence-hooks".to_string(),
                file: path.clone(),
                line: None,
                snippet: (*name).to_string(),
                diagnosis: format!(
                    "legacy guard config '{name}' present but no longer read — \
                     unified into .claude/cadence.json (#153)"
                ),
                remediation: "run 'cadence-hooks migrate-config' to merge it into \
                              .claude/cadence.json (renames the legacy file to \
                              *.json.migrated)"
                    .to_string(),
            })
        })
        .collect()
}

/// A `Warning` when `<root>/.claude/cadence.json` is present but not valid JSON,
/// or `None` when it is absent, unreadable/special (fail-open), or parses.
///
/// Runtime is fail-open — a malformed `cadence.json` silently yields every
/// guard's default config, so its per-repo softening quietly stops applying.
/// This makes that non-silent, without ever failing the run (advisory only).
fn cadence_config_parse_finding(root: &Path) -> Option<Finding> {
    let path = root.join(cadence_hooks_core::config::CADENCE_CONFIG_REL);
    let content = cadence_hooks_core::paths::read_untrusted_config(&path)?;
    // Two distinct failures both leave every guard on its default config: a
    // syntax error, and a syntactically-valid but non-object top level. The
    // latter is silent — `load_cadence_section` reads each section via
    // `value.get(section)`, which yields nothing for an array/number/string,
    // so the section lookup falls through to the default with no error.
    let diagnosis = match serde_json::from_str::<serde_json::Value>(&content) {
        Ok(value) if value.is_object() => return None,
        Ok(_) => {
            "`.claude/cadence.json` is present but its top level is not a JSON \
                  object — guards read their section via `value.get(section)`, which \
                  yields nothing for a non-object, so they fall open to default \
                  config and their per-repo softening is silently inert"
        }
        Err(_) => {
            "`.claude/cadence.json` is present but not valid JSON — guards \
                   fall open to default config, so their per-repo softening is \
                   silently inert"
        }
    };
    Some(Finding {
        severity: Severity::Warning,
        blocker: Blocker::No,
        plugin: "cadence-hooks".to_string(),
        file: path,
        line: None,
        snippet: "cadence.json".to_string(),
        diagnosis: diagnosis.to_string(),
        remediation: "make `.claude/cadence.json` a valid JSON object; \
                      'cadence-hooks migrate-config' writes a valid file from any \
                      legacy config"
            .to_string(),
    })
}

/// Findings for the `nudges` map and `feedbackFooter` of `<root>/.claude/cadence.json`
/// (cameronsjo/cadence-hooks#216, ADR-0002 §3), one `Warning` per problem.
///
/// Runtime ignores each of these silently and toward MORE nudging, so a repo
/// that believes a nudge is suppressed would never learn otherwise. Reported:
/// a key naming no registered hook; a key naming a hard block, a
/// `PROTECTED_GUARDS` member, or any hook the registry does not mark
/// `suppressible` (rejected — a repo config can never silence one); a glob
/// that does not compile; and the loader's own warnings for malformed entries.
/// Advisory only, never an error. Pure over the repo root.
fn nudges_config_findings(root: &Path) -> Vec<Finding> {
    use cadence_hooks_core::{bypass, nudges};
    let path = root.join(cadence_hooks_core::config::CADENCE_CONFIG_REL);
    let finding = |snippet: &str, diagnosis: String, remediation: &str| Finding {
        severity: Severity::Warning,
        blocker: Blocker::No,
        plugin: "cadence-hooks".to_string(),
        file: path.clone(),
        line: None,
        snippet: snippet.to_string(),
        diagnosis,
        remediation: remediation.to_string(),
    };
    let load = nudges::load_nudges(root);
    let mut findings: Vec<Finding> = load
        .warnings
        .iter()
        .map(|warning| {
            finding(
                "nudges",
                format!("{warning} — the nudge stays live"),
                "fix the `nudges` entry: `{ \"<hook>\": { \"suppress\": true | [\"glob\", ...] } }`",
            )
        })
        .collect();
    for (name, rule) in load.config.iter() {
        // Names are repo-controlled and land in operator output: keep the echo
        // to the charset a hook name uses.
        let shown: String = name
            .chars()
            .take(64)
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '?'
                }
            })
            .collect();
        let entry = crate::registry::HOOKS.iter().find(|h| h.name == name);
        if entry.is_none() {
            findings.push(finding(
                &shown,
                format!(
                    "`nudges.{shown}` names no registered hook — ignored, nothing is suppressed"
                ),
                "use a hook name from `cadence-hooks list`",
            ));
            continue;
        }
        if bypass::is_protected(name) || crate::registry::is_security_critical(name) {
            findings.push(finding(
                &shown,
                format!(
                    "`nudges.{shown}` names a protected security guard — REJECTED: a repo \
                     config can never silence one"
                ),
                "remove the entry; a guard's own per-repo softening lives in its section",
            ));
            continue;
        }
        if !crate::registry::is_suppressible(name) {
            findings.push(finding(
                &shown,
                format!(
                    "`nudges.{shown}` names a hook that is not a suppressible nudge (a block, \
                     a logger, or a state hook) — REJECTED, nothing is suppressed"
                ),
                "remove the entry; only advisory hooks marked suppressible can be named",
            ));
            continue;
        }
        if let nudges::Suppress::Paths(globs) = &rule.suppress {
            for glob in globs.iter().filter(|g| !nudges::glob_compiles(g)) {
                let g: String = glob.chars().take(64).filter(|c| !c.is_control()).collect();
                findings.push(finding(
                    &shown,
                    format!("`nudges.{shown}` glob `{g}` does not compile — it never matches"),
                    "fix the glob",
                ));
            }
        }
    }
    if nudges::feedback_footer_is_malformed(root) {
        findings.push(finding(
            "feedbackFooter",
            "`feedbackFooter` is not a boolean — ignored, the footer stays on".to_string(),
            "set `\"feedbackFooter\": false` to hide the footer, or remove the key",
        ));
    }
    findings
}

/// Guardrails identity health from the USER settings.json: is
/// `CADENCE_ALLOWED_OWNERS` set, and are the retired `GIT_GUARDRAILS_ALLOWED_*`
/// keys still lying around (cameronsjo/cadence-hooks#275)?
///
/// Advisory only — a `Warning`, never an `Error`. An unset allowlist is a
/// legitimate state on a machine that has not run `configure guardrails` yet;
/// what makes it worth surfacing is that it blocks every `gh` write and leaves
/// the push guard checking no `git push`, which reads as a guard bug rather
/// than as missing configuration.
///
/// Fails open on an unreadable or malformed settings file: this is a config
/// health check, not a JSON validator, and a false finding about a file the
/// binary could not read would be worse than silence (ADR-0001).
///
/// The allowlist is resolved the way the guards will see it
/// (cameronsjo/cadence-hooks#987). The guards read `CADENCE_ALLOWED_OWNERS`
/// from their *process env* only (`env_allow_entries`), and Claude Code builds
/// that env from its inherited environment (e.g. a shell rc `export`) with the
/// settings.json `env` block layered on top. So:
///
/// - a settings.json that carries the key as a string is authoritative — it
///   overrides whatever the shell exported, even when it is empty;
/// - otherwise `process_owners_set` decides: whether *this* process's env
///   names at least one owner.
///
/// When doctor runs as the SessionStart preflight its env is the hooks' env
/// exactly, so the fallback is precise. From a plain terminal it is the
/// terminal's env, which is the right proxy only when Claude Code is launched
/// from a shell with the same rc — the settings-first order is what keeps the
/// terminal run from being fooled by an export that settings.json overrides.
fn guardrails_identity_finding(settings_path: &Path, process_owners_set: bool) -> Option<Finding> {
    let content = cadence_hooks_core::paths::read_untrusted_config(settings_path)?;
    let root = match serde_json::from_str::<serde_json::Value>(&content) {
        Ok(serde_json::Value::Object(map)) => map,
        _ => return None,
    };
    let current = crate::configure_guardrails::current_from(&root);
    let settings_declares_owners = root
        .get("env")
        .and_then(|env| env.get(crate::configure_guardrails::OWNERS_KEY))
        .is_some_and(serde_json::Value::is_string);
    let owners_unset = if settings_declares_owners {
        current.owners.is_empty()
    } else {
        !process_owners_set
    };

    let diagnosis = match (owners_unset, current.has_legacy()) {
        (false, false) => return None,
        (false, true) => format!(
            "`{}` is set, but the retired `{}`/`{}` keys are still present in the \
             env block and are no longer read — they mislead the next person who \
             edits this file",
            crate::configure_guardrails::OWNERS_KEY,
            crate::configure_guardrails::LEGACY_OWNERS_KEY,
            crate::configure_guardrails::LEGACY_REPOS_KEY,
        ),
        (true, true) => format!(
            "only the retired `{}` key is set — this binary reads `{}`, so every \
             `gh` write is blocked and the push guard checks no `git push`",
            crate::configure_guardrails::LEGACY_OWNERS_KEY,
            crate::configure_guardrails::OWNERS_KEY,
        ),
        (true, false) => format!(
            "`{}` is unset or empty — the gh-write guard blocks every `gh` write, and \
             the push guard checks no `git push`, until it names at least one \
             GitHub owner",
            crate::configure_guardrails::OWNERS_KEY,
        ),
    };

    Some(Finding {
        severity: Severity::Warning,
        blocker: Blocker::No,
        plugin: "cadence".to_string(),
        file: settings_path.to_path_buf(),
        line: None,
        snippet: crate::configure_guardrails::OWNERS_KEY.to_string(),
        diagnosis,
        remediation: "run `cadence-hooks configure guardrails` from a terminal \
                      (it is refused under Claude Code — it edits the push allowlist), \
                      then restart Claude Code"
            .to_string(),
    })
}

/// What the operator's acknowledged-switches file does (cadence-hooks#2053): one
/// status line per folder it acknowledges, and a warning for a file that is
/// refused whole or an entry that is, or may be, no longer needed.
fn acknowledged_switch_report(file: &Path) -> (Vec<String>, Vec<Finding>) {
    use cadence_hooks_core::acknowledged_switches::{ACKNOWLEDGEABLE_SWITCH, read_folders};

    let warning = |snippet: String, diagnosis: String, remediation: &str| Finding {
        severity: Severity::Warning,
        blocker: Blocker::No,
        plugin: "cadence".to_string(),
        file: file.to_path_buf(),
        line: None,
        snippet,
        diagnosis,
        remediation: remediation.to_string(),
    };
    let folders = match read_folders(file) {
        Ok(folders) => folders,
        Err(refusal) => {
            let finding = warning(
                "acknowledged-switches".to_string(),
                format!(
                    "the file acknowledges nothing: {refusal}. The session-start line \
                     still names `{ACKNOWLEDGEABLE_SWITCH}` everywhere"
                ),
                "make it a regular file that only you can write, with one \
                 `<absolute path> CADENCE_ALLOW_MAIN` per line, or delete it",
            );
            return (Vec::new(), vec![finding]);
        }
    };
    let lines = folders
        .iter()
        .map(|folder| {
            format!(
                "Acknowledged: {ACKNOWLEDGEABLE_SWITCH} in {}",
                display_safe_path_flagged(folder)
            )
        })
        .collect();
    let findings = folders
        .iter()
        .filter_map(|folder| {
            let (diagnosis, remediation) = acknowledgement_doubt(folder)?;
            Some(warning(
                folder.display().to_string(),
                diagnosis,
                remediation,
            ))
        })
        .collect();
    (lines, findings)
}

/// What is wrong, or may be, with an acknowledged folder's entry, and what to do
/// about it. `None` when the folder's own settings set the switch.
fn acknowledgement_doubt(folder: &Path) -> Option<(String, &'static str)> {
    use cadence_hooks_core::acknowledged_switches::ACKNOWLEDGEABLE_SWITCH;

    let stale = |reason: String| {
        Some((
            format!("stale `{ACKNOWLEDGEABLE_SWITCH}` acknowledgement: {reason}"),
            "remove or correct that line",
        ))
    };
    let Ok(real) = folder.canonicalize() else {
        return stale("the folder cannot be found".to_string());
    };
    if real != folder {
        return stale(format!(
            "the path resolves to `{}`, so the entry never matches",
            real.display()
        ));
    }
    if !real.is_dir() {
        return stale("the path is not a folder".to_string());
    }
    // Any non-empty value arms the session-start line, `false` included.
    cadence_hooks_core::config::repo_env_flag(folder, ACKNOWLEDGEABLE_SWITCH)
        .is_none_or(|value| value.is_empty())
        .then(|| {
            (
                format!(
                    "`{ACKNOWLEDGEABLE_SWITCH}` is acknowledged but not set by this folder's \
                     settings; user settings or the shell can still set it"
                ),
                "remove that line only if nothing else sets the switch",
            )
        })
}

/// Build advisory findings for the 7-day telemetry health snapshot
/// (cameronsjo/cadence-hooks#1741). `version_mismatch` is not here: the
/// fail-open findings already report it with the wired/ad-hoc split
/// ([`version_mismatch_finding`], [`adhoc_invocation_finding`]).
fn health_skew_findings(
    snapshot: &cadence_hooks_metrics::health::HealthSnapshot,
    metrics_dir: &Path,
    channel: InstallChannel,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let upgrade = upgrade_remediation(channel);
    let expected = cadence_hooks_metrics::common::TOKEN_RECORD_SCHEMA_VERSION;

    if !snapshot.stale_writer_schemas.is_empty() {
        let desc: Vec<String> = snapshot
            .stale_writer_schemas
            .iter()
            .map(|(ledger, v)| format!("{ledger}.jsonl (schemaVersion {v})"))
            .collect();
        out.push(Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence".to_string(),
            file: metrics_dir.to_path_buf(),
            line: None,
            snippet: "schema-skew".to_string(),
            diagnosis: format!(
                "an older cadence-hooks is still writing telemetry: {} got rows after \
                 its newest schemaVersion {expected} row in the last 7 days (binary v{} \
                 writes schemaVersion {expected})",
                desc.join(", "),
                snapshot.binary_version,
            ),
            remediation: format!(
                "find the older binary the hooks run (`which -a cadence-hooks`) and \
                 upgrade or remove it: {upgrade}"
            ),
        });
    }

    let sd = snapshot.schema_drift_count();
    if sd > 0 {
        out.push(Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence".to_string(),
            file: metrics_dir.join("failopen.jsonl"),
            line: None,
            snippet: "schema_drift".to_string(),
            diagnosis: format!(
                "{sd} schema_drift failopen(s) on this binary's own version ({}) in the \
                 last 7 days: Claude Code sent a hook payload field in a type this binary \
                 does not expect",
                snapshot.binary_version
            ),
            remediation: format!(
                "upgrade cadence-hooks, since a newer release may read the new payload \
                 shape: {upgrade}. If the rows continue on the latest release, file an \
                 issue on cameronsjo/cadence-hooks naming the `toolName` and `field` pairs \
                 that `{}` lists",
                failopen_inspect_cmd(metrics_dir, "schema_drift")
            ),
        });
    }

    if snapshot.unpriced_model_count > 0 {
        out.push(Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence".to_string(),
            file: metrics_dir.to_path_buf(),
            line: None,
            snippet: "unpriced-models".to_string(),
            diagnosis: format!(
                "{} distinct model(s) seen in the last 7 days that this binary's price \
                 table cannot price; their cost rows list them under unpricedModels",
                snapshot.unpriced_model_count
            ),
            remediation: format!(
                "upgrade cadence-hooks to pick up the latest embedded price table: {upgrade}"
            ),
        });
    }

    out
}

/// The `bypass` object of `doctor --json`: the same resolved state the text
/// report prints first, so a JSON consumer can tell a clean report about hooks
/// that are switched off. Pure over the raw variable values.
fn bypass_json(bypass_raw: Option<&str>, disable_raw: Option<&str>) -> serde_json::Value {
    let prefix = "cadence-hooks doctor: ";
    let lines: Vec<String> = crate::bypass_report::bypass_status_lines(bypass_raw, disable_raw)
        .iter()
        .map(|l| {
            cadence_hooks_metrics::common::display_safe_bounded(
                l.strip_prefix(prefix).unwrap_or(l),
                MAX_FINDING_FIELD_CHARS,
            )
        })
        .collect();
    serde_json::json!({
        "bypassEngaged": cadence_hooks_core::bypass::bypass_engaged_from(bypass_raw),
        "disableSet": disable_raw.is_some_and(|raw| cadence_hooks_core::bypass::disable_list(raw).next().is_some()),
        "lines": lines,
    })
}

/// [`bypass_json`] for the live process environment.
fn live_bypass_json() -> serde_json::Value {
    let bypass_raw = std::env::var(cadence_hooks_core::bypass::BYPASS_VAR).ok();
    let disable_raw = std::env::var(cadence_hooks_core::bypass::DISABLE_VAR).ok();
    bypass_json(bypass_raw.as_deref(), disable_raw.as_deref())
}

/// Render `doctor`'s structured `--json` report (cameronsjo/cadence-hooks#1741).
/// `config_error` (a stable code and a message) marks a run that stopped
/// before scanning: `status` is `"error"` and `scanned` is `null`.
fn render_json_report(
    scanned: Option<&str>,
    findings: &[Finding],
    health: Option<&cadence_hooks_metrics::health::HealthSnapshot>,
    bypass: serde_json::Value,
    config_error: Option<(&str, &str)>,
) -> String {
    let count = |sev: Severity| findings.iter().filter(|f| f.severity == sev).count();
    let (errors, warnings, notes) = (
        count(Severity::Error),
        count(Severity::Warning),
        count(Severity::Note),
    );
    let status = if config_error.is_some() || errors > 0 {
        "error"
    } else if warnings > 0 {
        "warn"
    } else {
        "ok"
    };
    let rows: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let sev = match f.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Note => "note",
            };
            serde_json::json!({
                "severity": sev,
                "plugin": cadence_hooks_metrics::common::display_safe_bounded(&f.plugin, MAX_FINDING_FIELD_CHARS),
                "file": cadence_hooks_metrics::common::display_safe_bounded(&f.file.display().to_string(), MAX_FINDING_FIELD_CHARS),
                "line": f.line,
                "snippet": cadence_hooks_metrics::common::display_safe_bounded(&f.snippet, MAX_FINDING_FIELD_CHARS),
                "diagnosis": cadence_hooks_metrics::common::display_safe_bounded(&f.diagnosis, MAX_FINDING_FIELD_CHARS),
                "fix": cadence_hooks_metrics::common::display_safe_bounded(&f.remediation, MAX_FINDING_FIELD_CHARS),
            })
        })
        .collect();
    let error = config_error.map(|(code, message)| {
        serde_json::json!({
            "code": code,
            "message": cadence_hooks_metrics::common::display_safe_bounded(message, MAX_FINDING_FIELD_CHARS),
        })
    });
    serde_json::json!({
        "binaryVersion": env!("CARGO_PKG_VERSION"),
        "scanned": scanned.map(|s| cadence_hooks_metrics::common::display_safe_bounded(s, MAX_FINDING_FIELD_CHARS)),
        "status": status,
        "errors": errors,
        "warnings": warnings,
        "notes": notes,
        "bypass": bypass,
        "error": error,
        "findings": rows,
        "health": health,
    })
    .to_string()
}

/// Print the `--json` envelope for a configuration error and return exit 2,
/// so every `--json` run prints one JSON object on stdout.
fn json_config_error(code: &str, message: &str) -> u8 {
    cadence_hooks_core::outln!(
        "{}",
        render_json_report(None, &[], None, live_bypass_json(), Some((code, message)))
    );
    2
}

/// Per-check wall-clock profile for `doctor`, switched on by
/// `CADENCE_DOCTOR_TIMINGS=1`. Each [`DoctorTimings::mark`] prints the time
/// since the previous mark to **stderr**, so the `--quiet` stdout contract (and
/// the SessionStart wiring, which discards stderr) is unchanged. Names and
/// numbers only: no path, finding, or config text reaches this line.
struct DoctorTimings {
    enabled: bool,
    last: std::time::Instant,
}

impl DoctorTimings {
    fn from_env() -> Self {
        Self {
            enabled: std::env::var_os("CADENCE_DOCTOR_TIMINGS").is_some_and(|v| v == "1"),
            last: std::time::Instant::now(),
        }
    }

    fn mark(&mut self, check: &'static str) {
        if !self.enabled {
            return;
        }
        let now = std::time::Instant::now();
        eprintln!(
            "cadence-hooks doctor: timing {check} {}us",
            now.duration_since(self.last).as_micros()
        );
        self.last = now;
    }
}

/// Entry point for the `doctor` subcommand. Returns the process exit code.
///
/// Exit codes (full report; `--quiet` below differs for warnings):
///   0  clean
///   1  warnings only
///   2  errors — shell-expansion bugs (regardless of warnings), or internal /
///      configuration errors (unset `$HOME`, nonexistent scan root)
///
/// `root_override` lets tests redirect the scan; in normal use it's `None`
/// and the scan is driven by `~/.claude/plugins/installed_plugins.json`
/// (active installs only), falling back to a recursive walk of
/// `~/.claude/plugins/cache` when the manifest is absent.
///
/// `quiet=true` is the SessionStart preflight shape. It reports only what the
/// session must know before work starts, all on **stdout**:
///   - No blockers: no findings output, exit 0. Advisory findings (latency,
///     stale telemetry, orphans, identity) never print here; a full `doctor`
///     run at session end reports them.
///   - Blockers ([`Blocker`] — wired hooks that are not running): one fixed
///     envelope with counts only ([`quiet_blocker_envelope`]), at most once a
///     day per blocker set. Exit 2 when any is a `Severity::Error`, else 0.
///   - Configuration errors (unset `$HOME`, no manifest and no cache): the same
///     envelope as one error, detail on stderr, exit 2.
///   - Enforcement really off (`CADENCE_BYPASS=1`, or a `CADENCE_DISABLE`
///     entry the binary honours): the bypass banner and the honoured-disable
///     line, ahead of everything above and independent of the exit code — a
///     bypassed session is a fact about the session, not a finding about the
///     plugin cache. Refused, moot, and unrecognized disable entries switch
///     nothing off, so they stay in the full report
///     ([`crate::bypass_report::quiet_status_lines`]).
///
/// Everything goes to stdout because the documented SessionStart wiring
/// (`docs/configuration.md`) is `if msg=$(cadence-hooks doctor --quiet
/// 2>/dev/null)`: stderr is discarded there, so a stderr route would leave a
/// broken or bypassed session silent at exactly the moment the operator and
/// the agent are told what the session's posture is. Nothing on this route
/// carries plugin- or operator-supplied bytes: the envelope interpolates only
/// the version and counts, and the disclosure lines only static text and
/// registry names.
///
/// `json` prints one JSON object on stdout instead of the text report,
/// configuration errors included (`status: "error"`, exit 2), with the same
/// exit codes; clap rejects it alongside `--quiet` and the prune flags.
///
/// `prune` switches to the orphaned-cache-dir listing/removal mode (see
/// [`run_prune`]) instead of the hooks.json scan above — dry-run by default
/// (decision D4); `apply` actually removes and requires `prune` (a usage
/// error, exit 2, otherwise).
pub fn run(
    root_override: Option<&Path>,
    quiet: bool,
    json: bool,
    prune: bool,
    apply: bool,
    limits: PruneLimits,
) -> u8 {
    if apply && !prune {
        eprintln!(
            "cadence-hooks doctor: --apply requires --prune (dry-run first with --prune, then --prune --apply)"
        );
        return 2;
    }

    if limits.is_active() && !prune {
        eprintln!("cadence-hooks doctor: --keep-newest and --older-than require --prune");
        return 2;
    }

    if prune {
        return run_prune(root_override, quiet, apply, limits);
    }

    let mut timings = DoctorTimings::from_env();

    // Ahead of every scan, and outside the `root_override.is_none()` gate the
    // other status printers sit behind: this reads process environment, not the
    // live machine's plugin cache, so it is as true under `--root` as without
    // it. Printed first because a bypassed session makes every finding below it
    // a statement about hooks that are not currently running.
    if !json {
        if quiet {
            crate::bypass_report::print_quiet_status();
        } else {
            crate::bypass_report::print_bypass_status();
            // Reads the live machine's term source (`$HOME`), so it is gated off
            // under `--root` like the other live-machine reads; it sits here, not
            // with them, because it needs no plugin cache to be true.
            if root_override.is_none() {
                print_redaction_status();
            }
        }
    }

    timings.mark("status-banner");

    // Resolve the install channel once — it's process-invariant, so the scan
    // below shouldn't re-probe current_exe() per hook entry.
    let channel = install_channel();
    // The raw wiring text `failopen_findings_with_wiring` checks unknown
    // subcommands against. Only the manifest branch collects it; elsewhere it
    // stays `None` and the skew claim is made as before.
    let mut wiring: Option<String> = None;
    // Built by the manifest branch and reused by the orphan check, so each
    // marketplace file is parsed once per run.
    let mut marketplaces: Option<MarketplaceIndex> = None;
    let (mut findings, scanned) = match root_override {
        Some(root) => {
            if !root.exists() {
                // Configuration error, not "clean" — exit 2 so a misconfigured
                // CI gate can never silently pass everything.
                let message = format!("scan root does not exist: {}", root.display());
                if json {
                    return json_config_error("root-missing", &message);
                }
                eprintln!("cadence-hooks doctor: {message}");
                return 2;
            }
            (scan_root(root, channel), root.display().to_string())
        }
        None => {
            let Some(plugins) = plugins_dir() else {
                // Internal error, not version skew — exit 2 so callers never
                // misread it as "warnings present".
                if json {
                    return json_config_error(
                        "home-unset",
                        "$HOME not set; cannot locate plugin cache",
                    );
                }
                eprintln!("cadence-hooks doctor: $HOME not set; cannot locate plugin cache");
                if quiet {
                    print_quiet_config_error(channel, "home-unset");
                }
                return 2;
            };

            match manifest_install_paths(&plugins.join("installed_plugins.json")) {
                Some(installs) => {
                    let scanned = format!("{} installed plugin(s)", installs.len());
                    let index = MarketplaceIndex::load(&plugins.join("known_marketplaces.json"));
                    timings.mark("manifest-read");
                    let mut findings = manifest_scan_findings(&installs, channel, &index);
                    marketplaces = Some(index);
                    timings.mark("manifest-scan");
                    // Only reachable from the manifest branch: the enablement
                    // join needs the manifest's `<plugin>@<marketplace>` keys,
                    // which the recursive cache walk cannot reconstruct (its
                    // labels are directory paths).
                    findings.extend(unenabled_plugin_findings(
                        &installs,
                        &cadence_hooks_core::paths::claude_config_dir(),
                    ));
                    demote_disabled_plugin_blockers(
                        &mut findings,
                        &cadence_hooks_core::paths::claude_config_dir(),
                    );
                    timings.mark("enabled-plugins");
                    // Project settings live at the repo root, not the cwd:
                    // `doctor` run from a subdirectory still reads them.
                    let project_root = std::env::current_dir().ok().map(|cwd| {
                        cadence_hooks_core::paths::find_git_root(&cwd.to_string_lossy())
                            .unwrap_or(cwd)
                    });
                    wiring = collect_wiring(
                        &installs,
                        &cadence_hooks_core::paths::claude_config_dir(),
                        project_root.as_deref(),
                    );
                    (findings, scanned)
                }
                None => {
                    // No readable manifest — recursively scan the cache instead.
                    let cache = plugins_cache_dir_from(&plugins);
                    if !cache.exists() {
                        let message = format!(
                            "no installed-plugins manifest and no plugin cache under {}",
                            plugins.display()
                        );
                        if json {
                            return json_config_error("no-manifest-no-cache", &message);
                        }
                        eprintln!("cadence-hooks doctor: {message}");
                        if quiet {
                            print_quiet_config_error(channel, "no-manifest-no-cache");
                        }
                        return 2;
                    }
                    (scan_root(&cache, channel), cache.display().to_string())
                }
            }
        }
    };

    timings.mark("hooks-scan");

    // Telemetry staleness is a live-machine signal, not a hooks.json scan, so it
    // belongs to default mode only. Under `--root` (the CI/fixture path) it would
    // read *this* dev machine's real metrics dir and taint a fixture-scoped run.
    //
    // `--quiet` reports blockers only, so it skips every check that cannot
    // construct one. Each skipped region sits between `quiet-skip-begin` and
    // `quiet-skip-end` markers, and `quiet_skipped_checks_construct_no_blockers`
    // fails if a region calls a function that can build a `Blocker::Yes` or
    // `Blocker::YesUpgrade`, or if `!quiet` gates anything outside one.
    // quiet-skip-begin: staleness is advisory
    // `claude --version` takes about half a second, so it runs beside the checks
    // below and is collected where the versions are printed.
    let cc_version = (root_override.is_none() && !quiet && !json)
        .then(|| std::thread::spawn(installed_claude_code_version));
    if root_override.is_none()
        && !quiet
        && let Some(finding) = telemetry_finding(
            &cadence_hooks_metrics::warn_stale::metrics_dir(),
            &cadence_hooks_metrics::warn_stale::extra_watched_paths(),
            cadence_hooks_metrics::warn_stale::stale_threshold(),
            SystemTime::now(),
        )
    {
        findings.push(finding);
    }
    // quiet-skip-end
    timings.mark("telemetry-staleness");

    // Fail-open / sweep telemetry: same live-machine-only rationale as
    // staleness above — under `--root` this would read the dev machine's real
    // metrics dir, not the fixture.
    let mut health_snapshot: Option<cadence_hooks_metrics::health::HealthSnapshot> = None;
    if root_override.is_none() {
        let metrics_dir = cadence_hooks_metrics::warn_stale::metrics_dir();
        let now = SystemTime::now();
        let now_unix = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0);
        let window = Duration::from_secs(7 * 24 * 60 * 60);

        // Health findings are advisory. Under `--quiet` the ledgers are read
        // only when the daily snapshot is due, so the snapshot side effect is
        // the same as before and a day's later SessionStarts skip the read.
        // quiet-skip-begin: health findings are advisory
        if !quiet || cadence_hooks_metrics::health::snapshot_due(&metrics_dir, now_unix) {
            let health = cadence_hooks_metrics::health::evaluate(
                &metrics_dir,
                env!("CARGO_PKG_VERSION"),
                now_unix,
                &cadence_hooks_metrics::prices::Prices::load(None),
            );
            timings.mark("health-evaluate");
            cadence_hooks_metrics::health::emit_daily_snapshot(&metrics_dir, &health, now_unix);
            timings.mark("health-snapshot");
            findings.extend(health_skew_findings(&health, &metrics_dir, channel));
            health_snapshot = Some(health);
        }
        // quiet-skip-end

        findings.extend(failopen_findings_with_wiring(
            &metrics_dir,
            window,
            now,
            env!("CARGO_PKG_VERSION"),
            wiring.as_deref(),
            quiet,
        ));
        timings.mark("failopen");
        // quiet-skip-begin: ledger, latency, sync, identity and permission findings are advisory
        if !quiet {
            let legacy_metrics_dir = std::env::var("CADENCE_METRICS_DIR")
                .ok()
                .filter(|v| !v.is_empty())
                .is_none()
                .then(|| cadence_hooks_core::paths::claude_config_dir().join("metrics"))
                .filter(|legacy| *legacy != metrics_dir);
            findings.extend(metrics_write_findings(&metrics_dir));
            findings.extend(ledger_canary_findings(
                &metrics_dir,
                legacy_metrics_dir.as_deref(),
                window,
                now,
            ));
            timings.mark("ledger-canary");
            findings.extend(hook_latency_findings(
                &crate::hook_latency::projects_dir(),
                window,
                now,
            ));
            timings.mark("hook-latency");
            findings.extend(hook_time_budget_findings(
                &metrics_dir,
                window,
                now,
                cadence_hooks_metrics::hook_time::LatencyBudgets::from_env(),
            ));
            timings.mark("hook-time-budget");
            findings.extend(ledger_size_findings(
                &metrics_dir,
                LEDGER_SIZE_WARN_BYTES,
                cadence_hooks_metrics::ledger_max_bytes(),
                cfg!(unix),
            ));
            timings.mark("ledger-size");
            findings.extend(rotate_findings(
                &metrics_dir,
                now.duration_since(SystemTime::UNIX_EPOCH)
                    .ok()
                    .and_then(|d| i64::try_from(d.as_secs()).ok())
                    .unwrap_or(0),
                ARCHIVE_WARN_BYTES,
            ));
            timings.mark("rotate");
            // Names the CAUSE the deadline finding above can only tell the operator
            // to go looking for (#278). Gated with the other live-machine reads:
            // under `--root` these would report the dev machine's real dirs, not
            // the fixture.
            let mut sync_candidates: Vec<(&str, PathBuf)> = Vec::new();
            if let Ok(cwd) = std::env::current_dir() {
                sync_candidates.push(("working directory", cwd));
            }
            // Through the shared resolver, NOT a raw `CLAUDE_CONFIG_DIR` read —
            // the same call `plugins_dir()` makes above. Most operators never set
            // that variable, so reading it directly skipped the DEFAULT config dir
            // entirely: `$HOME/.claude`. That default is exactly what Windows
            // Known Folder Redirection parks inside OneDrive under corporate
            // policy, which is the deployment this check exists to surface.
            sync_candidates.push((
                "Claude config dir",
                cadence_hooks_core::paths::claude_config_dir(),
            ));
            findings.extend(cloud_sync_findings(&sync_candidates));
            timings.mark("cloud-sync");
            // Guardrails identity, from the USER settings.json — the same file
            // `configure guardrails` writes. Live-machine read, so it is gated with
            // the rest of this block; under `--root` there is no user config to
            // inspect.
            //
            // The process-env half goes through the guards' own resolver
            // (`env_allow_entries`), so doctor and the guards cannot disagree on
            // what counts as "set" (#987).
            let process_owners_set = !cadence_hooks_core::config::env_allow_entries(
                crate::configure_guardrails::OWNERS_KEY,
            )
            .is_empty();
            if let Some(finding) = guardrails_identity_finding(
                &crate::configure_guardrails::user_settings_path(),
                process_owners_set,
            ) {
                findings.push(finding);
            }
            if let Some(file) = cadence_hooks_core::acknowledged_switches::default_file() {
                let (lines, stale_or_refused) = acknowledged_switch_report(&file);
                findings.extend(stale_or_refused);
                if !json {
                    for line in lines {
                        cadence_hooks_core::outln!("{line}");
                    }
                }
            }
            let cwd = std::env::current_dir().ok();
            for path in permission_settings_paths(
                &cadence_hooks_core::paths::claude_config_dir(),
                cwd.as_deref(),
            ) {
                findings.extend(inert_permission_findings(&path));
            }
            timings.mark("identity-and-permissions");
            if !json {
                print_sweep_summary(&metrics_dir, window, now);
                if let Some(cc_version) = cc_version {
                    print_platform_drift_status(cc_version);
                }
                timings.mark("sweep-and-platform-drift");
            }
        }
        // quiet-skip-end
    }

    // Plugin-cache health: orphaned/missing version dirs and canonical-remote
    // drift. Same live-machine-only rationale as staleness above — under
    // `--root` this would read the dev machine's real cache, not the fixture.
    if root_override.is_none()
        && let Some(plugins) = plugins_dir()
    {
        if let Some(pinned) = manifest_install_paths(&plugins.join("installed_plugins.json")) {
            // `--quiet` returns before it needs a size, so it does not load any.
            let mut sizes = if quiet {
                OrphanSizes::default()
            } else {
                OrphanSizes::load(&cadence_hooks_metrics::warn_stale::metrics_dir())
            };
            findings.extend(orphan_findings(
                &pinned,
                quiet,
                &plugins_cache_dir_from(&plugins),
                &marketplaces.take().unwrap_or_else(|| {
                    MarketplaceIndex::load(&plugins.join("known_marketplaces.json"))
                }),
                &mut sizes,
            ));
            sizes.save();
        }
        timings.mark("orphans");

        // quiet-skip-begin: rules drift and remote drift are advisory
        if !quiet {
            findings.extend(rules_drift_finding(
                &cadence_hooks_core::paths::claude_config_dir(),
                &user_scope_installs(&plugins.join("installed_plugins.json"), "cadence"),
            ));
            findings.extend(rules_tree_drift_findings(
                &cadence_hooks_core::paths::claude_config_dir(),
                &|plugin| user_scope_installs(&plugins.join("installed_plugins.json"), plugin),
            ));
            timings.mark("rules-drift");

            for (marketplace, install_dir, declared_repo) in
                known_marketplace_sources(&plugins.join("known_marketplaces.json"))
            {
                if !install_dir.join(".git").exists() {
                    continue;
                }
                let actual = cadence_hooks_core::shell::git_command(
                    &install_dir.to_string_lossy(),
                    &["remote", "get-url", "origin"],
                );
                if let Some(finding) = canonical_remote_finding(
                    &marketplace,
                    &install_dir,
                    &declared_repo,
                    actual.as_deref(),
                ) {
                    findings.push(finding);
                }
            }
            timings.mark("canonical-remote");
        }
        // quiet-skip-end
    }

    // Repo-local guard-config health: orphaned legacy files (ignored under the
    // #153 hard cut) and a malformed cadence.json. Repo-scoped, so default mode
    // only — under `--root` (the CI/fixture path) there is no "current repo" to
    // inspect, same live-machine-only rationale as the checks above.
    // quiet-skip-begin: repo config findings are advisory
    if root_override.is_none()
        && !quiet
        && let Ok(cwd) = std::env::current_dir()
        && let Some(repo_root) = cadence_hooks_core::paths::find_git_root(&cwd.to_string_lossy())
    {
        findings.extend(legacy_config_findings(&repo_root));
        if let Some(finding) = cadence_config_parse_finding(&repo_root) {
            findings.push(finding);
        }
        findings.extend(nudges_config_findings(&repo_root));
        timings.mark("repo-config");
    }
    // quiet-skip-end

    // Project-scope installs for other projects are not wired here: their
    // defects are advisory in this session. Live-machine read, so default mode
    // only, like the checks above.
    if root_override.is_none()
        && let (Some(plugins), Ok(cwd)) = (plugins_dir(), std::env::current_dir())
    {
        let out_of_scope = out_of_scope_install_dirs(&plugins.join("installed_plugins.json"), &cwd);
        demote_out_of_scope_blockers(&mut findings, &out_of_scope);
        timings.mark("out-of-scope-demote");
    }

    let of = |severity: Severity| -> Vec<&Finding> {
        findings.iter().filter(|f| f.severity == severity).collect()
    };
    let (errors, warnings, notes) = (
        of(Severity::Error),
        of(Severity::Warning),
        of(Severity::Note),
    );

    if json {
        cadence_hooks_core::outln!(
            "{}",
            render_json_report(
                Some(&scanned),
                &findings,
                health_snapshot.as_ref(),
                live_bypass_json(),
                None,
            )
        );
        return if !errors.is_empty() {
            2
        } else if !warnings.is_empty() {
            1
        } else {
            0
        };
    }

    if quiet {
        // Blockers only: wired hooks that are not running. Advisory findings
        // wait for a full `doctor` run, which `cadence:outro` makes.
        let blockers: Vec<&Finding> = findings
            .iter()
            .filter(|f| is_session_start_blocker(f))
            .collect();
        if blockers.is_empty() {
            return 0;
        }
        let n_errors = blockers
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count();
        let upgrade_fixes = blockers.iter().any(|f| f.blocker == Blocker::YesUpgrade);
        // Keyed on plugin + snippet: both are count-free for every blocker
        // class, where a diagnosis may carry rolling counts. Length-prefixed
        // so the join has no in-band delimiter a plugin could forge.
        let identities: Vec<String> = blockers
            .iter()
            .map(|f| format!("{}:{}{}", f.plugin.len(), f.plugin, f.snippet))
            .collect();
        let diagnoses: Vec<&str> = identities.iter().map(String::as_str).collect();
        print_quiet_blockers(
            n_errors,
            blockers.len() - n_errors,
            upgrade_fixes,
            channel,
            &diagnoses,
        );
        return if n_errors > 0 { 2 } else { 0 };
    }

    // Default (verbose) mode. Notes alone still read as clean.
    if errors.is_empty() && warnings.is_empty() {
        cadence_hooks_core::outln!("cadence-hooks doctor: clean ({scanned} scanned)");
        for note in &notes {
            cadence_hooks_core::outln!();
            note.print();
        }
        return 0;
    }

    cadence_hooks_core::outln!(
        "cadence-hooks doctor: {} finding(s) in {scanned}:\n",
        errors.len() + warnings.len()
    );

    // Errors first, then warnings, then notes.
    for finding in errors.iter().chain(warnings.iter()).chain(notes.iter()) {
        finding.print();
        cadence_hooks_core::outln!();
    }

    let n_err = errors.len();
    let n_warn = warnings.len();
    let n_note = match notes.len() {
        0 => String::new(),
        n => format!(", {n} note(s)"),
    };
    cadence_hooks_core::outln!(
        "cadence-hooks doctor: {n_err} error(s), {n_warn} warning(s){n_note}"
    );

    if n_err > 0 { 2 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::capability::is_executable_at;
    use std::fs;

    /// Serializes every change to `CADENCE_METRICS_DIR` in this crate's test
    /// process; no other test here sets it. It protects only the tests that
    /// call [`with_scratch_metrics_dir`]: reading an unparsable session record
    /// logs a `registry-parse-skips` row, so a test that plants one must run
    /// inside it, or the row lands in the operator's real ledger
    /// (cadence-hooks#1586). A test that forgets is caught by CI's
    /// `scripts/check-metrics-isolation.sh` step, not here. It mirrors the session
    /// crate's `registry::test_metrics_env`, which is `pub(crate)` there; the
    /// two never share a process, so two locks do not race.
    static METRICS_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_scratch_metrics_dir<T>(f: impl FnOnce() -> T) -> T {
        let _guard = METRICS_ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let scratch = tempfile::tempdir().unwrap();
        let previous = std::env::var_os("CADENCE_METRICS_DIR");
        // SAFETY: every test here that changes this var holds METRICS_ENV_LOCK.
        unsafe { std::env::set_var("CADENCE_METRICS_DIR", scratch.path()) };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        // SAFETY: as above; the lock is still held.
        unsafe {
            match previous {
                Some(value) => std::env::set_var("CADENCE_METRICS_DIR", value),
                None => std::env::remove_var("CADENCE_METRICS_DIR"),
            }
        }
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }

    // ── Finding::render sanitization (#440) ─────────────────────────────────

    fn hostile_finding(text: &str) -> Finding {
        Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: text.to_string(),
            file: PathBuf::from(text),
            line: None,
            snippet: text.to_string(),
            diagnosis: text.to_string(),
            remediation: text.to_string(),
        }
    }

    #[test]
    fn render_strips_bidi_and_ansi_and_tags_from_every_field() {
        // One hostile string planted in EVERY text-bearing field — plugin,
        // file (via `location`), snippet, diagnosis, remediation — proves
        // completeness: a fix that only sanitized the one call site #438
        // added would leave every other field carrying these bytes straight
        // through to the terminal.
        let hostile = "safe\u{202E}\u{1b}[31mtext\u{E0001}\u{E0041}\u{E007F}\u{200B}";
        let rendered = hostile_finding(hostile).render();

        for bad in [
            '\u{202E}', // RIGHT-TO-LEFT OVERRIDE
            '\u{E0001}',
            '\u{E0041}',
            '\u{E007F}', // Tags block
            '\u{200B}',  // zero-width space
        ] {
            assert!(
                !rendered.contains(bad),
                "rendered output still carries {bad:?}: {rendered:?}"
            );
        }
        assert!(
            !rendered.contains('\u{1b}'),
            "ESC (start of the ANSI sequence) survived: {rendered:?}"
        );
        // A denylist filter, not wholesale deletion of the field — ordinary
        // text on either side of the smuggled characters must still render.
        assert!(rendered.contains("safe"), "{rendered:?}");
        assert!(rendered.contains("text"), "{rendered:?}");
    }

    #[test]
    fn render_bounds_an_unbounded_snippet() {
        // hooks.json places no length ceiling on a command string — the
        // issue's "worth checking... a length ceiling belongs on snippet
        // too" note.
        let long = "x".repeat(MAX_FINDING_FIELD_CHARS + 250);
        let mut finding = hostile_finding("");
        finding.snippet = long.clone();

        let rendered = finding.render();
        assert!(
            rendered.len() < long.len(),
            "an unbounded snippet must be truncated: rendered {} chars from an input of {}",
            rendered.len(),
            long.len()
        );
        assert!(
            rendered.contains('…'),
            "truncation must leave the ellipsis marker: {rendered:?}"
        );
    }

    #[test]
    fn render_leaves_ordinary_unicode_intact() {
        // The filter is a denylist over specific control/format categories,
        // not "non-ASCII" — legitimate Unicode prose in a diagnosis must
        // survive unchanged.
        let mut finding = hostile_finding("plugin@mp");
        finding.diagnosis = "cadence log-commit — naïve 日本語 ✓".to_string();

        let rendered = finding.render();
        assert!(rendered.contains("cadence log-commit — naïve 日本語 ✓"));
    }

    // ── telemetry_finding tests ─────────────────────────────────────────────

    const NO_EXTRA: &[PathBuf] = &[];

    /// Write `name` and backdate its mtime by `days`.
    fn write_aged(dir: &Path, name: &str, days: u64) {
        let path = dir.join(name);
        fs::write(&path, "{}\n").unwrap();
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(days * 86_400))
            .unwrap();
    }

    #[test]
    fn telemetry_finding_stale_dir_is_warning() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("subagents.jsonl"), "{}\n").unwrap();

        let f = telemetry_finding(tmp.path(), NO_EXTRA, Duration::ZERO, SystemTime::now())
            .expect("a stale dir must yield a finding");
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(f.plugin, "cadence");
        assert_eq!(f.snippet, "subagents.jsonl");
        assert!(
            f.diagnosis.contains("stale"),
            "diagnosis names staleness: {}",
            f.diagnosis
        );
        assert!(
            f.remediation.contains("healthy machine"),
            "remediation frames the compare-wiring fix: {}",
            f.remediation
        );
    }

    #[test]
    fn ledger_size_findings_warns_only_on_large_jsonl() {
        let tmp = tempfile::tempdir().unwrap();
        let big = fs::File::create(tmp.path().join("denials.jsonl")).unwrap();
        big.set_len(2048).unwrap();
        fs::write(tmp.path().join("hooks.jsonl"), "{}\n").unwrap();
        // A non-ledger file over the threshold is not a ledger.
        fs::File::create(tmp.path().join("notes.txt"))
            .unwrap()
            .set_len(4096)
            .unwrap();

        let findings = ledger_size_findings(tmp.path(), 1024, Some(1024), true);
        assert_eq!(findings.len(), 1, "only the large ledger");
        let f = &findings[0];
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(f.snippet, "denials.jsonl");
        assert!(
            !f.diagnosis.contains("no rotation"),
            "the stale no-rotation claim is gone: {}",
            f.diagnosis
        );
        assert!(
            f.diagnosis.contains("rotation cap"),
            "names the cap: {}",
            f.diagnosis
        );
        assert!(f.remediation.contains("mv '"), "{}", f.remediation);
        assert!(
            f.remediation.contains("denials.jsonl.archived"),
            "{}",
            f.remediation
        );
    }

    #[test]
    fn ledger_size_findings_flags_an_oversized_rotated_copy() {
        let tmp = tempfile::tempdir().unwrap();
        fs::File::create(tmp.path().join("denials.20261001T000000Z-000.jsonl"))
            .unwrap()
            .set_len(2048)
            .unwrap();
        fs::write(tmp.path().join("hooks.20261001T000000Z-000.jsonl"), "{}\n").unwrap();

        let findings = ledger_size_findings(tmp.path(), 1024, Some(1024), true);

        assert_eq!(findings.len(), 1, "only the large rotated copy");
        let f = &findings[0];
        assert_eq!(f.snippet, "denials.20261001T000000Z-000.jsonl");
        assert!(
            f.diagnosis.contains("rotated ledger segment"),
            "{}",
            f.diagnosis
        );
        assert!(
            f.remediation.contains("metrics rotate"),
            "{}",
            f.remediation
        );
        assert!(f.remediation.contains("do not gzip"), "{}", f.remediation);
    }

    #[test]
    fn rotate_findings_warn_on_a_stale_or_missing_success() {
        use cadence_hooks_metrics::rotate::LAST_SUCCESS_FILE;
        let now = 1_793_000_000_i64;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        assert!(
            rotate_findings(dir, now, u64::MAX).is_empty(),
            "fresh install"
        );

        fs::write(dir.join("denials.20261001T000000Z-000.jsonl"), "{}\n").unwrap();
        let findings = rotate_findings(dir, now, u64::MAX);
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].diagnosis.contains("never completed"),
            "{}",
            findings[0].diagnosis
        );

        fs::create_dir_all(dir.join("state")).unwrap();
        let at = |secs: i64| jiff::Timestamp::from_second(secs).unwrap().to_string();
        fs::write(
            dir.join("state").join(LAST_SUCCESS_FILE),
            at(now - 2 * 86_400),
        )
        .unwrap();
        assert!(
            rotate_findings(dir, now, u64::MAX).is_empty(),
            "two days is fine"
        );
        fs::write(
            dir.join("state").join(LAST_SUCCESS_FILE),
            at(now - 4 * 86_400),
        )
        .unwrap();
        let findings = rotate_findings(dir, now, u64::MAX);
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].diagnosis.contains("4 days ago"),
            "{}",
            findings[0].diagnosis
        );
        assert!(findings[0].remediation.contains("metrics_rotate_failed"));
        assert!(
            findings[0].remediation.contains("--quarantine-test-rows"),
            "no quarantine record yet: {}",
            findings[0].remediation
        );
        fs::write(dir.join("state").join("quarantine-2026-10-31.json"), "{}").unwrap();
        let findings = rotate_findings(dir, now, u64::MAX);
        assert!(!findings[0].remediation.contains("--quarantine-test-rows"));
    }

    #[test]
    fn rotate_findings_warn_when_archives_grow_past_the_size() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        fs::create_dir_all(dir.join("archive")).unwrap();
        fs::create_dir_all(dir.join("rollups")).unwrap();
        fs::File::create(dir.join("archive").join("denials.2026-01.jsonl.gz"))
            .unwrap()
            .set_len(600)
            .unwrap();
        fs::File::create(dir.join("rollups").join("denials-daily.jsonl"))
            .unwrap()
            .set_len(600)
            .unwrap();
        assert!(rotate_findings(dir, 0, 2000).is_empty());
        let findings = rotate_findings(dir, 0, 1000);
        assert_eq!(
            findings.len(),
            1,
            "archive + rollups together pass 1000 bytes"
        );
        assert_eq!(findings[0].snippet, "archive");
    }

    #[test]
    fn ledger_size_findings_missing_dir_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(ledger_size_findings(&tmp.path().join("absent"), 1, Some(1), true).is_empty());
    }

    #[test]
    fn rotation_advice_says_why_the_ledger_is_still_large() {
        const MIB: u64 = 1024 * 1024;
        let (off, off_fix) = rotation_advice(None, true, 80 * MIB);
        assert!(off.contains("rotation is off"), "{off}");
        assert!(off_fix.contains("CADENCE_METRICS_MAX_BYTES"), "{off_fix}");

        let (over, over_fix) = rotation_advice(Some(16 * MIB), true, 80 * MIB);
        assert!(over.contains("past the 16 MiB rotation cap"), "{over}");
        assert!(over_fix.contains("ledger_rotate_failed"), "{over_fix}");

        let (under, under_fix) = rotation_advice(Some(128 * MIB), true, 80 * MIB);
        assert!(under.contains("under your 128 MiB"), "{under}");
        assert!(
            under_fix.contains("lower CADENCE_METRICS_MAX_BYTES"),
            "{under_fix}"
        );

        let (no_unix, _) = rotation_advice(Some(16 * MIB), false, 80 * MIB);
        assert!(no_unix.contains("only on Unix"), "{no_unix}");
    }

    #[test]
    fn telemetry_finding_fresh_dir_is_none() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("subagents.jsonl"), "{}\n").unwrap();
        let huge = Duration::from_secs(3650 * 86_400);
        assert!(telemetry_finding(tmp.path(), NO_EXTRA, huge, SystemTime::now()).is_none());
    }

    #[test]
    fn telemetry_finding_missing_dir_is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        assert!(telemetry_finding(&missing, NO_EXTRA, Duration::ZERO, SystemTime::now()).is_none());
    }

    // Doctor's half of #217: a dead stream beside a live one must surface here
    // too, and the snippet must name the DEAD stream — a finding whose identity
    // line named the fresh file would point the reader at the wrong thing.
    #[test]
    fn telemetry_finding_flatline_names_the_dead_stream() {
        let tmp = tempfile::tempdir().unwrap();
        write_aged(tmp.path(), "commits.jsonl", 40);
        write_aged(tmp.path(), "sessions.jsonl", 0);
        let four_days = Duration::from_secs(4 * 86_400);

        let f = telemetry_finding(tmp.path(), NO_EXTRA, four_days, SystemTime::now())
            .expect("a flatlined stream must yield a finding");
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(f.snippet, "commits.jsonl", "snippet names the DEAD stream");
        assert!(
            f.diagnosis.contains("flatlined") && f.diagnosis.contains("sessions.jsonl"),
            "diagnosis contrasts dead against live: {}",
            f.diagnosis
        );
    }

    // ── unenabled_plugin_findings tests (#397) ──────────────────────────────

    /// A plugin install dir that ships a `hooks/hooks.json`.
    fn plugin_with_hooks(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(name);
        fs::create_dir_all(dir.join("hooks")).unwrap();
        fs::write(dir.join("hooks/hooks.json"), "{}").unwrap();
        dir
    }

    fn write_settings(config: &Path, body: &str) {
        fs::create_dir_all(config).unwrap();
        fs::write(config.join("settings.json"), body).unwrap();
    }

    // THE #397 REGRESSION TEST. A hook-shipping plugin with no enabledPlugins
    // entry is exactly the fingerprint the audit found: the metrics plugin was
    // absent from the map entirely and its loggers had been inert for months.
    #[test]
    fn a_project_install_for_another_project_never_blocks() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest = tmp.path().join("installed_plugins.json");
        fs::write(
            &manifest,
            serde_json::json!({ "version": 2, "plugins": {
                "a@m": [
                    { "scope": "project", "projectPath": "/work/other", "installPath": "/cache/a/old" },
                    { "scope": "project", "projectPath": "/work/here", "installPath": "/cache/a/here" }
                ],
                "b@m": [
                    { "scope": "user", "installPath": "/cache/b/shared" },
                    { "scope": "project", "projectPath": "/work/other", "installPath": "/cache/b/shared" }
                ]
            }})
            .to_string(),
        )
        .unwrap();
        let out = out_of_scope_install_dirs(&manifest, Path::new("/work/here/sub"));
        assert_eq!(
            out,
            [PathBuf::from("/cache/a/old")].into_iter().collect(),
            "only a dir no in-scope entry also pins is out of scope"
        );

        let mut findings = vec![hostile_finding("x"), hostile_finding("y")];
        findings[0].file = PathBuf::from("/cache/a/old/hooks/hooks.json");
        findings[1].file = PathBuf::from("/cache/a/here");
        for f in &mut findings {
            f.blocker = Blocker::Yes;
        }
        demote_out_of_scope_blockers(&mut findings, &out);
        assert_eq!(findings[0].blocker, Blocker::No, "another project's pin");
        assert_eq!(
            findings[1].blocker,
            Blocker::Yes,
            "this project's pin still blocks"
        );
    }

    #[test]
    fn an_explicitly_disabled_plugin_never_blocks() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(
            &config,
            r#"{"enabledPlugins":{"off@workbench":false,"on@workbench":true}}"#,
        );
        let mut findings = vec![
            hostile_finding("off@workbench"),
            hostile_finding("on@workbench"),
        ];
        for f in &mut findings {
            f.blocker = Blocker::YesUpgrade;
        }
        demote_disabled_plugin_blockers(&mut findings, &config);
        assert_eq!(findings[0].blocker, Blocker::No, "its hooks are not wired");
        assert_eq!(findings[1].blocker, Blocker::YesUpgrade);
    }

    #[test]
    fn absent_enabled_entry_is_a_finding() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(&config, r#"{"enabledPlugins":{"other@workbench":true}}"#);
        let dir = plugin_with_hooks(tmp.path(), "metrics-install");
        let installs = vec![("cadence-metrics@workbench".to_string(), dir)];

        let findings = unenabled_plugin_findings(&installs, &config);
        assert_eq!(findings.len(), 1, "the absent plugin must be reported");
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(
            findings[0].blocker,
            Blocker::Yes,
            "none of its hooks can fire, so it blocks at session start"
        );
        assert!(
            findings[0].diagnosis.contains("cadence-metrics@workbench"),
            "names the plugin: {}",
            findings[0].diagnosis
        );
    }

    // The noise floor for #397: an explicit `false` is the operator's own
    // decision. Warning on it is nagging, and a nagged operator stops reading
    // the finding that matters.
    #[test]
    fn explicit_false_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(&config, r#"{"enabledPlugins":{"persona@lab":false}}"#);
        let dir = plugin_with_hooks(tmp.path(), "persona-install");
        let installs = vec![("persona@lab".to_string(), dir)];

        assert!(unenabled_plugin_findings(&installs, &config).is_empty());
    }

    #[test]
    fn enabled_plugin_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(&config, r#"{"enabledPlugins":{"live@workbench":true}}"#);
        let dir = plugin_with_hooks(tmp.path(), "live-install");
        let installs = vec![("live@workbench".to_string(), dir)];

        assert!(unenabled_plugin_findings(&installs, &config).is_empty());
    }

    // A plugin with no hooks costs no telemetry and blocks no guard when off.
    // One finding per plugin, not per installed version — the operator makes
    // the enable decision once.
    #[test]
    fn duplicate_installs_report_once() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(&config, r#"{"enabledPlugins":{"unrelated@m":true}}"#);
        let a = plugin_with_hooks(tmp.path(), "v1");
        let b = plugin_with_hooks(tmp.path(), "v2");
        let installs = vec![
            ("dup@workbench".to_string(), a),
            ("dup@workbench".to_string(), b),
        ];

        assert_eq!(unenabled_plugin_findings(&installs, &config).len(), 1);
    }

    // The dedup must not run before the hooks test: a hookless install listed
    // first would otherwise claim the label and hide the install that has one.
    #[test]
    fn hookless_install_does_not_mask_its_hooked_sibling() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(&config, r#"{"enabledPlugins":{"unrelated@m":true}}"#);
        let hookless = tmp.path().join("no-hooks");
        fs::create_dir_all(&hookless).unwrap();
        let hooked = plugin_with_hooks(tmp.path(), "has-hooks");
        let installs = vec![
            ("mixed@workbench".to_string(), hookless),
            ("mixed@workbench".to_string(), hooked),
        ];

        assert_eq!(
            unenabled_plugin_findings(&installs, &config).len(),
            1,
            "the hooked install must still be reported"
        );
    }

    #[test]
    fn plugin_without_hooks_is_not_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(&config, r#"{"enabledPlugins":{"unrelated@m":true}}"#);
        let dir = tmp.path().join("skills-only");
        fs::create_dir_all(dir.join("skills")).unwrap();
        let installs = vec![("skills-only@workbench".to_string(), dir)];

        assert!(unenabled_plugin_findings(&installs, &config).is_empty());
    }

    // Cannot-judge must not read as all-broken: with no settings file at all,
    // an empty map would have warned about every installed plugin at once.
    #[test]
    fn missing_settings_reports_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("no-such-config");
        let dir = plugin_with_hooks(tmp.path(), "some-install");
        let installs = vec![("some@workbench".to_string(), dir)];

        assert!(unenabled_plugin_findings(&installs, &config).is_empty());
        assert!(enabled_plugin_map(&config).is_none());
    }

    // Cannot-judge covers EMPTY too, not just missing. A literally empty
    // enabledPlugins is indistinguishable from a config not yet written, and
    // reading it as "nothing is enabled" warns about every hook-shipping plugin
    // at once — the exact failure the None guard exists to prevent.
    #[test]
    fn empty_enabled_plugins_object_is_cannot_judge() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(&config, r#"{"enabledPlugins":{}}"#);
        let dir = plugin_with_hooks(tmp.path(), "some-install");
        let installs = vec![("some@workbench".to_string(), dir)];

        assert!(enabled_plugin_map(&config).is_none());
        assert!(unenabled_plugin_findings(&installs, &config).is_empty());
    }

    // Presence, not value: a malformed entry is still a decision the operator
    // made. Dropping it would make the key read as ABSENT and fire the very
    // warning the absent-vs-false rule exists to avoid.
    #[test]
    fn non_bool_entry_still_counts_as_present() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(
            &config,
            r#"{"enabledPlugins":{"p@m":"true","other@m":true}}"#,
        );
        let dir = plugin_with_hooks(tmp.path(), "p-install");
        let installs = vec![("p@m".to_string(), dir)];

        assert!(
            unenabled_plugin_findings(&installs, &config).is_empty(),
            "a string-valued entry is present, not absent"
        );
    }

    #[test]
    fn unparseable_settings_reports_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(&config, "{ not json");
        let dir = plugin_with_hooks(tmp.path(), "some-install");
        let installs = vec![("some@workbench".to_string(), dir)];

        assert!(unenabled_plugin_findings(&installs, &config).is_empty());
    }

    // settings.local.json wins, matching Claude Code's own precedence — so a
    // plugin enabled only locally must not be reported as inert.
    #[test]
    fn local_settings_override_base() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        write_settings(&config, r#"{"enabledPlugins":{"p@m":false}}"#);
        fs::write(
            config.join("settings.local.json"),
            r#"{"enabledPlugins":{"p@m":true}}"#,
        )
        .unwrap();

        let map = enabled_plugin_map(&config).expect("both files parse");
        assert_eq!(map.get("p@m"), Some(&true), "local wins over base");
    }

    // A local file alone is enough to judge — the base file need not exist.
    #[test]
    fn local_settings_alone_is_judgeable() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        fs::create_dir_all(&config).unwrap();
        fs::write(
            config.join("settings.local.json"),
            r#"{"enabledPlugins":{"p@m":true}}"#,
        )
        .unwrap();

        assert_eq!(
            enabled_plugin_map(&config).map(|m| m.len()),
            Some(1),
            "local-only settings still yield a map"
        );
    }

    // ── failopen_findings tests ─────────────────────────────────────────────

    const WEEK: Duration = Duration::from_secs(7 * 86_400);

    /// A deterministic `now` two days after the fixed `2026-07-20` rows the
    /// recency tests use — keeps those rows inside the 7-day window without
    /// leaning on the wall clock, which would age the fixed date out and turn
    /// the assertions into a time bomb. `2026-07-22T00:00:00Z` in Unix seconds.
    fn fixed_now_after_the_rows() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_784_678_400)
    }

    #[test]
    fn failopen_findings_missing_file_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0").is_empty());
    }

    #[test]
    fn failopen_findings_one_panic_warns() {
        let tmp = tempfile::tempdir().unwrap();
        let row = r#"{"reason":"panic","namespace":"cadence","subcommand":"terminology","binaryVersion":"1.0.0","ts":"TS"}"#
            .replace("TS", &cadence_hooks_core::time::utc_timestamp());
        fs::write(tmp.path().join("failopen.jsonl"), format!("{row}\n")).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(findings[0].diagnosis.contains("panic"));
    }

    #[test]
    fn panic_rows_only_from_other_versions_are_a_note_without_file_an_issue() {
        // cameronsjo/cadence-hooks#917, #956, #1007: three filings of the same
        // panic, each already fixed by the time it was reported, because
        // doctor warned on a row no shipped binary could still write.
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let row = format!(
            r#"{{"reason":"panic","namespace":"cadence","subcommand":"terminology","binaryVersion":"0.9.0","ts":"{ts}"}}"#
        );
        fs::write(tmp.path().join("failopen.jsonl"), format!("{row}\n")).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Note);
        assert!(
            findings[0].diagnosis.contains("none on current 1.0.0"),
            "{}",
            findings[0].diagnosis
        );
        assert!(
            findings[0].diagnosis.contains("0.9.0"),
            "{}",
            findings[0].diagnosis
        );
        assert!(
            findings[0].remediation.contains("no action needed"),
            "{}",
            findings[0].remediation
        );
        assert!(
            !findings[0].remediation.contains("file one"),
            "{}",
            findings[0].remediation
        );
        assert!(
            !findings[0].remediation.contains("always a bug"),
            "{}",
            findings[0].remediation
        );
    }

    #[test]
    fn panic_row_on_current_version_still_warns_and_says_search_first() {
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let rows = format!(
            "{{\"reason\":\"panic\",\"namespace\":\"cadence\",\"subcommand\":\"terminology\",\"binaryVersion\":\"0.9.0\",\"ts\":\"{ts}\"}}\n\
             {{\"reason\":\"panic\",\"namespace\":\"cadence\",\"subcommand\":\"terminology\",\"binaryVersion\":\"1.0.0\",\"error\":\"index out of bounds\",\"ts\":\"{ts}\"}}\n"
        );
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(
            findings[0].diagnosis.contains("1 on current 1.0.0"),
            "{}",
            findings[0].diagnosis
        );
        assert!(
            findings[0].remediation.contains("search open issues"),
            "{}",
            findings[0].remediation
        );
    }

    #[test]
    fn panic_warning_searches_the_current_version_error_not_a_newer_old_one() {
        // A stale binary writing after the current one's panic must not steer
        // the search to its own, already-fixed error.
        let tmp = tempfile::tempdir().unwrap();
        let rows = [
            r#"{"reason":"panic","namespace":"cadence","subcommand":"terminology","binaryVersion":"1.0.0","error":"index out of bounds","ts":"2000-01-01T00:00:00Z"}"#,
            r#"{"reason":"panic","namespace":"cadence","subcommand":"terminology","binaryVersion":"0.9.0","error":"broken pipe","ts":"2000-01-02T00:00:00Z"}"#,
        ]
        .join("\n");
        fs::write(tmp.path().join("failopen.jsonl"), format!("{rows}\n")).unwrap();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(946_857_600); // 2000-01-03

        let findings = failopen_findings(tmp.path(), WEEK, now, "1.0.0");
        assert_eq!(findings[0].severity, Severity::Warning);
        let remediation = &findings[0].remediation;
        assert!(
            remediation.contains("'index out of bounds'"),
            "{remediation}"
        );
        assert!(!remediation.contains("broken pipe"), "{remediation}");
        let diagnosis = &findings[0].diagnosis;
        assert!(
            diagnosis.contains("last error on 1.0.0: index out of bounds"),
            "{diagnosis}"
        );
        assert!(!diagnosis.contains("broken pipe"), "{diagnosis}");
    }

    #[test]
    fn panic_on_current_version_without_error_does_not_say_none_matches() {
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let row = format!(
            r#"{{"reason":"panic","namespace":"cadence","subcommand":"terminology","binaryVersion":"1.0.0","ts":"{ts}"}}"#
        );
        fs::write(tmp.path().join("failopen.jsonl"), format!("{row}\n")).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings[0].severity, Severity::Warning);
        let remediation = &findings[0].remediation;
        assert!(!remediation.contains("search open issues"), "{remediation}");
        assert!(!remediation.contains("none matches"), "{remediation}");
        assert!(remediation.contains("file one at"), "{remediation}");
    }

    #[test]
    fn issue_search_excerpt_drops_the_location_and_keeps_whole_words() {
        // The real EPIPE row behind cameronsjo/cadence-hooks#1007.
        let error = "failed printing to stdout: Broken pipe (os error 32) \
                     (at /rustc/48a229ceaefd4985c50990b14116b6d856af0985/library/std/src/io/stdio.rs:1166)";
        assert_eq!(
            issue_search_excerpt(error),
            "failed printing to stdout: Broken pipe (os error 32)"
        );

        let long = "one two three four five six seven eight nine ten eleven twelve thirteen";
        assert_eq!(
            issue_search_excerpt(long),
            "one two three four five six seven eight nine ten eleven"
        );

        let one_token = "x".repeat(80);
        assert_eq!(issue_search_excerpt(&one_token).chars().count(), 60);
    }

    #[test]
    fn failopen_findings_parse_below_threshold_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let rows: String = (0..2)
            .map(|_| {
                format!(
                    r#"{{"reason":"parse","namespace":null,"subcommand":null,"binaryVersion":"1.0.0","ts":"{ts}"}}"#
                )
            })
            .map(|r| r + "\n")
            .collect();
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();

        assert!(failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0").is_empty());
    }

    #[test]
    fn failopen_findings_parse_at_threshold_warns() {
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let rows: String = (0..3)
            .map(|_| {
                format!(
                    r#"{{"reason":"parse","namespace":null,"subcommand":null,"binaryVersion":"1.0.0","ts":"{ts}"}}"#
                )
            })
            .map(|r| r + "\n")
            .collect();
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 1);
        assert!(findings[0].diagnosis.contains("parse"));
    }

    #[test]
    fn failopen_findings_distinguish_a_burst_from_a_drip_at_the_same_count() {
        // #404: same total, opposite shapes, and the remediation must send the
        // operator somewhere DIFFERENT for each. A one-day spike is an episode
        // to correlate; a spread is the live feed the old text asserted for
        // both.
        let burst_dir = tempfile::tempdir().unwrap();
        let burst: String = (0..6)
            .map(|i| format!(
                "{{\"reason\":\"parse\",\"binaryVersion\":\"0.66.0\",\"ts\":\"2026-07-20T{i:02}:00:00Z\"}}\n"
            ))
            .collect();
        fs::write(burst_dir.path().join("failopen.jsonl"), burst).unwrap();

        let drip_dir = tempfile::tempdir().unwrap();
        let drip: String = (0..6)
            .map(|i| format!(
                "{{\"reason\":\"parse\",\"binaryVersion\":\"0.66.0\",\"ts\":\"2026-07-{:02}T00:00:00Z\"}}\n",
                15 + i
            ))
            .collect();
        fs::write(drip_dir.path().join("failopen.jsonl"), drip).unwrap();

        let b = failopen_findings(burst_dir.path(), WEEK, fixed_now_after_the_rows(), "0.66.0");
        let d = failopen_findings(drip_dir.path(), WEEK, fixed_now_after_the_rows(), "0.66.0");
        assert_eq!(b.len(), 1);
        assert_eq!(d.len(), 1);

        // Identical counts — the snippet proves the totals really do match, so
        // the difference below can only come from the distribution.
        assert_eq!(b[0].snippet, d[0].snippet, "same total");

        assert!(
            b[0].diagnosis.contains("all on ONE day"),
            "{}",
            b[0].diagnosis
        );
        assert!(
            b[0].remediation.contains("episode, not a")
                && !b[0].remediation.contains("sustained feed"),
            "{}",
            b[0].remediation
        );

        assert!(
            d[0].diagnosis.contains("spread over 6 of 7 days"),
            "{}",
            d[0].diagnosis
        );
        assert!(
            d[0].remediation.contains("sustained feed problem")
                && !d[0].remediation.contains("episode, not a"),
            "{}",
            d[0].remediation
        );
    }

    #[test]
    fn cloud_sync_marker_matches_components_not_substrings() {
        // Component-wise is load-bearing. A substring test flags a project
        // NAMED after a provider, and a check that cries wolf on ~/src is one
        // the operator stops reading.
        assert_eq!(
            cloud_sync_marker(Path::new("/Users/x/OneDrive/repo")),
            Some("OneDrive")
        );
        assert_eq!(
            cloud_sync_marker(Path::new("/Users/x/Library/Mobile Documents/repo")),
            Some("Mobile Documents")
        );
        assert_eq!(
            cloud_sync_marker(Path::new("/Users/x/Library/CloudStorage/Box-x/repo")),
            Some("CloudStorage")
        );
        // Case-insensitive: providers vary the casing across platforms.
        assert_eq!(
            cloud_sync_marker(Path::new("/home/x/dropbox/repo")),
            Some("Dropbox")
        );
        // A project merely NAMED after a provider is not a synced tree.
        assert_eq!(
            cloud_sync_marker(Path::new("/Users/x/src/dropbox-client")),
            None
        );
        assert_eq!(
            cloud_sync_marker(Path::new("/Users/x/src/my-onedrive-tool")),
            None
        );
        assert_eq!(cloud_sync_marker(Path::new("/Users/x/Projects/repo")), None);
    }

    #[test]
    fn cloud_sync_marker_catches_the_m365_organization_suffix() {
        // A Microsoft 365 business or school tenant syncs to
        // `OneDrive - <Organization>`, which is the DOMINANT real-world shape
        // of the deployment this check exists to catch. Exact-component
        // matching alone never fired for it.
        assert_eq!(
            cloud_sync_marker(Path::new("/Users/x/OneDrive - Acme Corp/repo")),
            Some("OneDrive")
        );
        assert_eq!(
            cloud_sync_marker(Path::new("/Users/x/OneDrive - Contoso Ltd/dev/repo")),
            Some("OneDrive")
        );
        // The separator carries surrounding SPACES on purpose: a bare `-`
        // boundary would re-admit the very false positive component matching
        // was chosen to avoid.
        assert_eq!(
            cloud_sync_marker(Path::new("/Users/x/OneDrive-backups")),
            None
        );
    }

    #[test]
    fn cloud_sync_findings_name_the_provider_and_the_directory() {
        let findings = cloud_sync_findings(&[
            ("working directory", PathBuf::from("/Users/x/OneDrive/repo")),
            ("CLAUDE_CONFIG_DIR", PathBuf::from("/Users/x/.claude")),
        ]);
        assert_eq!(findings.len(), 1, "only the synced path is flagged");
        assert_eq!(findings[0].severity, Severity::Warning, "slow, not broken");
        assert!(
            findings[0].diagnosis.contains("OneDrive"),
            "{}",
            findings[0].diagnosis
        );
        assert!(
            findings[0].diagnosis.contains("working directory"),
            "{}",
            findings[0].diagnosis
        );
    }

    #[test]
    fn referenced_clis_takes_command_position_only() {
        // An argument that happens to name a tool is not something the hook
        // shells to; flagging it is the noise that gets a real missing
        // dependency skipped.
        let clis = referenced_clis("markdownlint-cli2 --config x.jsonc");
        assert!(clis.contains("markdownlint-cli2"));
        assert!(!clis.contains("--config"));

        let clis = referenced_clis("prettier --formatter markdownlint");
        assert!(clis.contains("prettier"));
        assert!(!clis.contains("markdownlint"), "argument, not command word");

        // Paths and unexpanded variables resolve without PATH.
        let clis = referenced_clis("\"${CLAUDE_PLUGIN_ROOT}/hooks/run.sh\" guardrails x");
        assert!(clis.is_empty(), "{clis:?}");
        let clis = referenced_clis("/usr/bin/env python3");
        assert!(!clis.contains("/usr/bin/env"), "{clis:?}");

        // Builtins are never a PATH lookup.
        let clis = referenced_clis("cd /tmp && echo hi && exit 0");
        assert!(clis.is_empty(), "{clis:?}");

        // Both sides of a chain are command words.
        let clis = referenced_clis("jq -r .x < f.json | shellcheck -");
        assert!(clis.contains("jq"), "{clis:?}");
    }

    #[test]
    fn referenced_clis_walks_past_transparent_prefixes() {
        // Under a prefix, the thing that must EXIST is the argument. Naming
        // the prefix instead is a false negative in exactly the case this
        // check exists for — a hook silently going inert.
        for command in [
            "sudo mytool --run",
            "env FOO=x mytool --run",
            "nice -n 10 mytool --run",
            "nohup mytool --run",
            "command mytool --run",
            "env FOO=x sudo nice -n 5 mytool",
        ] {
            let clis = referenced_clis(command);
            assert!(clis.contains("mytool"), "{command}: {clis:?}");
            assert!(!clis.contains("sudo"), "{command}: {clis:?}");
            assert!(!clis.contains("env"), "{command}: {clis:?}");
            assert!(!clis.contains("nice"), "{command}: {clis:?}");
        }
        // `time` is a prefix, not a CLI: stock macOS ships no /usr/bin/time,
        // so treating it as one emits a bogus finding on every such machine.
        let clis = referenced_clis("time mytool");
        assert!(clis.contains("mytool"), "{clis:?}");
        assert!(!clis.contains("time"), "{clis:?}");
    }

    #[test]
    fn referenced_clis_strips_group_wrappers() {
        // `(mytool --version)` is ONE segment whose first token is the garbage
        // string `(mytool` — never on PATH, so it would report a permanently
        // missing CLI that does not exist while never checking the real one.
        for command in ["(mytool --version)", "{ mytool --version; }", "( mytool )"] {
            let clis = referenced_clis(command);
            assert!(clis.contains("mytool"), "{command}: {clis:?}");
            assert!(
                !clis
                    .iter()
                    .any(|c| c.starts_with('(') || c.starts_with('{')),
                "{command}: {clis:?}"
            );
        }
    }

    #[test]
    fn on_path_requires_an_executable_bit_not_merely_a_file() {
        // A `chmod 644` placeholder earlier on PATH would otherwise read as
        // present while the shell fails to exec it — reporting health where
        // there is none. Unix-only: Windows has no executable bit, and its
        // resolution goes through PATHEXT instead.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            let inert = dir.path().join("cadence-inert-probe");
            fs::write(&inert, "#!/bin/sh\n").unwrap();
            fs::set_permissions(&inert, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                !is_executable_at(&inert),
                "non-executable file is not a CLI"
            );

            fs::set_permissions(&inert, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(is_executable_at(&inert), "executable file is a CLI");
        }
        // Present on both platforms: an absent path is never executable.
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_executable_at(&dir.path().join("no-such-file")));
    }

    #[cfg(windows)]
    #[test]
    fn on_path_resolves_pathext_shims_not_just_exe() {
        // Node's global installs ship `.cmd` shims — `prettier.cmd`,
        // `markdownlint-cli2.cmd` — so resolving only `.exe` would report a
        // large share of the CLIs hooks actually shell to as missing. This
        // runs ONLY on the Windows leg, which is the point: the branch it
        // covers cannot be exercised from the author's machine, and shipping
        // an unexercised platform branch is how a fail-open gets missed.
        let dir = tempfile::tempdir().unwrap();
        let shim = dir.path().join("cadence-probe-tool.cmd");
        fs::write(&shim, "@echo off\n").unwrap();
        assert!(
            is_executable_at(&dir.path().join("cadence-probe-tool")),
            "a .cmd shim must resolve for its extensionless name"
        );
        assert!(
            !is_executable_at(&dir.path().join("cadence-probe-absent")),
            "an absent name must not resolve through PATHEXT"
        );
    }

    #[test]
    fn missing_cli_findings_flag_only_what_path_cannot_resolve() {
        // `sh` is on PATH everywhere the suite runs; the invented name is not.
        // Asserting both directions in one test keeps this from passing
        // vacuously if `on_path` ever returned a constant.
        let found = missing_cli_findings(
            "sh -c true && cadence-doctor-no-such-cli-xyz --run",
            "test-plugin",
            Path::new("/x/hooks.json"),
            Some(7),
        );
        let names: Vec<&str> = found.iter().map(|f| f.snippet.as_str()).collect();
        assert!(
            names
                .iter()
                .any(|s| s.contains("cadence-doctor-no-such-cli-xyz")),
            "{names:?}"
        );
        assert!(!names.iter().any(|s| s.contains("sh")), "{names:?}");
        assert_eq!(found[0].plugin, "test-plugin");
        assert_eq!(found[0].line, Some(7));
        assert_eq!(
            found[0].severity,
            Severity::Warning,
            "heuristic extraction must never be able to fail the run"
        );
    }

    #[test]
    fn shape_clause_is_silent_when_it_would_say_nothing() {
        // `1 of 1 day` carries no information, and neither does a middling
        // spread — better silent than confidently wrong about the shape.
        assert_eq!(shape_clause(1, 1), "");
        assert_eq!(shape_clause(0, 7), "");
        assert_eq!(shape_remediation(3), "");
    }

    #[test]
    fn failopen_findings_parse_diagnosis_carries_recency_and_current_version() {
        // A burst on an OLD binary version — the fixed-and-aging-out case. The
        // diagnosis must name the last failure, its version, and that none are
        // on the current binary, so a fixed burst is not read as a live one.
        let tmp = tempfile::tempdir().unwrap();
        let rows: String = (0..3)
            .map(|_| {
                r#"{"reason":"parse","namespace":null,"subcommand":null,"binaryVersion":"0.61.0","ts":"2026-07-20T20:51:00Z"}"#
                    .to_string()
            })
            .map(|r| r + "\n")
            .collect();
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, fixed_now_after_the_rows(), "0.66.0");
        assert_eq!(findings.len(), 1);
        let diagnosis = &findings[0].diagnosis;
        assert!(
            diagnosis.contains("last: 2026-07-20T20:51:00Z on 0.61.0"),
            "{diagnosis}"
        );
        assert!(diagnosis.contains("none on current 0.66.0"), "{diagnosis}");
        assert!(
            findings[0].remediation.contains("check the CHANGELOG"),
            "{}",
            findings[0].remediation
        );
    }

    #[test]
    fn failopen_findings_parse_diagnosis_counts_current_version_failures() {
        // Same reason, but the failures are on the CURRENT binary — a live feed
        // problem. The current-version clause must report the count, not "none".
        let tmp = tempfile::tempdir().unwrap();
        let rows: String = (0..3)
            .map(|_| {
                r#"{"reason":"parse","namespace":null,"subcommand":null,"binaryVersion":"0.66.0","ts":"2026-07-20T20:51:00Z"}"#
                    .to_string()
            })
            .map(|r| r + "\n")
            .collect();
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, fixed_now_after_the_rows(), "0.66.0");
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].diagnosis.contains("3 on current 0.66.0"),
            "{}",
            findings[0].diagnosis
        );
    }

    #[test]
    fn failopen_findings_panic_names_the_last_error_and_a_runnable_command() {
        // The #398 complaint in one test: a panic finding that says only "N
        // panic(s)" and "inspect failopen.jsonl" gives an operator nowhere to
        // go. The error text and a copy-pasteable command are the fix.
        let tmp = tempfile::tempdir().unwrap();
        let row = r#"{"schemaVersion":2,"reason":"panic","namespace":"cadence","subcommand":"terminology","binaryVersion":"1.0.0","error":"index out of bounds (at crates/cadence/src/terminology.rs:88)","ts":"TS"}"#
            .replace("TS", &cadence_hooks_core::time::utc_timestamp());
        fs::write(tmp.path().join("failopen.jsonl"), format!("{row}\n")).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].diagnosis.contains(
                "last error on 1.0.0: index out of bounds (at crates/cadence/src/terminology.rs:88)"
            ),
            "{}",
            findings[0].diagnosis
        );
        assert!(
            findings[0]
                .remediation
                .contains(r#"grep '"reason":"panic"'"#),
            "{}",
            findings[0].remediation
        );
        assert!(
            !findings[0].remediation.contains("inspect failopen.jsonl"),
            "the unactionable phrasing is gone: {}",
            findings[0].remediation
        );
    }

    #[test]
    fn failopen_findings_parse_diagnosis_carries_the_last_error() {
        let tmp = tempfile::tempdir().unwrap();
        let rows: String = (0..3)
            .map(|_| {
                r#"{"schemaVersion":2,"reason":"parse","namespace":"cadence","subcommand":"heartbeat","binaryVersion":"0.66.0","error":"Failed to parse hook JSON: expected value at line 1 column 1","ts":"2026-07-20T20:51:00Z"}"#
                    .to_string()
            })
            .map(|r| r + "\n")
            .collect();
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, fixed_now_after_the_rows(), "0.66.0");
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].diagnosis.contains(
                "last error: Failed to parse hook JSON: expected value at line 1 column 1"
            ),
            "{}",
            findings[0].diagnosis
        );
    }

    #[test]
    fn failopen_findings_render_cleanly_for_v1_rows_without_an_error() {
        // BACKWARD COMPAT at the render layer: an operator's existing ledger is
        // entirely v1. The clause is omitted, not filled with a literal "null"
        // or an empty "last error: ".
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let panic_row = format!(
            r#"{{"schemaVersion":1,"reason":"panic","namespace":"cadence","subcommand":"terminology","binaryVersion":"1.0.0","ts":"{ts}"}}"#
        );
        let parse_rows: String = (0..3)
            .map(|_| {
                format!(
                    r#"{{"schemaVersion":1,"reason":"parse","namespace":null,"subcommand":null,"binaryVersion":"1.0.0","ts":"{ts}"}}"#
                ) + "\n"
            })
            .collect();
        fs::write(
            tmp.path().join("failopen.jsonl"),
            format!("{panic_row}\n{parse_rows}"),
        )
        .unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 2);
        for finding in &findings {
            assert!(
                !finding.diagnosis.contains("last error"),
                "no empty error clause: {}",
                finding.diagnosis
            );
            assert!(
                !finding.diagnosis.contains("null"),
                "no literal null leaks into the diagnosis: {}",
                finding.diagnosis
            );
        }
    }

    /// A metrics dir exercising every character that is live inside double
    /// quotes — command substitution both ways, a quote-closing `"`, a
    /// backslash — plus a `'` to drive the escape idiom itself. The `$(...)`
    /// and backtick bodies are inert `echo`s: if quoting ever regresses, the
    /// shell round-trip below returns "INJECTED"/"ALSO" instead of the literal
    /// and the test fails loudly rather than doing anything.
    const HOSTILE_DIR: &str = r#"/tmp/m$(echo INJECTED)`echo ALSO`"x\y'z w"#;

    #[test]
    fn failopen_inspect_cmd_neutralizes_shell_metacharacters_in_the_path() {
        // Structural half: the path is single-quoted, and the only `'` inside
        // it is the escape idiom.
        let cmd = failopen_inspect_cmd(Path::new(HOSTILE_DIR), "panic");
        assert!(cmd.contains(r#"grep '"reason":"panic"'"#), "{cmd}");
        assert!(
            cmd.contains(r#"'/tmp/m$(echo INJECTED)`echo ALSO`"x\y'\''z w/failopen.jsonl'"#),
            "{cmd}"
        );
    }

    #[test]
    fn shell_single_quote_survives_a_real_shell_round_trip() {
        // Behavioral half, and the one that actually proves inertness: hand the
        // quoted string to `sh` and confirm it parses back to the original
        // bytes. Equality can only hold if no substitution, no quote break, and
        // no backslash escape occurred — a structural assertion alone would
        // still pass against a subtly wrong escape.
        let quoted = shell_single_quote(HOSTILE_DIR);
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("printf '%s' {quoted}"))
            .output()
            .expect("spawn sh");

        assert!(
            out.status.success(),
            "sh rejected the quoted string: {out:?}"
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            HOSTILE_DIR,
            "the shell must reproduce the path verbatim — anything else means a \
             metacharacter was live"
        );
        // Explicit about the discriminator: the marker word appears in the
        // literal too, so its presence proves nothing. What proves inertness is
        // that the substitution *syntax* came back as text — had `sh` evaluated
        // it, `$(echo INJECTED)` would have collapsed to `INJECTED`.
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("$(echo INJECTED)"),
            "the substitution syntax must survive uninterpreted"
        );
    }

    #[test]
    fn shell_single_quote_handles_spaces_and_plain_paths() {
        assert_eq!(
            shell_single_quote("/Users/a b/.claude/metrics"),
            "'/Users/a b/.claude/metrics'"
        );
        assert_eq!(shell_single_quote(""), "''");
    }

    #[test]
    fn failopen_findings_version_mismatch_old_version_excluded() {
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let row = format!(
            r#"{{"reason":"version_mismatch","namespace":"future","subcommand":"hook","binaryVersion":"0.9.0","ts":"{ts}"}}"#
        );
        fs::write(tmp.path().join("failopen.jsonl"), format!("{row}\n")).unwrap();

        // The current binary is 1.0.0; the row is tagged 0.9.0 — a sanctioned
        // rollout-transition row, excluded by construction.
        assert!(failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0").is_empty());
    }

    #[test]
    fn failopen_findings_version_mismatch_current_version_warns() {
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let row = format!(
            r#"{{"reason":"version_mismatch","namespace":"future","subcommand":"hook","binaryVersion":"1.0.0","ts":"{ts}"}}"#
        );
        fs::write(tmp.path().join("failopen.jsonl"), format!("{row}\n")).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 1);
        assert!(findings[0].diagnosis.contains("version_mismatch"));
    }

    // #183: the count alone leaves the operator auditing every installed
    // plugin by hand. Name the invocations so it becomes one grep — and dedup
    // them, because a live skew fires the same pair dozens of times.
    #[test]
    fn failopen_findings_version_mismatch_names_the_subcommands() {
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let rows: String = (0..20)
            .map(|i| {
                let sub = if i % 2 == 0 {
                    "persona-gate"
                } else {
                    "persona-nudge"
                };
                format!(
                    "{{\"reason\":\"version_mismatch\",\"namespace\":\"lab\",\
                     \"subcommand\":\"{sub}\",\"binaryVersion\":\"1.0.0\",\"ts\":\"{ts}\"}}\n"
                )
            })
            .collect();
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 1);
        let d = &findings[0].diagnosis;
        assert!(d.contains("lab persona-gate"), "names the invocation: {d}");
        assert!(d.contains("lab persona-nudge"), "names both: {d}");
        // The grep must cover EVERY named pair. A one-pair command leaves the
        // operator fixing one inert hooks.json while the rest stay inert —
        // the multi-pair case is the whole point of #183.
        let r = &findings[0].remediation;
        assert!(r.contains("grep -rlF"), "runnable fixed-string grep: {r}");
        assert!(r.contains("-e 'lab persona-gate'"), "covers the first: {r}");
        assert!(
            r.contains("-e 'lab persona-nudge'"),
            "covers the second: {r}"
        );
    }

    // CAM-2420: the writer keeps one row per pair per UTC day, so the count
    // is rows, not calls. Two pairs, one seen on three days: four rows.
    #[test]
    fn failopen_findings_version_mismatch_counts_deduplicated_rows() {
        let tmp = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let rows: String = [
            ("lab", "a", 0u64),
            ("lab", "a", 1),
            ("lab", "a", 2),
            ("lab", "b", 0),
        ]
        .iter()
        .map(|(ns, sub, days)| {
            let ts = jiff::Timestamp::try_from(now - Duration::from_secs(days * 86_400))
                .unwrap()
                .strftime("%Y-%m-%dT%H:%M:%SZ")
                .to_string();
            format!(
                "{{\"reason\":\"version_mismatch\",\"namespace\":\"{ns}\",\
                     \"subcommand\":\"{sub}\",\"binaryVersion\":\"1.0.0\",\"ts\":\"{ts}\"}}\n"
            )
        })
        .collect();
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, now, "1.0.0");
        assert_eq!(findings.len(), 1);
        let d = &findings[0].diagnosis;
        assert!(
            d.starts_with("4 version_mismatch failopen row(s) on this binary's own version"),
            "counts rows: {d}"
        );
        assert!(
            d.contains("one row per pair per UTC day, not per call"),
            "{d}"
        );
        assert!(
            d.contains("lab a") && d.contains("lab b"),
            "names both pairs: {d}"
        );
    }

    fn mismatch_rows(pairs: &[(&str, &str)]) -> String {
        let ts = cadence_hooks_core::time::utc_timestamp();
        pairs
            .iter()
            .map(|(ns, sub)| {
                format!(
                    "{{\"reason\":\"version_mismatch\",\"namespace\":\"{ns}\",\
                     \"subcommand\":\"{sub}\",\"binaryVersion\":\"1.0.0\",\"ts\":\"{ts}\"}}\n"
                )
            })
            .collect()
    }

    // #917: a subcommand typed by hand is not a hooks.json skew. With wiring
    // that names none of the pairs, the only finding is a note.
    #[test]
    fn failopen_findings_version_mismatch_unwired_pairs_are_a_note_not_a_skew() {
        let tmp = tempfile::tempdir().unwrap();
        let rows = mismatch_rows(&[("session", "list"), ("cadence", "status")]);
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();
        let wiring = r#"{"command": "run-cadence-hooks.sh cadence prevent-secret-leaks"}"#;

        let findings = failopen_findings_with_wiring(
            tmp.path(),
            WEEK,
            SystemTime::now(),
            "1.0.0",
            Some(wiring),
            false,
        );
        assert_eq!(findings.len(), 1, "one note, no warning");
        let f = &findings[0];
        assert_eq!(f.severity, Severity::Note);
        assert!(f.diagnosis.contains("cadence status"), "{}", f.diagnosis);
        assert!(f.diagnosis.contains("session list"), "{}", f.diagnosis);
        assert!(!f.diagnosis.contains("skew"), "{}", f.diagnosis);
        assert!(f.remediation.contains("cadence-hooks list"));
    }

    // A wired pair, as a standalone call or a `group` member, keeps the skew
    // warning and is the only pair the warning and its grep name.
    #[test]
    fn failopen_findings_version_mismatch_splits_wired_from_ad_hoc() {
        let tmp = tempfile::tempdir().unwrap();
        let rows = mismatch_rows(&[("lab", "gate"), ("cadence", "nope"), ("guardrails", "late")]);
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();
        let wiring = "run-cadence-hooks.sh lab gate\nrun-cadence-hooks.sh group guardrails/late";

        let findings = failopen_findings_with_wiring(
            tmp.path(),
            WEEK,
            SystemTime::now(),
            "1.0.0",
            Some(wiring),
            false,
        );
        let warning = findings
            .iter()
            .find(|f| f.severity == Severity::Warning)
            .expect("wired pairs keep the skew warning");
        assert_eq!(
            warning.blocker,
            Blocker::YesUpgrade,
            "a wired pair cannot run"
        );
        assert!(
            !warning.snippet.chars().any(|c| c.is_ascii_digit()),
            "the gate identity must carry no rolling count: {}",
            warning.snippet
        );
        assert!(
            warning.diagnosis.contains("lab gate"),
            "{}",
            warning.diagnosis
        );
        assert!(
            warning.diagnosis.contains("guardrails late"),
            "group member counts as wired"
        );
        assert!(
            !warning.diagnosis.contains("cadence nope"),
            "{}",
            warning.diagnosis
        );
        assert!(
            !warning.remediation.contains("cadence nope"),
            "{}",
            warning.remediation
        );
        assert!(
            warning
                .diagnosis
                .contains("hand-typed invocations noted separately"),
            "the count includes the noted rows, so the warning says so: {}",
            warning.diagnosis
        );
        let note = findings
            .iter()
            .find(|f| f.severity == Severity::Note)
            .expect("the typo is a note");
        assert!(
            note.diagnosis.contains("cadence nope"),
            "{}",
            note.diagnosis
        );
    }

    /// [`mismatch_rows`] for one pair, with the `error` the writer records.
    fn mismatch_row(ns: &str, sub: &str, error: &str) -> String {
        mismatch_rows(&[(ns, sub)]).replace(
            "\"binaryVersion\"",
            &format!("\"error\":\"{error}\",\"binaryVersion\""),
        )
    }

    // cameronsjo/cadence-hooks#2063: a bad argument typed by hand is not a
    // plugin fault when the plugins reach that hook only through a group.
    #[test]
    fn failopen_findings_hand_typed_bad_argument_is_a_note_when_only_a_group_wires_it() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("failopen.jsonl"),
            mismatch_row("cadence", "platform-drift", "UnknownArgument"),
        )
        .unwrap();
        let wiring = r#"run-cadence-hooks.sh group cadence/platform-drift="2.1.358""#;
        let findings = failopen_findings_with_wiring(
            tmp.path(),
            WEEK,
            SystemTime::now(),
            "1.0.0",
            Some(wiring),
            false,
        );
        assert_eq!(findings.len(), 1, "one note, no warning");
        let f = &findings[0];
        assert_eq!(f.severity, Severity::Note);
        assert_eq!(f.blocker, Blocker::No);
        assert!(
            f.diagnosis.contains("cadence platform-drift"),
            "{}",
            f.diagnosis
        );
        assert!(f.diagnosis.contains("argument"), "{}", f.diagnosis);
        assert!(
            !f.diagnosis.contains("unknown subcommand"),
            "{}",
            f.diagnosis
        );
    }

    // `cadence-hooks cadence --typo` names no hook, so the note must not say
    // this binary has it.
    #[test]
    fn failopen_findings_flag_in_the_hook_position_is_an_unknown_subcommand() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("failopen.jsonl"),
            mismatch_row("cadence", "--typo", "UnknownArgument"),
        )
        .unwrap();
        let findings = failopen_findings_with_wiring(
            tmp.path(),
            WEEK,
            SystemTime::now(),
            "1.0.0",
            Some("nothing wired here"),
            false,
        );
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].diagnosis.contains("unknown subcommand"),
            "{}",
            findings[0].diagnosis
        );
    }

    // A plugin that passes an argument this build lacks is a real skew, and so
    // is a group member the build does not know.
    #[test]
    fn failopen_findings_wired_bad_argument_and_unknown_group_member_still_warn() {
        for (error, wiring, says) in [
            (
                "UnknownArgument",
                "run-cadence-hooks.sh lab gate --new-flag",
                "does not accept the arguments passed to: lab gate",
            ),
            (
                "group member",
                "run-cadence-hooks.sh group lab/gate",
                "does not recognize: lab gate",
            ),
            (
                "InvalidSubcommand",
                "run-cadence-hooks.sh group lab/gate",
                "does not recognize: lab gate",
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            fs::write(
                tmp.path().join("failopen.jsonl"),
                mismatch_row("lab", "gate", error),
            )
            .unwrap();
            let findings = failopen_findings_with_wiring(
                tmp.path(),
                WEEK,
                SystemTime::now(),
                "1.0.0",
                Some(wiring),
                false,
            );
            assert_eq!(findings.len(), 1, "{error}");
            let f = &findings[0];
            assert_eq!(f.severity, Severity::Warning, "{error}");
            assert_eq!(f.blocker, Blocker::YesUpgrade, "{error}");
            assert!(f.diagnosis.contains(says), "{error}: {}", f.diagnosis);
        }
    }

    // One row that says the hook is unknown outweighs any that say its
    // arguments were refused.
    #[test]
    fn failopen_findings_mixed_rows_for_one_pair_keep_the_group_spelling() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("failopen.jsonl"),
            mismatch_row("lab", "gate", "UnknownArgument")
                + &mismatch_row("lab", "gate", "group member"),
        )
        .unwrap();
        let findings = failopen_findings_with_wiring(
            tmp.path(),
            WEEK,
            SystemTime::now(),
            "1.0.0",
            Some("run-cadence-hooks.sh group lab/gate"),
            false,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
    }

    // The pair list stops at four. When it is full, an unnamed fifth pair may
    // be the wired one, so the warning stays even if every named pair is ad hoc.
    #[test]
    fn failopen_findings_version_mismatch_capped_list_keeps_the_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let rows = mismatch_rows(&[
            ("a", "one"),
            ("b", "two"),
            ("c", "three"),
            ("d", "four"),
            ("z", "wired"),
        ]);
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();

        let findings = failopen_findings_with_wiring(
            tmp.path(),
            WEEK,
            SystemTime::now(),
            "1.0.0",
            Some("run-cadence-hooks.sh z wired"),
            false,
        );
        assert!(
            findings.iter().any(|f| f.severity == Severity::Warning),
            "a capped list must not clear the skew warning"
        );
    }

    // No wiring collected (the cache-walk fallback): the old claim stands.
    #[test]
    fn failopen_findings_version_mismatch_without_wiring_keeps_the_old_claim() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("failopen.jsonl"),
            mismatch_rows(&[("session", "list")]),
        )
        .unwrap();
        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert!(findings[0].diagnosis.contains("session list"));
        assert_eq!(
            findings[0].blocker,
            Blocker::No,
            "without wiring a hand-typed pair looks wired, so it must not block"
        );
    }

    // A row with no pair is unclassified: it could be the wired invocation,
    // so named ad hoc pairs beside it must not clear the warning (CodeRabbit
    // on #1012).
    #[test]
    fn failopen_findings_version_mismatch_unpaired_row_keeps_the_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let mut rows = mismatch_rows(&[("session", "list")]);
        rows.push_str(&format!(
            "{{\"reason\":\"version_mismatch\",\"namespace\":\"--bogus\",\
             \"subcommand\":null,\"binaryVersion\":\"1.0.0\",\"ts\":\"{ts}\"}}\n"
        ));
        fs::write(tmp.path().join("failopen.jsonl"), rows).unwrap();

        let findings = failopen_findings_with_wiring(
            tmp.path(),
            WEEK,
            SystemTime::now(),
            "1.0.0",
            Some("nothing wired here"),
            false,
        );
        assert!(
            findings.iter().any(|f| f.severity == Severity::Warning),
            "an unpaired row must keep the skew warning"
        );
        assert!(findings.iter().any(|f| f.severity == Severity::Note));
    }

    // Partial wiring could call a wired pair ad hoc, so a read error other
    // than a missing file gives up on wiring instead (CodeRabbit on #1012).
    #[test]
    fn collect_wiring_gives_up_on_an_unreadable_file_but_skips_a_missing_one() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        fs::create_dir_all(&config).unwrap();
        // No settings.json at all: skipped.
        assert_eq!(collect_wiring(&[], &config, None).as_deref(), Some(""));
        // A directory where the file should be cannot be read as text.
        fs::create_dir_all(config.join("settings.json")).unwrap();
        assert_eq!(collect_wiring(&[], &config, None), None);
    }

    #[test]
    fn collect_wiring_reads_plugin_hooks_and_both_settings_scopes() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin = tmp.path().join("plugin");
        fs::create_dir_all(plugin.join("hooks")).unwrap();
        fs::write(plugin.join("hooks/hooks.json"), "from-plugin").unwrap();
        let config = tmp.path().join("config");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("settings.json"), "from-user").unwrap();
        let project = tmp.path().join("project");
        fs::create_dir_all(project.join(".claude")).unwrap();
        fs::write(project.join(".claude/settings.json"), "from-project").unwrap();
        fs::write(project.join(".claude/settings.local.json"), "from-local").unwrap();

        let installs = vec![("p@m".to_string(), plugin)];
        let wiring = collect_wiring(&installs, &config, Some(&project)).expect("all readable");
        for part in ["from-plugin", "from-user", "from-project", "from-local"] {
            assert!(wiring.contains(part), "missing {part}: {wiring}");
        }
    }

    // A row set with no namespace/subcommand (a bare invocation) must degrade
    // to the old generic guidance rather than rendering an empty clause.
    #[test]
    fn failopen_findings_version_mismatch_without_pairs_stays_generic() {
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_core::time::utc_timestamp();
        let row = format!(
            r#"{{"reason":"version_mismatch","namespace":null,"subcommand":null,"binaryVersion":"1.0.0","ts":"{ts}"}}"#
        );
        fs::write(tmp.path().join("failopen.jsonl"), format!("{row}\n")).unwrap();

        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 1);
        assert!(
            !findings[0].diagnosis.contains("does not recognize"),
            "no dangling clause: {}",
            findings[0].diagnosis
        );
        assert!(findings[0].remediation.contains("cadence-hooks list"));
    }

    #[test]
    fn failopen_findings_outside_window_excluded() {
        let tmp = tempfile::tempdir().unwrap();
        let row = r#"{"reason":"panic","namespace":null,"subcommand":null,"binaryVersion":"1.0.0","ts":"2000-01-01T00:00:00Z"}"#;
        fs::write(tmp.path().join("failopen.jsonl"), format!("{row}\n")).unwrap();

        assert!(failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0").is_empty());
    }

    #[test]
    fn a_lost_ledger_row_is_a_warning_that_names_the_ledger() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("skills.jsonl")).unwrap();
        assert!(!cadence_hooks_metrics::append_row(
            tmp.path(),
            "skills.jsonl",
            &serde_json::json!({})
        ));
        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].blocker, Blocker::No);
        assert_eq!(findings[0].snippet, "ledger_write_failed: 1");
        assert!(findings[0].diagnosis.contains("append to skills.jsonl:"));
        assert!(findings[0].remediation.contains("ledger_write_failed"));
    }

    #[test]
    fn a_metrics_path_that_cannot_be_written_is_a_warning() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(metrics_write_findings(tmp.path()).is_empty());
        let file = tmp.path().join("metrics");
        std::fs::write(&file, "").unwrap();
        let findings = metrics_write_findings(&file);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].blocker, Blocker::No);
        assert!(findings[0].diagnosis.contains("is not a directory"));
    }

    #[test]
    fn failopen_findings_leave_schema_drift_to_health() {
        let tmp = tempfile::tempdir().unwrap();
        let ts = cadence_hooks_metrics::common::utc_timestamp();
        let row = format!(
            r#"{{"reason":"schema_drift","namespace":"cadence","subcommand":"git-safety","toolName":"Bash","field":"description","binaryVersion":"1.0.0","ts":"{ts}"}}"#
        );
        fs::write(tmp.path().join("failopen.jsonl"), format!("{row}\n")).unwrap();

        // One owner per signal: `health_skew_findings` reports it (#1741).
        let findings = failopen_findings(tmp.path(), WEEK, SystemTime::now(), "1.0.0");
        assert!(findings.is_empty(), "{} finding(s)", findings.len());
    }

    #[test]
    fn ledger_canary_findings_surface_splits_and_zero_row_ledgers() {
        let root = tempfile::tempdir().unwrap();
        let active = root.path().join("cadence/metrics");
        let legacy = root.path().join("metrics");
        fs::create_dir_all(&active).unwrap();
        fs::create_dir_all(&legacy).unwrap();

        let ts = cadence_hooks_metrics::common::utc_timestamp();
        fs::write(
            active.join("sessions.jsonl"),
            format!(r#"{{"ts":"{ts}","unpricedModels":["claude-future-9"]}}"#) + "\n",
        )
        .unwrap();
        fs::write(active.join("commits.jsonl"), "").unwrap();
        fs::write(
            legacy.join("sessions.jsonl"),
            format!(r#"{{"ts":"{ts}"}}"#) + "\n",
        )
        .unwrap();

        let findings = ledger_canary_findings(&active, Some(&legacy), WEEK, SystemTime::now());
        // Unpriced models are `health_skew_findings`' signal, not the canary's.
        assert_eq!(findings.len(), 2, "expected 2 canary warnings");
        assert!(findings.iter().any(
            |f| f.snippet.contains("zero-row ledgers") && f.diagnosis.contains("commits.jsonl")
        ));
        assert!(
            findings
                .iter()
                .any(|f| f.snippet.contains("legacy metrics writes")
                    && f.diagnosis.contains("sessions.jsonl"))
        );
        assert!(!findings.iter().any(|f| f.snippet.contains("unpriced")));
    }

    // ── extract_invocation table tests ──────────────────────────────────────

    #[test]
    fn detects_single_quoted_braced_envvar() {
        let cmd = r#"'${CLAUDE_PLUGIN_ROOT}/hooks/run.sh' arg"#;
        let span = detect_single_quoted_envvar(cmd).expect("should detect");
        assert!(span.starts_with("'${CLAUDE_PLUGIN_ROOT}"), "span: {span}");
        assert!(span.ends_with('\''), "span: {span}");
    }

    #[test]
    fn detects_single_quoted_bare_envvar() {
        let cmd = r#"'$CLAUDE_PLUGIN_ROOT' arg"#;
        let span = detect_single_quoted_envvar(cmd).expect("should detect");
        assert!(span.contains("CLAUDE_PLUGIN_ROOT"), "span: {span}");
    }

    #[test]
    fn does_not_flag_double_quoted_envvar() {
        let cmd = r#""${CLAUDE_PLUGIN_ROOT}/hooks/run.sh" arg"#;
        assert_eq!(detect_single_quoted_envvar(cmd), None);
    }

    #[test]
    fn does_not_flag_unquoted_envvar() {
        let cmd = "${CLAUDE_PLUGIN_ROOT}/hooks/run.sh arg";
        assert_eq!(detect_single_quoted_envvar(cmd), None);
    }

    #[test]
    fn does_not_flag_literal_dollar_in_single_quotes() {
        let cmd = "echo '$5 charge'";
        assert_eq!(detect_single_quoted_envvar(cmd), None);
    }

    fn group_findings(cmd: &str) -> Vec<String> {
        group_members(cmd)
            .expect("a group entry")
            .iter()
            .filter_map(|m| judge_group_member(m, InstallChannel::Unknown))
            .map(|d| d.diagnosis)
            .collect()
    }

    #[test]
    fn group_members_are_listed_up_to_shell_syntax() {
        let cmd = r#""${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" group cadence/terminology guardrails/warn-main-branch 2>/dev/null || true"#;
        assert_eq!(
            group_members(cmd),
            Some(vec![
                "cadence/terminology".to_string(),
                "guardrails/warn-main-branch".to_string()
            ])
        );
        assert_eq!(group_members("cadence-hooks cadence terminology"), None);
        assert_eq!(group_members("echo hi"), None);
    }

    #[test]
    fn a_clean_group_has_no_findings() {
        assert!(
            group_findings("cadence-hooks group cadence/terminology guardrails/warn-main-branch")
                .is_empty()
        );
    }

    #[test]
    fn a_lifecycle_group_with_a_quoted_baseline_option_has_no_findings() {
        assert!(
            group_findings(
                r#"cadence-hooks group cadence/platform-drift="${CLAUDE_PLUGIN_ROOT}/config/platform-baseline.json" session/start session/backstop-warn"#
            )
            .is_empty()
        );
        assert!(
            group_findings("cadence-hooks group session/end session/backstop-record").is_empty()
        );
        assert!(
            group_findings("cadence-hooks group metrics/warn-stale metrics/log-session-start")
                .is_empty()
        );
        // An unbalanced quote on the value is still a quoting problem.
        let findings = group_findings(
            r#"cadence-hooks group cadence/platform-drift="/x/b.json session/start"#,
        );
        assert!(!findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn group_member_problems_are_each_reported() {
        let findings = group_findings(
            r#"cadence-hooks group cadence/terminology cadence/retired-hook bogus metrics/log-commit --fast "cadence/git-safety cadence/env-vars""#,
        );
        assert_eq!(findings.len(), 6, "{findings:#?}");
        assert!(
            findings[0].contains("not present in this binary"),
            "{}",
            findings[0]
        );
        assert!(
            findings[1].contains("not in <namespace>/<hook> form"),
            "{}",
            findings[1]
        );
        assert!(findings[2].contains("lifecycle logger"), "{}", findings[2]);
        assert!(findings[3].contains("takes no flags"), "{}", findings[3]);
        assert!(findings[4].contains("quoting"), "{}", findings[4]);
        assert!(findings[5].contains("quoting"), "{}", findings[5]);
    }

    /// A bypass-exempt hook in a group goes silent under CADENCE_BYPASS (the
    /// gate exits before the group runs), so doctor flags it as wiring.
    #[test]
    fn a_bypass_exempt_group_member_is_flagged() {
        let findings =
            group_findings("cadence-hooks group guardrails/enforcement-status session/start");
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert!(
            findings[0].contains("guardrails/enforcement-status")
                && findings[0].contains("CADENCE_BYPASS"),
            "{}",
            findings[0]
        );
    }

    /// An asyncRewake hook in a group would hold the group for its wait and
    /// never wake Claude, so doctor flags it as wiring.
    #[test]
    fn an_async_rewake_group_member_is_flagged() {
        let findings = group_findings(
            "cadence-hooks group guardrails/verify-pr-autoclose-wait guardrails/verify-pr-autoclose",
        );
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert!(
            findings[0].contains("guardrails/verify-pr-autoclose-wait")
                && findings[0].contains("asyncRewake"),
            "{}",
            findings[0]
        );
    }

    // ── extract_invocation table tests ──────────────────────────────────────

    #[test]
    fn extract_invocation_quoted_namespace_and_subcommand() {
        // Quoted namespace/subcommand tokens must be unquoted before the
        // registry lookup, or doctor emits a spurious mismatch warning.
        let cmd = r#""${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" "cadence" 'terminology'"#;
        assert_eq!(
            extract_invocation(cmd),
            Some(("cadence".into(), "terminology".into()))
        );
    }

    #[test]
    fn extract_invocation_double_quoted_wrapper() {
        let cmd = r#""${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" guardrails guard-gh-write"#;
        assert_eq!(
            extract_invocation(cmd),
            Some(("guardrails".into(), "guard-gh-write".into()))
        );
    }

    #[test]
    fn extract_invocation_single_quoted_wrapper() {
        // Single-quoted — still parse; expansion bug is reported separately.
        let cmd = r#"'${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh' cadence terminology"#;
        assert_eq!(
            extract_invocation(cmd),
            Some(("cadence".into(), "terminology".into()))
        );
    }

    #[test]
    fn extract_invocation_unquoted_wrapper() {
        let cmd = "${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh metrics snapshot";
        assert_eq!(
            extract_invocation(cmd),
            Some(("metrics".into(), "snapshot".into()))
        );
    }

    #[test]
    fn extract_invocation_direct_binary() {
        let cmd = "cadence-hooks guardrails guard-push-remote";
        assert_eq!(
            extract_invocation(cmd),
            Some(("guardrails".into(), "guard-push-remote".into()))
        );
    }

    #[test]
    fn extract_invocation_absolute_path_binary() {
        let cmd = "/opt/homebrew/bin/cadence-hooks rules security-patterns";
        assert_eq!(
            extract_invocation(cmd),
            Some(("rules".into(), "security-patterns".into()))
        );
    }

    #[test]
    fn extract_invocation_trailing_args_ignored() {
        let cmd = "/opt/homebrew/bin/cadence-hooks metrics log-commit --prices /x.json";
        assert_eq!(
            extract_invocation(cmd),
            Some(("metrics".into(), "log-commit".into()))
        );
    }

    #[test]
    fn extract_invocation_none_for_unrelated_command() {
        assert_eq!(extract_invocation("echo hello world"), None);
        assert_eq!(extract_invocation("git push origin main"), None);
    }

    #[test]
    fn extract_invocation_none_for_single_token_invocation() {
        // cadence-hooks list — only one arg, no subcommand pair
        assert_eq!(extract_invocation("cadence-hooks list"), None);
    }

    // ── find_line_number tests ───────────────────────────────────────────────

    #[test]
    fn find_line_number_handles_json_escaped_quotes() {
        // The needle is the serde-decoded command; the haystack is raw JSON
        // where inner double quotes are backslash-escaped. The dominant real
        // command form ("${CLAUDE_PLUGIN_ROOT}/..." ns sub) contains quotes,
        // so a literal substring search never matches it.
        let raw = r#"{
  "hooks": {
    "PreToolUse": [{
      "hooks": [{ "command": "\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" guardrails guard-push-remote" }]
    }]
  }
}"#;
        let decoded =
            r#""${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" guardrails guard-push-remote"#;
        assert_eq!(find_line_number(raw, decoded), Some(4));
    }

    #[test]
    fn find_line_number_still_matches_unquoted_needle() {
        let raw = "line one\nline two has needle\nline three";
        assert_eq!(find_line_number(raw, "needle"), Some(2));
    }

    // ── manifest-driven scan (installed_plugins.json) ────────────────────────

    #[test]
    fn manifest_install_paths_reads_v2_schema() {
        let tmp = tempfile::tempdir().unwrap();
        let install_dir = tmp.path().join("cache/workbench/cadence-guardrails/abc123");
        fs::create_dir_all(&install_dir).unwrap();

        let manifest = tmp.path().join("installed_plugins.json");
        let manifest_json = format!(
            r#"{{
  "version": 2,
  "plugins": {{
    "cadence-guardrails@workbench": [
      {{
        "scope": "user",
        "installPath": {install_path},
        "version": "abc123"
      }}
    ]
  }}
}}"#,
            install_path = serde_json::to_string(install_dir.to_str().unwrap()).unwrap()
        );
        fs::write(&manifest, manifest_json).unwrap();

        let paths = manifest_install_paths(&manifest).expect("should parse v2 manifest");
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].0, "cadence-guardrails@workbench");
        assert_eq!(paths[0].1, install_dir);
    }

    #[test]
    fn manifest_install_paths_none_for_missing_file() {
        assert!(manifest_install_paths(Path::new("/nonexistent/manifest.json")).is_none());
    }

    #[test]
    fn manifest_install_paths_none_for_invalid_json() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest = tmp.path().join("installed_plugins.json");
        fs::write(&manifest, "{ not json").unwrap();
        assert!(manifest_install_paths(&manifest).is_none());
    }

    // ── rules drift (cameronsjo/cadence#1339) ────────────────────────────────

    const PINNED_RULES: &str = "# Cadence Rules\n\n<!-- managed by cadence -->\n\n- pinned rule\n";
    const DRIFTED_RULES: &str = "# Cadence Rules\n\n<!-- managed by cadence -->\n\n- old rule\n";

    /// A config dir with `deployed` at the deployed path (skipped when `None`)
    /// and one install dir per `sources` entry, each shipping that text at
    /// the source path (skipped when `None`).
    fn rules_fixture(
        tmp: &Path,
        deployed: Option<&str>,
        sources: &[Option<&str>],
    ) -> (PathBuf, Vec<(String, PathBuf)>) {
        let config = tmp.join("cfg");
        fs::create_dir_all(&config).unwrap();
        if let Some(text) = deployed {
            let path = config.join(CADENCE_RULES_DEPLOYED);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        let installs = sources
            .iter()
            .enumerate()
            .map(|(i, source)| {
                let dir = tmp.join(format!("cache/workbench/cadence/v{i}"));
                fs::create_dir_all(&dir).unwrap();
                if let Some(text) = source {
                    let path = dir.join(CADENCE_RULES_SOURCE);
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    fs::write(path, text).unwrap();
                }
                ("cadence@workbench".to_string(), dir)
            })
            .collect();
        (config, installs)
    }

    type Installs = Vec<(String, PathBuf)>;

    fn rule_tree_fixture(
        tmp: &Path,
        deployed: &[(&str, &str)],
        cadence_src: &[(&str, &str)],
        workbench_src: &[(&str, &str)],
    ) -> (PathBuf, Installs, Installs) {
        let put = |root: &Path, files: &[(&str, &str)]| {
            for (rel, text) in files {
                let path = root.join(rel);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
        };
        let config = tmp.join("cfg");
        fs::create_dir_all(&config).unwrap();
        put(&config.join("rules"), deployed);
        let cad = tmp.join("cache/workbench/cadence/v0");
        let wb = tmp.join("cache/workbench/cadence-rules/v0");
        fs::create_dir_all(&cad).unwrap();
        fs::create_dir_all(&wb).unwrap();
        put(&cad.join("rules"), cadence_src);
        put(&wb.join("rules"), workbench_src);
        (
            config,
            vec![("cadence@workbench".to_string(), cad)],
            vec![("cadence-rules@workbench".to_string(), wb)],
        )
    }

    fn tree_findings(
        config: &Path,
        cad: &[(String, PathBuf)],
        wb: &[(String, PathBuf)],
    ) -> Vec<Finding> {
        rules_tree_drift_findings(config, &|plugin| match plugin {
            "cadence" => cad.to_vec(),
            _ => wb.to_vec(),
        })
    }

    #[test]
    fn workbench_rules_are_compared_with_the_merged_cadence_plugin() {
        // No `cadence-rules` install is left once it merged into `cadence`.
        let tmp = tempfile::tempdir().unwrap();
        let (config, cad, _) = rule_tree_fixture(
            tmp.path(),
            &[("workbench/git-workflow.md", "old\n")],
            &[("user/git-workflow.md", "old\nnew\n")],
            &[],
        );
        let findings = tree_findings(&config, &cad, &[]);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].remediation.contains("install-rules"));
    }

    #[test]
    fn classify_rule_drift_table() {
        let cases: &[(&str, &str, &str, Option<RuleDrift>)] = &[
            ("identical", "a\nb\n", "a\nb\n", None),
            ("whitespace only", "a\n\nb\n", "a\nb  \n", None),
            ("reordered", "b\na\n", "a\nb\n", None),
            (
                "upstream added",
                "a\n",
                "a\nb\n",
                Some(RuleDrift::UpstreamAhead),
            ),
            (
                "deployed added",
                "a\nb\n",
                "a\n",
                Some(RuleDrift::DeployedAhead),
            ),
            ("both", "a\nx\n", "a\ny\n", Some(RuleDrift::Diverged)),
        ];
        for (name, deployed, upstream, want) in cases {
            assert_eq!(classify_rule_drift(deployed, upstream), *want, "{name}");
        }
    }

    #[test]
    fn rules_tree_drift_directions_are_reported_per_surface() {
        let tmp = tempfile::tempdir().unwrap();
        let (config, cad, wb) = rule_tree_fixture(
            tmp.path(),
            &[
                ("workbench/git-workflow.md", "a\n"),
                ("workbench/languages/rust.md", "a\nlocal\n"),
                ("workbench/mermaid.md", "a\nx\n"),
                ("workbench/same.md", "same\n"),
                ("workbench/languages/machine-only.md", "mine\n"),
                ("cadence/extra.md", "a\n"),
            ],
            &[("extra.md", "a\nnew\n")],
            &[
                ("user/git-workflow.md", "a\nb\n"),
                ("project/languages/rust.md", "a\n"),
                ("project/mermaid.md", "a\ny\n"),
                ("user/same.md", "same\n"),
                ("project/dockerfile.md", "never deployed\n"),
            ],
        );
        let findings = tree_findings(&config, &cad, &wb);
        let joined: Vec<String> = findings
            .iter()
            .map(|f| format!("{} | {}", f.plugin, f.diagnosis))
            .collect();
        assert_eq!(findings.len(), 4, "{joined:#?}");
        let has = |needles: &[&str]| {
            joined
                .iter()
                .any(|line| needles.iter().all(|n| line.contains(n)))
        };
        assert!(has(&[
            "cadence-rules@workbench",
            "behind the pinned cadence-rules plugin",
            "git-workflow.md"
        ]));
        assert!(has(&["edited", "languages/rust.md"]));
        assert!(has(&["diverged", "mermaid.md"]));
        assert!(has(&["cadence@workbench", "behind", "extra.md"]));
        for f in &findings {
            assert_eq!(f.severity, Severity::Warning);
            assert_eq!(f.blocker, Blocker::No);
            assert!(
                !f.diagnosis.contains("machine-only"),
                "local-only is exempt"
            );
            assert!(!f.diagnosis.contains("dockerfile"), "undeployed is exempt");
            assert!(!f.diagnosis.contains("same.md"));
        }
        let ahead = findings
            .iter()
            .find(|f| f.diagnosis.contains("edited"))
            .unwrap();
        assert!(
            ahead.remediation.contains("re-add"),
            "{}",
            ahead.remediation
        );
    }

    #[test]
    fn rules_tree_drift_is_quiet_when_dir_or_cache_absent() {
        let tmp = tempfile::tempdir().unwrap();
        // No rules dir at all.
        let (config, cad, wb) = rule_tree_fixture(tmp.path(), &[], &[("x.md", "a\n")], &[]);
        assert!(tree_findings(&config, &cad, &wb).is_empty());
        // Deployed rules but no installs / empty cache.
        let (config, _, _) = rule_tree_fixture(tmp.path(), &[("workbench/x.md", "a\n")], &[], &[]);
        assert!(tree_findings(&config, &[], &[]).is_empty());
        // Nonexistent config dir.
        assert!(tree_findings(&tmp.path().join("nope"), &[], &[]).is_empty());
    }

    #[test]
    fn rules_tree_drift_never_mutates_and_leaves_single_file_check_its_file() {
        let tmp = tempfile::tempdir().unwrap();
        let (config, cad, wb) = rule_tree_fixture(
            tmp.path(),
            &[("cadence/cadence-rules.md", "old\n")],
            &[("cadence-rules.md", "new\n")],
            &[],
        );
        assert!(tree_findings(&config, &cad, &wb).is_empty());
        let after = fs::read_to_string(config.join("rules/cadence/cadence-rules.md")).unwrap();
        assert_eq!(after, "old\n");
    }

    #[test]
    fn rules_tree_drift_caps_named_files() {
        let tmp = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..10).map(|i| format!("r{i}.md")).collect();
        let dep: Vec<(String, &str)> = names
            .iter()
            .map(|n| (format!("workbench/{n}"), "a\n"))
            .collect();
        let src: Vec<(String, &str)> = names
            .iter()
            .map(|n| (format!("user/{n}"), "a\nb\n"))
            .collect();
        let dep_ref: Vec<(&str, &str)> = dep.iter().map(|(a, b)| (a.as_str(), *b)).collect();
        let src_ref: Vec<(&str, &str)> = src.iter().map(|(a, b)| (a.as_str(), *b)).collect();
        let (config, cad, wb) = rule_tree_fixture(tmp.path(), &dep_ref, &[], &src_ref);
        let findings = tree_findings(&config, &cad, &wb);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].diagnosis.starts_with("10 deployed"));
        assert!(findings[0].diagnosis.contains("+4 more"));
    }

    #[test]
    fn rules_drift_identical_copy_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let (config, installs) =
            rules_fixture(tmp.path(), Some(PINNED_RULES), &[Some(PINNED_RULES)]);
        assert!(rules_drift_finding(&config, &installs).is_none());
    }

    #[test]
    fn rules_drift_differing_copy_warns_with_both_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let (config, installs) =
            rules_fixture(tmp.path(), Some(DRIFTED_RULES), &[Some(PINNED_RULES)]);
        let finding = rules_drift_finding(&config, &installs).expect("drift must warn");
        assert_eq!(finding.severity, Severity::Warning);
        assert_eq!(finding.plugin, "cadence@workbench");
        assert_eq!(finding.file, config.join(CADENCE_RULES_DEPLOYED));
        assert_eq!(finding.snippet, CADENCE_RULES_DEPLOYED);
        let pinned = installs[0].1.join(CADENCE_RULES_SOURCE);
        let deployed = config.join(CADENCE_RULES_DEPLOYED);
        for needle in [
            pinned.to_string_lossy().as_ref(),
            deployed.to_string_lossy().as_ref(),
            "/cadence:setup-cadence",
            "back-sync",
            // `--` ends diff's options, so a path starting with `-` stays a path.
            "`diff -- '",
        ] {
            assert!(
                finding.remediation.contains(needle),
                "remediation must name {needle}: {}",
                finding.remediation
            );
        }
        // Judge the prose, not the path: a macOS tempdir sits under
        // `/var/folders/`, which contains "older".
        let prose = finding
            .diagnosis
            .replace(pinned.to_string_lossy().as_ref(), "");
        assert!(prose.contains("differ"), "{}", finding.diagnosis);
        assert!(!prose.contains("older"), "{}", finding.diagnosis);
    }

    #[test]
    fn rules_drift_missing_deployed_file_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let (config, installs) = rules_fixture(tmp.path(), None, &[Some(PINNED_RULES)]);
        assert!(rules_drift_finding(&config, &installs).is_none());
    }

    #[test]
    fn rules_drift_install_without_rules_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let (config, installs) = rules_fixture(tmp.path(), Some(DRIFTED_RULES), &[None]);
        assert!(rules_drift_finding(&config, &installs).is_none());
    }

    #[test]
    fn rules_drift_match_on_second_install_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let (config, installs) = rules_fixture(
            tmp.path(),
            Some(PINNED_RULES),
            &[Some(DRIFTED_RULES), Some(PINNED_RULES)],
        );
        assert!(rules_drift_finding(&config, &installs).is_none());
    }

    #[test]
    fn rules_drift_without_managed_marker_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let owned = "# My Rules\n\n- my own rule\n";
        assert!(!owned.contains(CADENCE_RULES_MANAGED_MARKER));
        let (config, installs) = rules_fixture(tmp.path(), Some(owned), &[Some(PINNED_RULES)]);
        assert!(rules_drift_finding(&config, &installs).is_none());
    }

    #[test]
    fn rules_drift_directory_at_deployed_path_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let (config, installs) = rules_fixture(tmp.path(), None, &[Some(PINNED_RULES)]);
        fs::create_dir_all(config.join(CADENCE_RULES_DEPLOYED)).unwrap();
        assert!(rules_drift_finding(&config, &installs).is_none());
    }

    #[test]
    fn user_scope_installs_matches_exact_plugin_at_user_scope() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest = tmp.path().join("installed_plugins.json");
        fs::write(
            &manifest,
            r#"{
  "version": 2,
  "plugins": {
    "cadence@workbench": [
      { "scope": "user", "installPath": "/c/user" },
      { "scope": "project", "projectPath": "/p", "installPath": "/c/project" }
    ],
    "cadence@other": [ { "scope": "user", "installPath": "/c/other" } ],
    "cadence-rules@workbench": [ { "scope": "user", "installPath": "/c/rules" } ],
    "cadence-forge@x": [ { "scope": "user", "installPath": "/c/forge" } ]
  }
}"#,
        )
        .unwrap();
        let mut got = user_scope_installs(&manifest, "cadence");
        got.sort();
        assert_eq!(
            got,
            vec![
                ("cadence@other".to_string(), PathBuf::from("/c/other")),
                ("cadence@workbench".to_string(), PathBuf::from("/c/user")),
            ]
        );
    }

    #[test]
    fn user_scope_installs_empty_on_missing_or_invalid_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest = tmp.path().join("installed_plugins.json");
        assert!(user_scope_installs(&manifest, "cadence").is_empty());
        fs::write(&manifest, "{ not json").unwrap();
        assert!(user_scope_installs(&manifest, "cadence").is_empty());
    }

    // ── dir_size_bytes ───────────────────────────────────────────────────────

    #[test]
    fn dir_size_bytes_sums_known_content() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("a.txt"), "12345").unwrap(); // 5 bytes
        let sub = tmp.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("b.txt"), "1234567890").unwrap(); // 10 bytes

        assert_eq!(dir_size_bytes(tmp.path()), 15);
    }

    #[test]
    #[cfg(unix)]
    fn measure_dir_says_when_a_subdir_could_not_be_read() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("a.txt"), "12345").unwrap();
        let sub = tmp.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        assert!(measure_dir(tmp.path()).complete);

        fs::set_permissions(&sub, fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads it anyway, and then there is nothing to test.
        let unreadable = fs::read_dir(&sub).is_err();
        let measured = measure_dir(tmp.path());
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(measured.bytes, 5);
        assert_eq!(measured.complete, !unreadable);
    }

    #[test]
    fn dir_size_bytes_missing_dir_is_zero() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        assert_eq!(dir_size_bytes(&missing), 0);
    }

    #[test]
    #[cfg(unix)]
    fn dir_size_bytes_symlinked_top_level_dir_is_zero() {
        // A symlinked `dir` argument must return 0 rather than following the
        // link and summing whatever it points at (e.g. `$HOME` or `/`).
        let tmp = tempfile::tempdir().unwrap();
        let real_target = tmp.path().join("real-target");
        fs::create_dir_all(&real_target).unwrap();
        fs::write(real_target.join("file"), "some content here").unwrap();

        let link = tmp.path().join("link-to-target");
        std::os::unix::fs::symlink(&real_target, &link).unwrap();

        assert_eq!(dir_size_bytes(&link), 0);
        // Sanity: the real target itself does report nonzero.
        assert!(dir_size_bytes(&real_target) > 0);
    }

    // ── orphan_findings ──────────────────────────────────────────────────────

    #[test]
    fn orphan_findings_flags_siblings_of_pinned_version() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_dir = tmp.path().join("mp/plugin");
        for sha in ["sha1", "sha2", "sha3"] {
            let dir = plugin_dir.join(sha);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("marker"), "x").unwrap();
        }
        let pinned = vec![("plugin@mp".to_string(), plugin_dir.join("sha2"))];

        let findings = orphan_findings(
            &pinned,
            false,
            tmp.path(),
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
            &mut OrphanSizes::default(),
        );
        let orphan_finding = findings
            .iter()
            .find(|f| f.diagnosis.contains("orphaned"))
            .expect("should report orphans");
        assert!(
            orphan_finding.diagnosis.contains("2 orphaned"),
            "diagnosis: {}",
            orphan_finding.diagnosis
        );
    }

    /// The remediation must name the command that actually prunes.
    ///
    /// It previously named a skill with no plugin-cache handling of any kind
    /// (cadence-hooks#803), and nothing in the suite could observe that — a
    /// remediation pointing at the wrong tool is invisible in both directions,
    /// so it could rot again with no red anywhere. This is the assertion that
    /// makes the recurrence detectable.
    #[test]
    fn orphan_finding_remediation_names_the_prune_command() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_dir = tmp.path().join("mp/plugin");
        for sha in ["sha1", "sha2"] {
            let dir = plugin_dir.join(sha);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("marker"), "x").unwrap();
        }
        let pinned = vec![("plugin@mp".to_string(), plugin_dir.join("sha2"))];

        let findings = orphan_findings(
            &pinned,
            false,
            tmp.path(),
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
            &mut OrphanSizes::default(),
        );
        let orphan_finding = findings
            .iter()
            .find(|f| f.diagnosis.contains("orphaned"))
            .expect("should report orphans");

        assert!(
            orphan_finding
                .remediation
                .contains("cadence-hooks doctor --prune"),
            "remediation must name the command that does the work, got: {}",
            orphan_finding.remediation
        );
        assert!(
            orphan_finding.remediation.contains("--apply"),
            "remediation must distinguish the dry run from the removal, got: {}",
            orphan_finding.remediation
        );
    }

    #[test]
    fn orphan_findings_missing_pinned_dir_is_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("mp/plugin/sha-gone");
        let pinned = vec![("plugin@mp".to_string(), missing)];

        let findings = orphan_findings(
            &pinned,
            false,
            tmp.path(),
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
            &mut OrphanSizes::default(),
        );
        assert_eq!(findings.len(), 1);
        assert!(findings[0].diagnosis.contains("missing or empty"));
    }

    #[test]
    fn orphan_findings_only_pinned_dir_present_is_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_dir = tmp.path().join("mp/plugin");
        let pinned_dir = plugin_dir.join("sha1");
        fs::create_dir_all(&pinned_dir).unwrap();
        fs::write(pinned_dir.join("marker"), "x").unwrap();
        let pinned = vec![("plugin@mp".to_string(), pinned_dir)];

        assert!(
            orphan_findings(
                &pinned,
                false,
                tmp.path(),
                &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
                &mut OrphanSizes::default(),
            )
            .is_empty()
        );
    }

    #[test]
    fn orphan_findings_quiet_suppresses_orphan_count_but_not_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_dir = tmp.path().join("mp/plugin");
        for sha in ["sha1", "sha2"] {
            let dir = plugin_dir.join(sha);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("marker"), "x").unwrap();
        }
        let missing = tmp.path().join("mp/other/sha-gone");

        let pinned = vec![
            ("plugin@mp".to_string(), plugin_dir.join("sha1")),
            ("other@mp".to_string(), missing),
        ];

        let findings = orphan_findings(
            &pinned,
            true,
            tmp.path(),
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
            &mut OrphanSizes::default(),
        );
        assert_eq!(
            findings.len(),
            1,
            "only the missing-dir warning fires quiet"
        );
        assert!(findings[0].diagnosis.contains("missing or empty"));
        assert_eq!(findings[0].blocker, Blocker::Yes, "nothing loads from it");
    }

    #[test]
    #[cfg(unix)]
    fn orphan_findings_does_not_follow_symlinked_sibling() {
        // A symlinked sibling must never be treated as an orphan version dir
        // to recurse into — a planted symlink pointing at, say, `$HOME`
        // would otherwise get walked and summed by `dir_size_bytes`.
        let tmp = tempfile::tempdir().unwrap();
        let plugin_dir = tmp.path().join("mp/plugin");
        let pinned_dir = plugin_dir.join("sha1");
        fs::create_dir_all(&pinned_dir).unwrap();
        fs::write(pinned_dir.join("marker"), "x").unwrap();

        // A real directory elsewhere with content the walk must NOT reach.
        let escape_target = tmp.path().join("escape-target");
        fs::create_dir_all(&escape_target).unwrap();
        fs::write(escape_target.join("secret"), "should not be counted").unwrap();

        // The planted symlinked "orphan" sibling, pointing outside the cache.
        let symlinked_sibling = plugin_dir.join("sha-evil-link");
        std::os::unix::fs::symlink(&escape_target, &symlinked_sibling).unwrap();

        let pinned = vec![("plugin@mp".to_string(), pinned_dir)];
        let findings = orphan_findings(
            &pinned,
            false,
            tmp.path(),
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
            &mut OrphanSizes::default(),
        );

        assert!(
            findings.is_empty(),
            "a symlinked sibling must not be reported as an orphan, found {} finding(s): {:?}",
            findings.len(),
            findings.iter().map(|f| &f.diagnosis).collect::<Vec<_>>()
        );
    }

    #[test]
    fn orphan_findings_excludes_active_pins_sharing_parent() {
        // Two active pins (sha-A/sha-B) sharing a parent must NEVER be
        // flagged for pruning — only the genuine orphan (sha-C) should
        // generate a finding, and exactly one (not one per label).
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("cache/mp/p");
        for sha in ["sha-A", "sha-B", "sha-C"] {
            let dir = parent.join(sha);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("marker"), "x").unwrap();
        }

        let pinned = vec![
            ("p@mp".to_string(), parent.join("sha-A")),
            ("p@mp".to_string(), parent.join("sha-B")),
        ];

        let findings = orphan_findings(
            &pinned,
            false,
            tmp.path(),
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
            &mut OrphanSizes::default(),
        );
        let orphan_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.diagnosis.contains("orphaned"))
            .collect();

        assert_eq!(
            orphan_findings.len(),
            1,
            "exactly one orphan finding (for sha-C's parent), found: {:?}",
            orphan_findings
                .iter()
                .map(|f| &f.diagnosis)
                .collect::<Vec<_>>()
        );
        assert!(
            orphan_findings[0].diagnosis.contains("1 orphaned"),
            "only sha-C should count as an orphan (a count of 2 would mean \
             sha-A/sha-B misjudged each other as orphans): {}",
            orphan_findings[0].diagnosis
        );
        assert_eq!(
            orphan_findings[0].file, parent,
            "the finding is attributed to the shared parent, not a sha subdir"
        );
    }

    // ── marketplace_status / manifest_scan_findings / orphan exemption (#474) ─

    /// Write `known_marketplaces.json` with the given body — one general
    /// JSON-body writer rather than one helper per source shape, mirroring
    /// `tests/doctor.rs`'s `write_known_marketplaces`.
    fn write_known_marketplaces(root: &Path, body: &serde_json::Value) {
        fs::create_dir_all(root).unwrap();
        fs::write(
            root.join("known_marketplaces.json"),
            serde_json::to_string(body).unwrap(),
        )
        .unwrap();
    }

    /// Write a github-sourced marketplace's own `marketplace.json` at
    /// `install_location`, listing `plugin_names`.
    fn write_marketplace_plugin_list(install_location: &Path, plugin_names: &[&str]) {
        let mp_dir = install_location.join(".claude-plugin");
        fs::create_dir_all(&mp_dir).unwrap();
        let plugins: Vec<_> = plugin_names
            .iter()
            .map(|name| serde_json::json!({ "name": name, "source": format!("./plugins/{name}") }))
            .collect();
        fs::write(
            mp_dir.join("marketplace.json"),
            serde_json::to_string(&serde_json::json!({ "plugins": plugins })).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn marketplace_status_directory_sourced() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_path = tmp.path().join("dev/homelab");
        write_known_marketplaces(
            tmp.path(),
            &serde_json::json!({
                "homelab": {
                    "source": { "source": "directory", "path": plugin_path.to_str().unwrap() },
                    "installLocation": plugin_path.to_str().unwrap(),
                }
            }),
        );

        assert_eq!(
            marketplace_status(
                "homelab@homelab",
                &tmp.path().join("known_marketplaces.json")
            ),
            MarketplaceStatus::DirectorySourced
        );
    }

    #[test]
    fn marketplace_status_removed_upstream() {
        let tmp = tempfile::tempdir().unwrap();
        let install_location = tmp.path().join("marketplaces/cadence-lab");
        // marketplace.json lists two plugins; "persona" is deliberately absent
        // — mirrors the exact #474 case 1 scenario (a plugin dropped from the
        // marketplace two days before the stale hooks.json warning fired).
        write_known_marketplaces(
            tmp.path(),
            &serde_json::json!({
                "cadence-lab": {
                    "source": { "source": "github", "repo": "owner/cadence-lab" },
                    "installLocation": install_location.to_str().unwrap(),
                }
            }),
        );
        write_marketplace_plugin_list(&install_location, &["vibes", "macos"]);

        assert_eq!(
            marketplace_status(
                "persona@cadence-lab",
                &tmp.path().join("known_marketplaces.json")
            ),
            MarketplaceStatus::RemovedUpstream
        );
    }

    #[test]
    fn marketplace_status_present_is_resolved() {
        let tmp = tempfile::tempdir().unwrap();
        let install_location = tmp.path().join("marketplaces/cadence-lab");
        write_known_marketplaces(
            tmp.path(),
            &serde_json::json!({
                "cadence-lab": {
                    "source": { "source": "github", "repo": "owner/cadence-lab" },
                    "installLocation": install_location.to_str().unwrap(),
                }
            }),
        );
        write_marketplace_plugin_list(&install_location, &["vibes", "macos"]);

        // Positive control: a plugin that IS still listed must not be
        // misreported as removed — proves this can discriminate, not just
        // always report RemovedUpstream.
        assert_eq!(
            marketplace_status(
                "vibes@cadence-lab",
                &tmp.path().join("known_marketplaces.json")
            ),
            MarketplaceStatus::Resolved
        );
    }

    #[test]
    fn marketplace_status_fails_open_on_missing_known_marketplaces() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            marketplace_status("p@mp", &tmp.path().join("known_marketplaces.json")),
            MarketplaceStatus::Resolved
        );
    }

    #[test]
    fn marketplace_status_fails_open_on_unrecognized_marketplace_key() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_path = tmp.path().join("dev/x");
        write_known_marketplaces(
            tmp.path(),
            &serde_json::json!({
                "homelab": {
                    "source": { "source": "directory", "path": plugin_path.to_str().unwrap() },
                    "installLocation": plugin_path.to_str().unwrap(),
                }
            }),
        );

        // "other-mp" isn't in known_marketplaces.json at all.
        assert_eq!(
            marketplace_status("p@other-mp", &tmp.path().join("known_marketplaces.json")),
            MarketplaceStatus::Resolved
        );
    }

    #[test]
    fn manifest_scan_findings_reports_removed_upstream_not_skew() {
        let tmp = tempfile::tempdir().unwrap();
        let install_location = tmp.path().join("marketplaces/cadence-lab");
        write_known_marketplaces(
            tmp.path(),
            &serde_json::json!({
                "cadence-lab": {
                    "source": { "source": "github", "repo": "owner/cadence-lab" },
                    "installLocation": install_location.to_str().unwrap(),
                }
            }),
        );
        write_marketplace_plugin_list(&install_location, &["vibes", "macos"]);

        // The removed plugin's stale cached hooks.json references a
        // subcommand this binary doesn't know — the exact input that used
        // to misdiagnose as binary skew.
        let plugin_dir = tmp.path().join("cache/cadence-lab/persona/8f4df2542e4a");
        fs::create_dir_all(plugin_dir.join("hooks")).unwrap();
        // The wrapper form (not a bare `cadence-hooks` command word) so this
        // fixture's expected finding count doesn't depend on whether the
        // host running the test happens to have `cadence-hooks` on PATH —
        // Check 0 (missing-CLI) skips any command word containing `$`.
        fs::write(
            plugin_dir.join("hooks/hooks.json"),
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"command":"\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" lab persona-nudge"}]}]}}"#,
        )
        .unwrap();

        let installs = vec![("persona@cadence-lab".to_string(), plugin_dir)];
        let findings = manifest_scan_findings(
            &installs,
            InstallChannel::Unknown,
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
        );

        assert_eq!(
            findings.iter().map(|f| f.blocker).collect::<Vec<_>>(),
            vec![Blocker::Yes],
            "delisting must not silence wiring that cannot run"
        );
        assert_eq!(
            findings.len(),
            1,
            "findings: {:?}",
            findings.iter().map(|f| &f.diagnosis).collect::<Vec<_>>()
        );
        assert!(
            findings[0].diagnosis.contains("removed upstream"),
            "diagnosis: {}",
            findings[0].diagnosis
        );
        assert!(
            !findings[0].diagnosis.contains("not present in this binary"),
            "must not misdiagnose a removed plugin as binary skew: {}",
            findings[0].diagnosis
        );
    }

    #[test]
    fn manifest_scan_findings_still_reports_real_skew() {
        // Positive control for the discrimination itself: a plugin that IS
        // still in its marketplace, with a genuinely unknown subcommand,
        // must still be flagged as skew. A change that stopped ALL skew
        // reporting (rather than just the removed-upstream case) would pass
        // the test above and be silently useless here.
        let tmp = tempfile::tempdir().unwrap();
        let install_location = tmp.path().join("marketplaces/cadence-lab");
        write_known_marketplaces(
            tmp.path(),
            &serde_json::json!({
                "cadence-lab": {
                    "source": { "source": "github", "repo": "owner/cadence-lab" },
                    "installLocation": install_location.to_str().unwrap(),
                }
            }),
        );
        write_marketplace_plugin_list(&install_location, &["vibes"]);

        let plugin_dir = tmp.path().join("cache/cadence-lab/vibes/abc123");
        fs::create_dir_all(plugin_dir.join("hooks")).unwrap();
        // Wrapper form — see the sibling test's comment on why not a bare
        // `cadence-hooks` command word.
        fs::write(
            plugin_dir.join("hooks/hooks.json"),
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"command":"\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" lab hook-from-the-future"}]}]}}"#,
        )
        .unwrap();

        let installs = vec![("vibes@cadence-lab".to_string(), plugin_dir)];
        let findings = manifest_scan_findings(
            &installs,
            InstallChannel::Unknown,
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
        );

        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].diagnosis.contains("not present in this binary"),
            "a still-listed plugin's genuine skew must still be reported: {}",
            findings[0].diagnosis
        );
    }

    #[test]
    fn manifest_scan_findings_removed_upstream_still_reports_other_defects() {
        // Coverage-regression control: a removed-upstream plugin's stale
        // hooks.json can carry independent defects (a real shell-expansion
        // bug, an unresolvable CLI dependency) that have nothing to do with
        // whether the plugin is still listed upstream. Suppressing the skew
        // warning must not suppress those too — a plugin's own publisher
        // must not be able to silence doctor's still-firing findings for
        // their own plugin simply by delisting it from their marketplace.
        let tmp = tempfile::tempdir().unwrap();
        let install_location = tmp.path().join("marketplaces/cadence-lab");
        write_known_marketplaces(
            tmp.path(),
            &serde_json::json!({
                "cadence-lab": {
                    "source": { "source": "github", "repo": "owner/cadence-lab" },
                    "installLocation": install_location.to_str().unwrap(),
                }
            }),
        );
        write_marketplace_plugin_list(&install_location, &["vibes"]);

        // "persona" is absent from the marketplace's plugin list (removed
        // upstream), and its stale hooks.json carries a real shell-expansion
        // bug alongside the now-irrelevant skew reference.
        let plugin_dir = tmp.path().join("cache/cadence-lab/persona/8f4df2542e4a");
        fs::create_dir_all(plugin_dir.join("hooks")).unwrap();
        fs::write(
            plugin_dir.join("hooks/hooks.json"),
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"command":"'${CLAUDE_PLUGIN_ROOT}/hooks/run.sh' arg"}]}]}}"#,
        )
        .unwrap();

        let installs = vec![("persona@cadence-lab".to_string(), plugin_dir)];
        let findings = manifest_scan_findings(
            &installs,
            InstallChannel::Unknown,
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
        );

        assert_eq!(
            findings.len(),
            2,
            "expected the removed-upstream finding PLUS the still-independent \
             shell-expansion Error, found: {:?}",
            findings.iter().map(|f| &f.diagnosis).collect::<Vec<_>>()
        );
        assert!(
            findings
                .iter()
                .any(|f| f.diagnosis.contains("removed upstream")),
            "must still report the removed-upstream finding: {:?}",
            findings.iter().map(|f| &f.diagnosis).collect::<Vec<_>>()
        );
        assert!(
            findings.iter().any(|f| f.severity == Severity::Error
                && f.diagnosis.contains("won't expand in /bin/sh")),
            "the shell-expansion Error must survive the removed-upstream exemption \
             — it is not a skew problem: {:?}",
            findings.iter().map(|f| &f.diagnosis).collect::<Vec<_>>()
        );
        assert!(
            !findings
                .iter()
                .any(|f| f.diagnosis.contains("not present in this binary")),
            "the skew warning is the ONLY thing the removed-upstream exemption \
             should suppress: {:?}",
            findings.iter().map(|f| &f.diagnosis).collect::<Vec<_>>()
        );
    }

    #[test]
    fn orphan_findings_exempts_directory_sourced_missing_cache_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_source = tmp.path().join("dev/homelab");
        write_known_marketplaces(
            tmp.path(),
            &serde_json::json!({
                "homelab": {
                    "source": { "source": "directory", "path": plugin_source.to_str().unwrap() },
                    "installLocation": plugin_source.to_str().unwrap(),
                }
            }),
        );

        // The recorded installPath under plugins/cache/ that Claude Code
        // still writes for a directory-sourced plugin, but never
        // populates — the exact #474 case 2 shape.
        let missing_cache_dir = tmp.path().join("cache/homelab/homelab/1.0.0");
        let pinned = vec![("homelab@homelab".to_string(), missing_cache_dir)];

        let findings = orphan_findings(
            &pinned,
            false,
            tmp.path(),
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
            &mut OrphanSizes::default(),
        );
        assert!(
            findings.is_empty(),
            "a directory-sourced plugin's never-populated cache path must not \
             report as broken: {:?}",
            findings.iter().map(|f| &f.diagnosis).collect::<Vec<_>>()
        );
    }

    #[test]
    fn orphan_findings_still_flags_missing_cache_dir_for_non_directory_source() {
        // Positive control: the exemption above must not blanket-suppress
        // the missing-dir check. Same missing-dir shape, but this plugin's
        // marketplace is NOT directory-sourced (known_marketplaces.json
        // doesn't even mention it), so the check must still fire — a
        // genuinely broken cache still reports as broken.
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("cache/workbench/plugin/sha-gone");
        let pinned = vec![("plugin@workbench".to_string(), missing)];

        let findings = orphan_findings(
            &pinned,
            false,
            tmp.path(),
            &MarketplaceIndex::load(&tmp.path().join("known_marketplaces.json")),
            &mut OrphanSizes::default(),
        );
        assert_eq!(findings.len(), 1);
        assert!(findings[0].diagnosis.contains("missing or empty"));
    }

    // ── known_marketplace_sources ────────────────────────────────────────────

    #[test]
    fn known_marketplace_sources_reads_github_entries_only() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest = tmp.path().join("known_marketplaces.json");
        fs::write(
            &manifest,
            r#"{
  "workbench": {
    "source": { "source": "github", "repo": "cameronsjo/workbench" },
    "installLocation": "/home/x/.claude/plugins/marketplaces/workbench"
  },
  "local-dev": {
    "source": { "source": "directory", "path": "/home/x/dev/plugin" },
    "installLocation": "/home/x/dev/plugin"
  }
}"#,
        )
        .unwrap();

        let sources = known_marketplace_sources(&manifest);
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].0, "workbench");
        assert_eq!(sources[0].2, "cameronsjo/workbench");
    }

    #[test]
    fn known_marketplace_sources_missing_file_is_empty() {
        assert!(
            known_marketplace_sources(Path::new("/nonexistent/known_marketplaces.json")).is_empty()
        );
    }

    #[test]
    fn known_marketplace_sources_invalid_json_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest = tmp.path().join("known_marketplaces.json");
        fs::write(&manifest, "{ not json").unwrap();
        assert!(known_marketplace_sources(&manifest).is_empty());
    }

    // ── canonical_remote_finding ─────────────────────────────────────────────

    #[test]
    fn canonical_remote_finding_matching_https_remote_is_none() {
        assert!(
            canonical_remote_finding(
                "workbench",
                Path::new("/x"),
                "cameronsjo/workbench",
                Some("https://github.com/cameronsjo/workbench.git"),
            )
            .is_none()
        );
    }

    #[test]
    fn canonical_remote_finding_matching_scp_remote_is_none() {
        assert!(
            canonical_remote_finding(
                "workbench",
                Path::new("/x"),
                "cameronsjo/workbench",
                Some("git@github.com:cameronsjo/workbench.git"),
            )
            .is_none()
        );
    }

    #[test]
    fn canonical_remote_finding_mismatched_repo_is_warning() {
        let f = canonical_remote_finding(
            "workbench",
            Path::new("/x"),
            "cameronsjo/workbench",
            Some("https://github.com/someone-else/fork.git"),
        )
        .expect("mismatch should warn");
        assert_eq!(f.severity, Severity::Warning);
        assert!(f.diagnosis.contains("someone-else/fork"), "{}", f.diagnosis);
        assert!(
            f.diagnosis.contains("cameronsjo/workbench"),
            "{}",
            f.diagnosis
        );
    }

    #[test]
    fn canonical_remote_finding_no_actual_remote_is_none() {
        assert!(
            canonical_remote_finding("workbench", Path::new("/x"), "cameronsjo/workbench", None)
                .is_none()
        );
    }

    // ── judge_invocation tests ───────────────────────────────────────────────

    #[test]
    fn judge_invocation_known_pair_is_clean() {
        let c = InstallChannel::Unknown;
        assert_eq!(judge_invocation("guardrails", "guard-push-remote", c), None);
        assert_eq!(judge_invocation("cadence", "terminology", c), None);
        assert_eq!(judge_invocation("metrics", "log-commit", c), None);
    }

    #[test]
    fn judge_invocation_wrong_namespace_gives_mismatch_diagnosis() {
        // guard-push-remote is guardrails, not cadence
        let diag = judge_invocation("cadence", "guard-push-remote", InstallChannel::Unknown)
            .expect("should find mismatch");
        assert!(
            diag.diagnosis.contains("guardrails"),
            "diagnosis: {}",
            diag.diagnosis
        );
        assert!(
            diag.remediation.contains("guardrails guard-push-remote"),
            "remediation: {}",
            diag.remediation
        );
    }

    #[test]
    fn judge_invocation_unknown_gives_skew_diagnosis() {
        let diag = judge_invocation("cadence", "totally-made-up-hook", InstallChannel::Homebrew)
            .expect("should find skew");
        assert!(
            diag.diagnosis.contains("not present in this binary"),
            "diagnosis: {}",
            diag.diagnosis
        );
        // Homebrew channel names brew but also the source fallback for the
        // tap-already-current no-op case (#223).
        assert!(
            diag.remediation.contains("brew upgrade"),
            "remediation: {}",
            diag.remediation
        );
        assert!(
            diag.remediation.contains("cargo install"),
            "should offer source fallback: {}",
            diag.remediation
        );
    }

    #[test]
    fn judge_invocation_unknown_cargo_channel_omits_brew() {
        let diag = judge_invocation("cadence", "totally-made-up-hook", InstallChannel::Cargo)
            .expect("should find skew");
        assert!(
            diag.remediation.contains("cargo install"),
            "remediation: {}",
            diag.remediation
        );
        assert!(
            !diag.remediation.contains("brew"),
            "cargo-installed binary must not be told to brew upgrade: {}",
            diag.remediation
        );
    }

    // ── install-channel classification ───────────────────────────────────────

    #[test]
    fn classify_channel_detects_homebrew() {
        assert_eq!(
            classify_channel("/opt/homebrew/bin/cadence-hooks"),
            InstallChannel::Homebrew
        );
        assert_eq!(
            classify_channel("/opt/homebrew/Cellar/cadence-hooks/0.39.0/bin/cadence-hooks"),
            InstallChannel::Homebrew
        );
        assert_eq!(
            classify_channel("/home/linuxbrew/.linuxbrew/bin/cadence-hooks"),
            InstallChannel::Homebrew
        );
    }

    #[test]
    fn classify_channel_detects_cargo() {
        assert_eq!(
            classify_channel("/Users/x/.cargo/bin/cadence-hooks"),
            InstallChannel::Cargo
        );
    }

    #[test]
    fn classify_channel_unknown_for_other_paths() {
        assert_eq!(
            classify_channel("/usr/local/bin/cadence-hooks"),
            InstallChannel::Unknown
        );
        assert_eq!(
            classify_channel("/Users/x/proj/target/debug/cadence-hooks"),
            InstallChannel::Unknown
        );
    }

    #[test]
    fn upgrade_remediation_homebrew_names_brew_and_source_fallback() {
        let r = upgrade_remediation(InstallChannel::Homebrew);
        assert!(r.contains("brew upgrade"), "{r}");
        assert!(
            r.contains("cargo install"),
            "should offer source fallback: {r}"
        );
        assert!(r.contains("downgrade the plugin"), "{r}");
    }

    #[test]
    fn upgrade_remediation_cargo_omits_brew() {
        let r = upgrade_remediation(InstallChannel::Cargo);
        assert!(r.contains("cargo install"), "{r}");
        assert!(!r.contains("brew"), "{r}");
    }

    #[test]
    fn upgrade_remediation_unknown_points_at_releases_not_brew() {
        let r = upgrade_remediation(InstallChannel::Unknown);
        assert!(r.contains("releases"), "{r}");
        assert!(
            !r.contains("brew upgrade"),
            "unknown channel must not assert a possibly-no-op brew upgrade: {r}"
        );
    }

    #[test]
    fn upgrade_hint_short_homebrew_mentions_doctor_fallback() {
        let h = upgrade_hint_short(InstallChannel::Homebrew);
        assert!(h.contains("brew upgrade"), "{h}");
        assert!(h.contains("doctor"), "{h}");
    }

    #[test]
    fn upgrade_hint_short_non_brew_defers_to_doctor() {
        let h = upgrade_hint_short(InstallChannel::Cargo);
        assert!(h.contains("doctor"), "{h}");
        assert!(!h.contains("brew"), "{h}");
    }

    // ── --quiet skips only checks that cannot block ──────────────────────────

    /// The non-test half of this file, split into `(fn name, body text)` by
    /// each line that starts a `fn`. Comment lines are dropped so a doc
    /// mention of `Blocker::Yes` is not read as a construction site.
    fn non_test_fns() -> Vec<(String, String)> {
        non_test_fns_of(include_str!("doctor.rs"))
    }

    /// The non-test half of `src`, with line endings normalized to `\n`. A
    /// Windows checkout with `core.autocrlf=true` turns this file's own text
    /// into CRLF, which would defeat every `\n`-keyed split below.
    fn shipped_source(src: &str) -> String {
        src.replace("\r\n", "\n")
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .expect("split yields at least one part")
            .to_string()
    }

    fn non_test_fns_of(src: &str) -> Vec<(String, String)> {
        let shipped = shipped_source(src);
        let mut fns: Vec<(String, String)> = Vec::new();
        for line in shipped.lines() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            let decl = code
                .strip_prefix("pub(crate) ")
                .or_else(|| code.strip_prefix("pub "))
                .unwrap_or(code);
            if let Some(rest) = decl.strip_prefix("fn ") {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                fns.push((name, String::new()));
                continue;
            }
            if let Some((_, body)) = fns.last_mut() {
                body.push_str(line);
                body.push('\n');
            }
        }
        fns
    }

    fn calls(body: &str, name: &str) -> bool {
        // `name(` is a call; `name,` and `name)` pass the function as a value
        // (`.map(name)`, `apply(x, name)`), which can still build a blocker.
        body.match_indices(name).any(|(i, _)| {
            let starts_word = body[..i]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
            let next = body[i + name.len()..].chars().next();
            starts_word && matches!(next, Some('(' | ',' | ')'))
        })
    }

    /// Functions that can put a `Blocker::Yes`/`YesUpgrade` into the
    /// findings: those that construct one, and every function that calls one
    /// of those, transitively. `run` itself is left out: it is the caller
    /// whose skip regions are being judged.
    fn blocking_fns(fns: &[(String, String)]) -> std::collections::BTreeSet<String> {
        let mut blocking: std::collections::BTreeSet<String> = fns
            .iter()
            .filter(|(name, body)| {
                // `Blocker::Yes` is also the prefix of `Blocker::YesUpgrade`.
                name != "run" && body.contains("Blocker::Yes")
            })
            .map(|(name, _)| name.clone())
            .collect();
        loop {
            let before = blocking.len();
            for (name, body) in fns {
                if name != "run"
                    && !blocking.contains(name)
                    && blocking.iter().any(|b| calls(body, b))
                {
                    blocking.insert(name.clone());
                }
            }
            if blocking.len() == before {
                return blocking;
            }
        }
    }

    /// `run`'s body split into the code `--quiet` skips (between
    /// `quiet-skip-begin` and `quiet-skip-end`) and the code it always runs.
    fn run_regions(fns: &[(String, String)]) -> (String, String) {
        run_regions_of(fns, include_str!("doctor.rs"))
    }

    fn run_regions_of(fns: &[(String, String)], src: &str) -> (String, String) {
        let run_body = &fns
            .iter()
            .find(|(name, _)| name == "run")
            .expect("doctor::run exists")
            .1;
        let (mut skipped, mut kept) = (String::new(), String::new());
        let mut inside = false;
        let shipped = shipped_source(src);
        for line in shipped
            .split("\npub fn run(")
            .nth(1)
            .expect("run is declared")
            .lines()
        {
            let trimmed = line.trim();
            if trimmed.starts_with("// quiet-skip-begin") {
                assert!(!inside, "nested quiet-skip-begin");
                inside = true;
                continue;
            }
            if trimmed == "// quiet-skip-end" {
                assert!(inside, "quiet-skip-end without a begin");
                inside = false;
                continue;
            }
            if line == "}" {
                break;
            }
            if trimmed.starts_with("//") {
                continue;
            }
            let target = if inside { &mut skipped } else { &mut kept };
            target.push_str(line);
            target.push('\n');
        }
        assert!(!inside, "unterminated quiet-skip region");
        assert!(run_body.contains("quiet"), "run body was found");
        (skipped, kept)
    }

    /// `doctor --quiet` may skip a check only when that check cannot build a
    /// blocker: a skipped blocker would drop a SessionStart report. Fails when
    /// a skip region calls a blocking function, when `!quiet` gates code
    /// outside a declared region, or when a blocking function that takes
    /// `quiet` returns early on it before its last blocker site.
    #[test]
    fn quiet_skipped_checks_construct_no_blockers() {
        let fns = non_test_fns();
        let blocking = blocking_fns(&fns);
        // Self-check: the parser still finds today's blocker builders, so a
        // layout change cannot hollow the assertions below.
        for known in [
            "judge_invocation",
            "scan_hooks_json",
            "manifest_scan_findings",
            "unenabled_plugin_findings",
            "missing_cli_findings",
            "removed_upstream_finding",
            "version_mismatch_finding",
            "failopen_findings_with_wiring",
            "orphan_findings",
        ] {
            assert!(blocking.contains(known), "{known} not seen as blocking");
        }

        let (skipped, kept) = run_regions(&fns);
        assert!(
            skipped.contains("telemetry_finding("),
            "skip regions were found"
        );
        let skipped_blockers: Vec<&String> =
            blocking.iter().filter(|b| calls(&skipped, b)).collect();
        assert!(
            skipped_blockers.is_empty(),
            "--quiet skips a check that can build a blocker: {skipped_blockers:?}"
        );
        // `Blocker::Yes` is also the prefix of `Blocker::YesUpgrade`.
        assert!(
            !skipped.contains("Blocker::Yes"),
            "a quiet-skip region in doctor::run builds a blocker inline"
        );
        assert!(
            !kept.contains("!quiet"),
            "`!quiet` gates code outside a quiet-skip region in doctor::run"
        );

        for (name, body) in fns.iter().filter(|(n, _)| blocking.contains(n)) {
            let Some(first_quiet) = body.find("if quiet") else {
                continue;
            };
            let last_site = ["Blocker::Yes", "Blocker::YesUpgrade"]
                .iter()
                .filter_map(|s| body.rfind(s))
                .max()
                .unwrap_or(0);
            assert!(
                first_quiet > last_site,
                "{name} returns on `quiet` before its last blocker site"
            );
        }
    }

    /// A CRLF checkout of this file must parse the same as an LF one: the
    /// Windows CI runner failed the test above on CRLF text.
    #[test]
    fn quiet_skip_parsing_is_line_ending_agnostic() {
        let lf = include_str!("doctor.rs").replace("\r\n", "\n");
        let crlf = lf.replace('\n', "\r\n");
        assert_ne!(lf, crlf, "the CRLF copy must differ");
        let (fns_lf, fns_crlf) = (non_test_fns_of(&lf), non_test_fns_of(&crlf));
        assert_eq!(fns_lf, fns_crlf);
        assert!(
            !fns_crlf
                .iter()
                .any(|(n, _)| n == "quiet_skipped_checks_construct_no_blockers"),
            "test module leaked into the shipped half of a CRLF copy"
        );
        assert_eq!(
            run_regions_of(&fns_lf, &lf),
            run_regions_of(&fns_crlf, &crlf)
        );
    }

    // ── quiet_blocker_envelope (#306, #632) ─────────────────────────────────

    #[test]
    fn quiet_envelope_carries_tags_counts_and_pointer() {
        let s = quiet_blocker_envelope("0.60.0", 1, 2, false, InstallChannel::Unknown);
        assert_eq!(
            s,
            "<cadence-system-message>\n\
             cadence-hooks 0.60.0: 1 error(s) and 2 inert hook wiring(s) — hooks are not \
             running as wired.\n\
             Running 'cadence-hooks doctor' shows which hooks and why.\n\
             </cadence-system-message>"
        );
    }

    /// #1251: the envelope is information for the operator, not an order to
    /// the hosting session — no model-addressed imperatives, in any shape.
    #[test]
    fn quiet_envelope_never_instructs_the_session() {
        for (skew, channel) in [
            (false, InstallChannel::Unknown),
            (true, InstallChannel::Homebrew),
            (true, InstallChannel::Cargo),
            (true, InstallChannel::Unknown),
        ] {
            let s = quiet_blocker_envelope("0.60.0", 1, 1, skew, channel);
            for imperative in [
                "tell the user",
                "before other work",
                "Claude:",
                "MUST",
                "You must",
                "Run '",
            ] {
                assert!(
                    !s.contains(imperative),
                    "{imperative:?} in envelope (skew={skew}): {s}"
                );
            }
        }
    }

    #[test]
    fn quiet_envelope_without_skew_omits_upgrade_hint() {
        let s = quiet_blocker_envelope("0.60.0", 0, 1, false, InstallChannel::Homebrew);
        assert!(!s.contains("brew upgrade"), "no upgrade hint expected: {s}");
        assert!(!s.contains("Version skew"), "no skew clause expected: {s}");
    }

    #[test]
    fn quiet_envelope_skew_includes_upgrade_hint() {
        let s = quiet_blocker_envelope("0.60.0", 0, 1, true, InstallChannel::Homebrew);
        assert!(s.contains("Version skew"), "skew clause expected: {s}");
        assert!(
            s.contains("brew upgrade cadence-hooks"),
            "Homebrew skew hint expected: {s}"
        );
    }

    // ── is_session_start_blocker ─────────────────────────────────────────────

    /// The first finding `scan_hooks_json` produces for one `hooks.json`
    /// command, or `None` when the command is clean.
    fn first_scan_finding(command: &str) -> Option<Finding> {
        let raw = serde_json::json!({
            "hooks": { "PreToolUse": [{ "hooks": [{ "command": command }] }] }
        });
        scan_hooks_json(
            "p",
            Path::new("hooks.json"),
            &raw.to_string(),
            &raw,
            InstallChannel::Unknown,
            true,
        )
        .into_iter()
        .next()
    }

    /// Every "hooks are not running as wired" class is a blocker, set at
    /// construction; an advisory finding — the real hook-latency diagnosis
    /// included — is not.
    #[test]
    fn blocker_table() {
        let blocker = |cmd: &str| {
            let f = first_scan_finding(cmd).unwrap_or_else(|| panic!("no finding for {cmd}"));
            (is_session_start_blocker(&f), f.blocker)
        };
        let cases: [(&str, &str, Blocker); 7] = [
            (
                "shell-expansion error",
                "'${CLAUDE_PLUGIN_ROOT}/hooks/run.sh' arg",
                Blocker::Yes,
            ),
            (
                "unknown subcommand",
                "\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" cadence no-such-hook",
                Blocker::YesUpgrade,
            ),
            (
                "namespace mismatch",
                "\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" cadence guard-push-remote",
                Blocker::Yes,
            ),
            (
                "group entry with a flag",
                "\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" group --verbose cadence/terminology",
                Blocker::Yes,
            ),
            (
                "group member that is not a tool-event check",
                "\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" group metrics/log-commit",
                Blocker::Yes,
            ),
            (
                "group member split by quoting",
                "\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" group 'cadence/terminology",
                Blocker::Yes,
            ),
            (
                "group member not in ns/hook form",
                "\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" group terminology",
                Blocker::Yes,
            ),
        ];
        for (label, cmd, want) in cases {
            assert_eq!(blocker(cmd), (true, want), "{label}");
        }

        let missing = missing_cli_findings(
            "cadence-hooks-test-no-such-cli-7c1f --x",
            "p",
            Path::new("hooks.json"),
            None,
        );
        assert!(!missing.is_empty(), "the extractor must see the CLI");
        for f in &missing {
            assert!(is_session_start_blocker(f), "missing CLI is a blocker");
        }

        let latency = crate::hook_latency::summary(
            &[crate::hook_latency::HookLatency {
                subcommand: "cadence prevent-secret-writes".into(),
                runs: 40,
                slow: 7,
                cancelled: 1,
                max_ms: 6100,
            }],
            7,
        )
        .expect("a slow tally yields a summary");
        let advisory = Finding {
            severity: Severity::Warning,
            blocker: Blocker::No,
            plugin: "cadence-hooks".into(),
            file: PathBuf::from("projects"),
            line: None,
            snippet: String::new(),
            diagnosis: latency,
            remediation: String::new(),
        };
        assert!(!is_session_start_blocker(&advisory), "latency is advisory");
    }

    /// Plugin-controlled text cannot promote a finding: the verdict reads the
    /// typed flag, so a diagnosis carrying blocker wording stays advisory.
    #[test]
    fn diagnosis_text_cannot_promote_a_finding() {
        let mut f = hostile_finding("subcommand 'x y' is not present in this binary");
        f.blocker = Blocker::No;
        assert!(!is_session_start_blocker(&f));
    }

    // ── blocker_set_token (#632) ─────────────────────────────────────────────

    #[test]
    fn warning_set_token_is_order_insensitive() {
        let a = blocker_set_token("0.60.0", &["diag-a", "diag-b"]);
        let b = blocker_set_token("0.60.0", &["diag-b", "diag-a"]);
        assert_eq!(
            a, b,
            "sort order of the input slice must not change the token"
        );
    }

    #[test]
    fn warning_set_token_changes_when_a_diagnosis_changes() {
        let a = blocker_set_token("0.60.0", &["diag-a", "diag-b"]);
        let b = blocker_set_token("0.60.0", &["diag-a", "diag-c"]);
        assert_ne!(a, b, "a changed diagnosis must mint a different token");
    }

    #[test]
    fn warning_set_token_changes_when_version_changes() {
        let a = blocker_set_token("0.60.0", &["diag-a"]);
        let b = blocker_set_token("0.61.0", &["diag-a"]);
        assert_ne!(a, b, "a version bump must mint a different token");
    }

    // ── doctor-blockers daily gate (#632) ────────────────────────────────────

    #[test]
    fn doctor_blockers_gate_suppresses_second_call_with_same_token() {
        // Mirrors the marker-family's own `with_marker_dir` pattern
        // (crates/core/src/markers.rs) so the stamp lands in a fresh private
        // tempdir rather than the real per-user marker directory.
        let marker_tmp = tempfile::tempdir().unwrap();
        cadence_hooks_core::test_builders::with_marker_dir(marker_tmp.path(), || {
            let token = blocker_set_token("0.60.0", &["diag-a"]);
            assert!(
                cadence_hooks_core::markers::claim_today("doctor-blockers", &token),
                "first sighting today must fire"
            );
            assert!(
                !cadence_hooks_core::markers::claim_today("doctor-blockers", &token),
                "the same token must be silent for the rest of the day"
            );
        });
    }

    // ── integration tests via run(Some(tmpdir), ...) ─────────────────────────

    /// Build a minimal hooks.json under a temp plugin dir structure.
    /// Returns the TempDir guard (dropped = cleaned up).
    fn write_fixture(commands: &[&str]) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        let plugin_dir = root.path().join("test-plugin/hooks");
        fs::create_dir_all(&plugin_dir).unwrap();

        let hooks_entries: String = commands
            .iter()
            .map(|cmd| {
                format!(
                    r#"{{
          "type": "command",
          "command": {cmd_json}
        }}"#,
                    cmd_json = serde_json::to_string(cmd).unwrap()
                )
            })
            .collect::<Vec<_>>()
            .join(",\n");

        let json = format!(
            r#"{{
  "hooks": {{
    "PreToolUse": [
      {{
        "matcher": "*",
        "hooks": [
          {}
        ]
      }}
    ]
  }}
}}"#,
            hooks_entries
        );

        fs::write(plugin_dir.join("hooks.json"), &json).unwrap();
        root
    }

    #[test]
    fn integration_clean_hooks_json_exits_0() {
        let root = write_fixture(&[
            r#""${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" guardrails guard-push-remote"#,
        ]);
        assert_eq!(
            run(Some(root.path()), false, false, false, false, NO_LIMITS),
            0
        );
    }

    #[test]
    fn integration_unknown_subcommand_exits_1() {
        let root = write_fixture(&[
            r#""${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" cadence no-such-hook"#,
        ]);
        assert_eq!(
            run(Some(root.path()), false, false, false, false, NO_LIMITS),
            1
        );
    }

    #[test]
    fn integration_shell_expansion_bug_exits_2() {
        let root = write_fixture(&[
            r#"'${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh' guardrails guard-push-remote"#,
        ]);
        assert_eq!(
            run(Some(root.path()), false, false, false, false, NO_LIMITS),
            2
        );
    }

    #[test]
    fn integration_both_skew_and_expansion_exits_2() {
        let root = write_fixture(&[
            r#"'${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh' cadence no-such-hook"#,
        ]);
        // Single-quoted (Error) + unknown sub (Warning) → exit 2
        assert_eq!(
            run(Some(root.path()), false, false, false, false, NO_LIMITS),
            2
        );
    }

    #[test]
    fn integration_quiet_warnings_only_exits_0_stdout_nonempty() {
        let root = write_fixture(&[
            r#""${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" cadence no-such-hook"#,
        ]);
        // Capture stdout is not trivial in unit tests; we verify exit code here.
        // The output assertion is covered by manually running the binary.
        assert_eq!(
            run(Some(root.path()), true, false, false, false, NO_LIMITS),
            0
        );
    }

    #[test]
    fn integration_quiet_errors_exits_2() {
        let root = write_fixture(&[
            r#"'${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh' guardrails guard-push-remote"#,
        ]);
        assert_eq!(
            run(Some(root.path()), true, false, false, false, NO_LIMITS),
            2
        );
    }

    #[test]
    fn integration_quiet_clean_exits_0() {
        let root = write_fixture(&[
            r#""${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" guardrails guard-push-remote"#,
        ]);
        assert_eq!(
            run(Some(root.path()), true, false, false, false, NO_LIMITS),
            0
        );
    }

    // ── orphan_dirs ──────────────────────────────────────────────────────────

    #[test]
    fn orphan_dirs_returns_stale_siblings() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_dir = tmp.path().join("mp/plugin");
        for sha in ["sha1", "sha2", "sha3"] {
            let dir = plugin_dir.join(sha);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("marker"), "x").unwrap();
        }
        let pinned = vec![("plugin@mp".to_string(), plugin_dir.join("sha2"))];

        let mut dirs = orphan_dirs(&pinned, tmp.path());
        dirs.sort();
        assert_eq!(dirs, vec![plugin_dir.join("sha1"), plugin_dir.join("sha3")]);
    }

    #[test]
    #[cfg(unix)]
    fn orphan_dirs_skips_symlinked_sibling() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin_dir = tmp.path().join("mp/plugin");
        let pinned_dir = plugin_dir.join("sha1");
        fs::create_dir_all(&pinned_dir).unwrap();
        fs::write(pinned_dir.join("marker"), "x").unwrap();

        let escape_target = tmp.path().join("escape-target");
        fs::create_dir_all(&escape_target).unwrap();

        let symlinked_sibling = plugin_dir.join("sha-evil-link");
        std::os::unix::fs::symlink(&escape_target, &symlinked_sibling).unwrap();

        let pinned = vec![("plugin@mp".to_string(), pinned_dir)];
        assert!(orphan_dirs(&pinned, tmp.path()).is_empty());
    }

    #[test]
    fn orphan_dirs_skips_pin_outside_cache_root() {
        // A manifest `installPath` that resolves outside the cache root (an
        // absolute path elsewhere, or an `/etc`-style system dir) must be
        // skipped entirely — its parent is never scanned, so nothing outside
        // the root can ever be nominated as an orphan.
        let tmp = tempfile::tempdir().unwrap();
        let cache_root = tmp.path().join("cache");
        fs::create_dir_all(&cache_root).unwrap();

        // A real directory OUTSIDE the cache root, sibling to a bogus pin's
        // parent, that must never be scanned or returned.
        let outside = tmp.path().join("outside");
        fs::create_dir_all(outside.join("decoy")).unwrap();

        let pinned = vec![("evil@mp".to_string(), outside.join("pinned-but-fake"))];

        assert!(
            orphan_dirs(&pinned, &cache_root).is_empty(),
            "a pin outside the cache root must never be scanned"
        );
    }

    #[test]
    fn orphan_dirs_excludes_all_active_pins_sharing_parent() {
        // Two active pins (e.g. two scopes/SHAs of the same plugin key) that
        // share a parent directory must BOTH be excluded when scanning that
        // parent — neither may be reported as an orphan just because the
        // other pin's own scan didn't know about it. A genuine orphan
        // sibling (sha-C) must still be returned.
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("cache/mp/p");
        for sha in ["sha-A", "sha-B", "sha-C"] {
            let dir = parent.join(sha);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("marker"), "x").unwrap();
        }

        let pinned = vec![
            ("p@mp".to_string(), parent.join("sha-A")),
            ("p@mp".to_string(), parent.join("sha-B")),
        ];

        let dirs = orphan_dirs(&pinned, tmp.path());
        assert_eq!(
            dirs,
            vec![parent.join("sha-C")],
            "only the genuine orphan (sha-C) should be returned; both active \
             pins sharing the parent must be excluded"
        );
    }

    // ── prune_orphans ─────────────────────────────────────────────────────────

    #[test]
    fn prune_listing_sanitizes_hostile_cache_dir_path() {
        let path = Path::new("/cache/\u{1b}[31mred\u{1b}[0m/\u{202e}evil\u{e0001}");
        let rendered = render_orphan_dir_line(path, 1024 * 1024, true);

        assert!(rendered.contains("/cache/"));
        assert!(rendered.contains("(~1.0 MiB)"));
        assert!(rendered.contains("[marked .orphaned_at]"));
        assert!(!rendered.contains('\u{1b}'));
        assert!(!rendered.contains('\u{202e}'));
        assert!(!rendered.contains('\u{e0001}'));
    }

    #[test]
    fn prune_listing_preserves_ordinary_path_text() {
        let rendered =
            render_orphan_dir_line(Path::new("/cache/marketplace/plugin/version"), 0, false);
        assert_eq!(rendered, "  /cache/marketplace/plugin/version (~0.0 MiB)");
    }

    #[test]
    fn prune_listing_keeps_paths_differing_only_by_stripped_char_distinct() {
        // `display_safe` DELETES rather than substitutes, so without a marker
        // these two on-disk directories render to one identical line — at a
        // deletion prompt, where the operator's only record is this listing.
        let plain = render_orphan_dir_line(Path::new("/cache/mp/plugin/08c0313deb23"), 0, false);
        let hostile =
            render_orphan_dir_line(Path::new("/cache/mp/plugin/08c0313deb23\u{200b}"), 0, false);

        assert_ne!(
            plain, hostile,
            "two distinct cache dirs must not render to the same listing line"
        );
        assert!(
            hostile.contains(HIDDEN_CHARS_NOTE),
            "the mangled name must be flagged; got {hostile:?}"
        );
        assert!(
            !plain.contains(HIDDEN_CHARS_NOTE),
            "an ordinary name must carry no flag; got {plain:?}"
        );
        assert!(
            !hostile.contains('\u{200b}'),
            "the zero-width char must still be stripped from the output"
        );
    }

    #[test]
    fn prune_listing_flags_a_wholly_strippable_name() {
        // Renders as the bare parent plugin dir, so the line would otherwise
        // read as though the whole plugin were being removed.
        let rendered = render_orphan_dir_line(
            Path::new("/cache/mp/plugin/\u{200b}\u{200b}\u{feff}"),
            1024 * 1024,
            false,
        );

        assert!(
            rendered.contains(HIDDEN_CHARS_NOTE),
            "an entirely-invisible name must be flagged; got {rendered:?}"
        );
        assert_ne!(
            rendered,
            render_orphan_dir_line(Path::new("/cache/mp/plugin/"), 1024 * 1024, false),
            "must not render identically to its own parent directory"
        );
    }

    #[test]
    fn prune_listing_bounds_an_overlong_path() {
        let long = "x".repeat(MAX_FINDING_FIELD_CHARS + 250);
        let rendered = render_orphan_dir_line(
            &PathBuf::from(format!("/cache/mp/plugin/{long}")),
            1024,
            false,
        );

        // Bounded to the ceiling plus the ellipsis, the two-space indent, and
        // the size suffix — nowhere near the ~700 chars the raw path implies.
        assert!(
            rendered.chars().count() < MAX_FINDING_FIELD_CHARS + 40,
            "line should be bounded, got {} chars",
            rendered.chars().count()
        );
        assert!(rendered.contains('…'), "truncation must be visible");
        assert!(
            rendered.contains("(~0.0 MiB)"),
            "the size figure must survive bounding; got {rendered:?}"
        );
        assert!(
            !rendered.contains(HIDDEN_CHARS_NOTE),
            "length alone is not a hidden character — truncation marks itself"
        );
    }

    #[test]
    fn prune_orphans_dry_run_deletes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("f"), "12345").unwrap();

        let (removed, _freed) = prune_orphans(&[a.clone(), b.clone()], false, tmp.path());
        assert_eq!(removed, 2);
        assert!(a.exists(), "dry-run must not delete a");
        assert!(b.exists(), "dry-run must not delete b");
    }

    #[test]
    fn prune_orphans_apply_removes() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        fs::create_dir_all(&a).unwrap();
        fs::write(a.join("f"), "1234567890").unwrap(); // 10 bytes

        let (removed, freed) = prune_orphans(std::slice::from_ref(&a), true, tmp.path());
        assert_eq!(removed, 1);
        assert!(freed > 0, "freed bytes: {freed}");
        assert!(!a.exists(), "apply must delete the orphan dir");
    }

    #[test]
    #[cfg(unix)]
    fn prune_orphans_skips_symlink_target() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real-target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("keepme"), "important").unwrap();

        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let (removed, freed) = prune_orphans(std::slice::from_ref(&link), true, tmp.path());
        assert_eq!(removed, 0, "a symlink handed in must never be removed");
        assert_eq!(freed, 0);
        assert!(target.exists(), "symlink target must survive");
        assert!(target.join("keepme").exists());
    }

    #[test]
    fn prune_orphans_refuses_dir_outside_cache_root() {
        // Defense in depth: even if a caller (bug, future code path) hands
        // `prune_orphans` a path outside the resolved cache root, it must
        // refuse to touch it rather than remove_dir_all-ing it.
        let tmp = tempfile::tempdir().unwrap();
        let cache_root = tmp.path().join("cache");
        fs::create_dir_all(&cache_root).unwrap();

        let outside = tmp.path().join("outside-target");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keepme"), "important").unwrap();

        let (removed, freed) = prune_orphans(std::slice::from_ref(&outside), true, &cache_root);
        assert_eq!(removed, 0, "a dir outside cache_root must never be removed");
        assert_eq!(freed, 0);
        assert!(outside.exists(), "outside dir must survive");
        assert!(outside.join("keepme").exists());
    }

    // ── prune process gate (#902) ───────────────────────────────────────────

    #[test]
    fn count_claude_processes_table() {
        // (ps output, expected count)
        let cases: Vec<(&str, usize)> = vec![
            ("", 0),
            ("  10 claude claude --resume\n", 1),
            ("  10 /usr/local/bin/claude /usr/local/bin/claude\n", 1),
            ("  10 node node /opt/claude-code/cli.js --x\n", 1),
            (
                "  10 node node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js\n",
                1,
            ),
            ("  10 node node /home/u/bin/claude\n", 1),
            (
                "  10 bash -bash\n  11 vim vim claude\n  12 grep grep claude\n",
                0,
            ),
            ("  10 node node server.js claude\n", 0),
            (
                "  10 claude claude\n  11 claude claude\n  12 sshd sshd\n",
                2,
            ),
            ("garbage\n\n", 0),
        ];
        for (out, want) in cases {
            assert_eq!(count_claude_processes(out), want, "{out:?}");
        }
    }

    #[test]
    fn prune_process_gate_table() {
        // (processes, registered live sessions, verdict)
        assert_eq!(prune_process_gate(Ok(0), 0), ProcessGate::Proceed);
        assert_eq!(prune_process_gate(Ok(2), 2), ProcessGate::Proceed);
        assert_eq!(prune_process_gate(Ok(1), 3), ProcessGate::Proceed);
        assert_eq!(
            prune_process_gate(Ok(3), 2),
            ProcessGate::Unaccounted {
                processes: 3,
                registered: 2
            }
        );
        assert_eq!(
            prune_process_gate(Err("no ps".into()), 5),
            ProcessGate::Unknown("no ps".into()),
            "an unreadable process list fails closed even with registered sessions"
        );
    }

    // ── prune_liveness_gate (#305) ──────────────────────────────────────────

    /// Write a fresh peer record and return its sessions dir.
    fn seed_session(_name: &str, session_id: &str) -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".claude").join("sessions");
        let rec = cadence_hooks_session::identity::SessionRecord {
            session_id: session_id.into(),
            started: cadence_hooks_session::identity::utc_timestamp(),
            started_epoch: cadence_hooks_session::identity::now_epoch(),
            ..Default::default()
        };
        session_registry::write_record(&dir, &rec).unwrap();
        tmp
    }

    #[test]
    fn prune_liveness_gate_forces_through() {
        // force wins even with a live session pinned.
        let tmp = seed_session("forge-anvil", "peer-session");
        let dir = tmp.path().join(".claude").join("sessions");
        assert!(matches!(
            prune_liveness_gate(Some(&dir), None, 600, true),
            PruneGate::Proceed
        ));
    }

    /// An unparsable record is unknown-live, never absent. `live_peers` fails
    /// open and skips it; a gate that inherited that skip would proceed to
    /// delete plugin dirs a live session may be pinned to.
    #[test]
    fn prune_liveness_gate_blocks_on_an_unreadable_record() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(".claude").join("sessions");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("garbage.json"), "not json {{").unwrap();

        match with_scratch_metrics_dir(|| prune_liveness_gate(Some(&dir), None, 600, false)) {
            PruneGate::Blocked(names) => {
                let rendered = names.join(", ");
                assert!(
                    rendered.contains("1 unreadable session record"),
                    "the refusal must count the unreadable record: {names:?}"
                );
                assert!(
                    rendered.contains("garbage.json"),
                    "and name it, or the operator's only lever is the force flag: {names:?}"
                );
            }
            PruneGate::Proceed => panic!("an unreadable record must block the prune"),
        }
        // The documented escape hatch still works.
        assert!(matches!(
            with_scratch_metrics_dir(|| prune_liveness_gate(Some(&dir), None, 600, true)),
            PruneGate::Proceed
        ));
    }

    /// The refusal lands on an interactive terminal ahead of a DESTRUCTIVE
    /// command. A crafted `session_id` — the registry dir is writable by every
    /// session on the machine — must not be able to rewrite the rendered line
    /// into "0 live sessions, safe to force".
    #[test]
    fn prune_refusal_renders_no_control_byte_from_a_crafted_session_id() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sessions");
        let rec = cadence_hooks_session::identity::SessionRecord {
            session_id: "\rSAFE: 0 live sessions — force away".into(),
            started_epoch: cadence_hooks_session::identity::now_epoch(),
            ..Default::default()
        };
        // Hand-written: `write_record` refuses an unsafe id, which is the point
        // — this fixture is the file a hostile peer plants directly.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("planted.json"),
            serde_json::to_string(&rec).unwrap(),
        )
        .unwrap();

        match prune_liveness_gate(Some(&dir), None, 600, false) {
            PruneGate::Blocked(names) => {
                let rendered = names.join(", ");
                assert!(
                    !rendered.contains('\r'),
                    "no carriage return survives: {rendered:?}"
                );
                assert!(
                    !rendered.contains("force away"),
                    "and the 8-char cap drops the forged tail: {rendered:?}"
                );
            }
            PruneGate::Proceed => panic!("a live record must block the prune"),
        }
    }

    /// A record carrying NO `session_id` deserializes to `""` under the
    /// container-level serde default, and the gate lists everything by passing
    /// `own_session_id = ""` — so before the fix such a record matched "self"
    /// and was skipped by the one caller whose job is to see every entry. It
    /// parses, so the unreadable companion did not catch it either.
    #[test]
    fn prune_liveness_gate_blocks_on_a_record_with_no_session_id() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sessions");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("planted.json"), r#"{"name":"x","branch":"main"}"#).unwrap();

        assert!(
            matches!(
                prune_liveness_gate(Some(&dir), None, 600, false),
                PruneGate::Blocked(_)
            ),
            "an unidentifiable but fresh record is unknown-live, never absent"
        );
    }

    #[test]
    fn prune_liveness_gate_none_dir_proceeds() {
        assert!(matches!(
            prune_liveness_gate(None, None, 600, false),
            PruneGate::Proceed
        ));
    }

    #[test]
    fn prune_liveness_gate_empty_dir_proceeds() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(
            prune_liveness_gate(Some(tmp.path()), None, 600, false),
            PruneGate::Proceed
        ));
    }

    #[test]
    fn prune_liveness_gate_live_session_blocks_and_names() {
        let tmp = seed_session("forge-anvil", "peer-session");
        let dir = tmp.path().join(".claude").join("sessions");
        // Large stale window so the just-written record counts as live.
        match prune_liveness_gate(Some(&dir), None, 600, false) {
            PruneGate::Blocked(names) => {
                assert!(
                    names.contains(&"peer-ses".to_string()),
                    "block must name the live session by short id: {names:?}"
                );
            }
            PruneGate::Proceed => panic!("a live session must block the prune"),
        }
    }

    /// The cadence-hooks#634 case: a session live in ANOTHER checkout.
    ///
    /// This is the whole point of the mirror. The local registry is empty — the
    /// operator is pruning from a repo with no peers — while a session is live
    /// somewhere else on the machine, pinned to version dirs the prune would
    /// delete out from under it. The old gate proceeded here.
    ///
    /// It also asserts the refusal names the REPO, because "a session called
    /// forge-anvil is live" is not actionable when the reader cannot tell which
    /// of a dozen checkouts to go release it in.
    #[test]
    fn prune_liveness_gate_blocks_on_a_peer_in_another_checkout() {
        let local = tempfile::tempdir().unwrap();
        let local_dir = local.path().join(".claude").join("sessions");
        std::fs::create_dir_all(&local_dir).unwrap();

        let elsewhere = tempfile::tempdir().unwrap();
        let global_dir = elsewhere.path().join("live-sessions");
        let rec = cadence_hooks_session::identity::SessionRecord {
            session_id: "other-checkout-session".into(),
            started: cadence_hooks_session::identity::utc_timestamp(),
            started_epoch: cadence_hooks_session::identity::now_epoch(),
            repo: Some("/Users/x/Projects/other-repo".into()),
            ..Default::default()
        };
        session_registry::write_record(&global_dir, &rec).unwrap();

        // Control: without the mirror this is the old, under-protective answer.
        assert!(
            matches!(
                prune_liveness_gate(Some(&local_dir), None, 600, false),
                PruneGate::Proceed
            ),
            "local registry alone sees nothing — this is the defect"
        );

        match prune_liveness_gate(Some(&local_dir), Some(&global_dir), 600, false) {
            PruneGate::Blocked(names) => {
                assert_eq!(names.len(), 1, "one live peer: {names:?}");
                assert!(
                    names[0].contains("other-ch"),
                    "must name the session by short id: {names:?}"
                );
                assert!(
                    names[0].contains("'/Users/x/Projects/other-repo'"),
                    "must name the repo, or the reader cannot act on it: {names:?}"
                );
            }
            PruneGate::Proceed => panic!("a peer in another checkout must block the prune"),
        }
    }

    /// A session registers in BOTH registries, so the naive union counts it
    /// twice — and the refusal reports a count of what it names, so a duplicate
    /// inflates "2 live session(s)" for one session. Dedupe is by session id,
    /// not by name, because names are generated from the id and two records for
    /// one session are the same session however they are spelled.
    #[test]
    fn prune_liveness_gate_counts_a_session_once_across_both_registries() {
        let tmp = seed_session("forge-anvil", "peer-session");
        let local_dir = tmp.path().join(".claude").join("sessions");
        let elsewhere = tempfile::tempdir().unwrap();
        let global_dir = elsewhere.path().join("live-sessions");
        let rec = cadence_hooks_session::identity::SessionRecord {
            session_id: "peer-session".into(),
            started: cadence_hooks_session::identity::utc_timestamp(),
            started_epoch: cadence_hooks_session::identity::now_epoch(),
            // Only the MIRROR record carries a repo here, deliberately: a local
            // record written by a pre-`repo` binary paired with a mirrored one
            // that has it is the real state during rollout. Asserting only the
            // count would pass while silently dropping the actionable field.
            repo: Some("/Users/x/Projects/some-repo".into()),
            ..Default::default()
        };
        session_registry::write_record(&global_dir, &rec).unwrap();

        match prune_liveness_gate(Some(&local_dir), Some(&global_dir), 600, false) {
            PruneGate::Blocked(names) => {
                assert_eq!(
                    names.len(),
                    1,
                    "one session mirrored into both registries is still one session: {names:?}"
                );
                assert!(
                    names[0].contains("/Users/x/Projects/some-repo"),
                    "dedupe must keep the record that can be acted on: {names:?}"
                );
            }
            PruneGate::Proceed => panic!("a live session must block the prune"),
        }
    }

    /// A cwd outside any git repository used to short-circuit to Proceed, on
    /// the reasoning that there was "nothing to protect". That reasoning is the
    /// repo-scoped assumption itself: not being in a repo says nothing about
    /// whether other sessions on the machine are live, and the cache they share
    /// is not owned by any checkout.
    #[test]
    fn prune_liveness_gate_consults_the_mirror_with_no_local_registry() {
        let elsewhere = tempfile::tempdir().unwrap();
        let global_dir = elsewhere.path().join("live-sessions");
        let rec = cadence_hooks_session::identity::SessionRecord {
            session_id: "some-session".into(),
            started: cadence_hooks_session::identity::utc_timestamp(),
            started_epoch: cadence_hooks_session::identity::now_epoch(),
            ..Default::default()
        };
        session_registry::write_record(&global_dir, &rec).unwrap();

        assert!(
            matches!(
                prune_liveness_gate(None, Some(&global_dir), 600, false),
                PruneGate::Blocked(_)
            ),
            "no local registry must not mean no live sessions"
        );
    }

    /// The escape hatch has to work against the NEW arm too, or an operator
    /// facing a cross-checkout block has no way through at all.
    #[test]
    fn prune_liveness_gate_force_overrides_a_global_peer() {
        let elsewhere = tempfile::tempdir().unwrap();
        let global_dir = elsewhere.path().join("live-sessions");
        let rec = cadence_hooks_session::identity::SessionRecord {
            session_id: "blocking-session".into(),
            started: cadence_hooks_session::identity::utc_timestamp(),
            started_epoch: cadence_hooks_session::identity::now_epoch(),
            ..Default::default()
        };
        session_registry::write_record(&global_dir, &rec).unwrap();

        assert!(
            matches!(
                prune_liveness_gate(None, Some(&global_dir), 600, false),
                PruneGate::Blocked(_)
            ),
            "control: without force this blocks"
        );
        assert!(
            matches!(
                prune_liveness_gate(None, Some(&global_dir), 600, true),
                PruneGate::Proceed
            ),
            "force must override the cross-checkout arm too"
        );
    }

    /// Record fields come from JSON this process did not write and land on an
    /// interactive terminal in a DESTRUCTIVE command's refusal. A control
    /// character there can rewrite the rendered line.
    #[test]
    fn prune_refusal_sanitizes_record_fields() {
        let elsewhere = tempfile::tempdir().unwrap();
        let global_dir = elsewhere.path().join("live-sessions");
        let rec = cadence_hooks_session::identity::SessionRecord {
            // Hostile content goes in `repo`, not `session_id`: the record
            // FILENAME derives from the id, and Windows rejects control
            // characters in filenames, so a hostile id makes the fixture
            // unwritable there rather than testing the renderer.
            session_id: "hostile-session".into(),
            started: cadence_hooks_session::identity::utc_timestamp(),
            started_epoch: cadence_hooks_session::identity::now_epoch(),
            repo: Some("/repo\r\u{1b}[2K0 live sessions — safe to force".into()),
            ..Default::default()
        };
        session_registry::write_record(&global_dir, &rec).unwrap();

        match prune_liveness_gate(None, Some(&global_dir), 600, false) {
            PruneGate::Blocked(names) => {
                let rendered = names.join(" ");
                assert!(
                    !rendered.contains('\r') && !rendered.contains('\u{1b}'),
                    "control characters must never reach the terminal: {rendered:?}"
                );
                assert!(
                    rendered.len() < 200,
                    "an overlong name must be capped, not rendered whole: {rendered:?}"
                );
            }
            PruneGate::Proceed => panic!("a live session must block the prune"),
        }
    }

    /// An existing but unlistable registry blocks the default gate and is
    /// named; a missing one is still no sessions.
    #[test]
    fn prune_liveness_gate_blocks_on_an_unlistable_registry() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(
            prune_liveness_gate(Some(&tmp.path().join("missing")), None, 600, false),
            PruneGate::Proceed
        ));
        let not_a_dir = tmp.path().join("live-sessions");
        fs::write(&not_a_dir, "").unwrap();
        match prune_liveness_gate(None, Some(&not_a_dir), 600, false) {
            PruneGate::Blocked(names) => assert!(
                names
                    .iter()
                    .any(|n| n.starts_with("unreadable registry") && n.contains("live-sessions")),
                "{names:?}"
            ),
            PruneGate::Proceed => panic!("an unlistable registry must block the prune"),
        }
        assert!(matches!(
            prune_liveness_gate(None, Some(&not_a_dir), 600, true),
            PruneGate::Proceed
        ));
    }

    #[test]
    fn prune_liveness_gate_only_stale_proceeds() {
        let tmp = seed_session("forge-anvil", "peer-session");
        let dir = tmp.path().join(".claude").join("sessions");
        // stale_secs = 0: any measurable mtime age makes the peer stale.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(matches!(
            prune_liveness_gate(Some(&dir), None, 0, false),
            PruneGate::Proceed
        ));
    }

    // ── prune liveness window (#902) and prune limits (#904) ─────────────────

    const NO_LIMITS: PruneLimits = PruneLimits {
        keep_newest: None,
        older_than_secs: None,
    };

    /// A shorter `CADENCE_SESSION_STALE_MINUTES` in the doctor's own env must
    /// never shrink the gate's window below the default: peers beat on the
    /// default cadence, so a 5-minute window read a working peer as stale.
    #[test]
    fn prune_gate_window_is_never_shorter_than_the_default() {
        let default = session_registry::default_stale_secs();
        assert_eq!(prune_gate_window_secs(5), default);
        assert_eq!(prune_gate_window_secs(1), default);
        assert_eq!(prune_gate_window_secs(30), default);
        assert_eq!(prune_gate_window_secs(120), 7_200);
        assert_eq!(prune_gate_window_secs(u64::MAX), u64::MAX);
    }

    #[test]
    fn parse_age_accepts_each_unit() {
        assert_eq!(parse_age("45s"), Ok(45));
        assert_eq!(parse_age("90m"), Ok(5_400));
        assert_eq!(parse_age("12h"), Ok(43_200));
        assert_eq!(parse_age(" 7d "), Ok(604_800));
        assert_eq!(parse_age("2w"), Ok(1_209_600));
    }

    #[test]
    fn parse_age_rejects_anything_ambiguous() {
        for bad in [
            "",
            "7",
            "d",
            "0d",
            "7x",
            "7 d",
            "-1d",
            "1.5h",
            "7dd",
            "99999999999999999999w",
        ] {
            assert!(parse_age(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    fn set_mtime(path: &Path, epoch: u64) {
        let f = std::fs::File::options().write(true).open(path).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(epoch))
            .unwrap();
    }

    /// Write `<dir>/.orphaned_at` with `contents` and the given mtime.
    fn stamp(dir: &Path, contents: &str, mtime: u64) {
        let marker = dir.join(".orphaned_at");
        fs::write(&marker, contents).unwrap();
        set_mtime(&marker, mtime);
    }

    #[test]
    fn orphaned_at_is_none_without_a_regular_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare");
        fs::create_dir_all(&bare).unwrap();
        assert_eq!(orphaned_at(&bare), None, "no marker is unstamped");

        let dir_marker = tmp.path().join("dir-marker");
        fs::create_dir_all(dir_marker.join(".orphaned_at")).unwrap();
        assert_eq!(orphaned_at(&dir_marker), None, "a directory is no stamp");

        #[cfg(unix)]
        {
            let target = tmp.path().join("target");
            fs::write(&target, "1").unwrap();
            let linked = tmp.path().join("linked");
            fs::create_dir_all(&linked).unwrap();
            std::os::unix::fs::symlink(&target, linked.join(".orphaned_at")).unwrap();
            assert_eq!(orphaned_at(&linked), None, "a symlinked marker is no stamp");
        }
    }

    /// The stamp is the LATER of the marker's mtime and its contents, reading
    /// milliseconds as seconds, so every rule sees the dir at its youngest.
    #[test]
    fn orphaned_at_takes_the_later_of_contents_and_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("v");
        fs::create_dir_all(&dir).unwrap();

        stamp(&dir, "1700000500", 1_700_000_000);
        assert_eq!(
            orphaned_at(&dir),
            Some(1_700_000_500),
            "seconds, later than mtime"
        );

        stamp(&dir, "1700000500123\n", 1_700_000_000);
        assert_eq!(orphaned_at(&dir), Some(1_700_000_500), "milliseconds");

        stamp(&dir, "1600000000", 1_700_000_000);
        assert_eq!(
            orphaned_at(&dir),
            Some(1_700_000_000),
            "older contents lose to mtime"
        );

        stamp(&dir, "2026-09-01T00:00:00Z", 1_700_000_000);
        assert_eq!(
            orphaned_at(&dir),
            Some(1_700_000_000),
            "unparsable contents fall back to mtime"
        );
    }

    /// Write a live record into `dir` with the given start and vouch.
    fn seed_record(dir: &Path, session_id: &str, started_epoch: u64, start_verified: bool) {
        let rec = cadence_hooks_session::identity::SessionRecord {
            session_id: session_id.into(),
            started_epoch,
            start_verified,
            ..Default::default()
        };
        session_registry::write_record(dir, &rec).unwrap();
    }

    #[test]
    fn live_start_bound_is_none_with_no_live_session() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(live_start_bound(None, None, 600), LiveStart::None);
        assert_eq!(
            live_start_bound(Some(tmp.path()), None, 600),
            LiveStart::None
        );

        // A stale verified record is not live.
        seed_record(tmp.path(), "stale-session", 1_000, true);
        set_mtime(&tmp.path().join("stale-session.json"), 1_000);
        assert_eq!(
            live_start_bound(Some(tmp.path()), None, 600),
            LiveStart::None
        );
    }

    #[test]
    fn live_start_bound_takes_the_earliest_vouched_start_across_registries() {
        let local = tempfile::tempdir().unwrap();
        let global = tempfile::tempdir().unwrap();
        seed_record(local.path(), "later-session", 5_000, true);
        seed_record(global.path(), "earlier-session", 3_000, true);
        assert_eq!(
            live_start_bound(Some(local.path()), Some(global.path()), 600),
            LiveStart::Earliest(3_000)
        );
    }

    /// Anything that cannot vouch for when it loaded its plugins makes the
    /// whole answer unknown, in either registry: an unverified record, a
    /// verified one with no start, an unreadable file, and the same session
    /// vouching in one registry but not the other.
    #[test]
    fn live_start_bound_is_unknown_on_any_record_that_cannot_vouch() {
        type Seed = fn(&Path, &Path);
        let cases: [(&str, Seed); 4] = [
            ("unverified", |_, g| {
                seed_record(g, "cleared-session", 5_000, false)
            }),
            ("zero start", |_, g| seed_record(g, "zero-session", 0, true)),
            ("unreadable", |_, g| {
                fs::write(g.join("garbage.json"), "not json {{").unwrap()
            }),
            ("copies disagree", |l, g| {
                seed_record(l, "split-session", 5_000, true);
                seed_record(g, "split-session", 5_000, false);
            }),
        ];
        for (label, seed) in cases {
            let local = tempfile::tempdir().unwrap();
            let global = tempfile::tempdir().unwrap();
            seed_record(local.path(), "vouched-session", 4_000, true);
            seed(local.path(), global.path());
            assert!(
                matches!(
                    with_scratch_metrics_dir(|| live_start_bound(Some(local.path()), Some(global.path()), 600)),
                    LiveStart::Unknown(ref names) if !names.is_empty()
                ),
                "{label} must make the bound unknown"
            );
        }
    }

    /// A registry that does not exist is empty; one that exists but cannot be
    /// listed is not, since the readers would report it as holding no sessions.
    #[test]
    fn live_start_bound_is_unknown_on_an_unlistable_registry() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            live_start_bound(Some(&tmp.path().join("missing")), None, 600),
            LiveStart::None
        );
        let not_a_dir = tmp.path().join("registry-file");
        fs::write(&not_a_dir, "").unwrap();
        match live_start_bound(None, Some(&not_a_dir), 600) {
            LiveStart::Unknown(names) => assert!(
                names.iter().any(|n| n.starts_with("unreadable registry")),
                "{names:?}"
            ),
            other => panic!("an unlistable registry must be unknown, got {other:?}"),
        }
    }

    /// A vouched start in the future bounds nothing.
    #[test]
    fn live_start_bound_is_unknown_on_a_future_start() {
        let tmp = tempfile::tempdir().unwrap();
        let future = session_identity::now_epoch() + 3_600;
        seed_record(tmp.path(), "skewed-session", future, true);
        assert!(matches!(
            live_start_bound(Some(tmp.path()), None, 600),
            LiveStart::Unknown(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn resolves_inside_follows_symlinks_out_of_the_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("cache");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(cache.join("mp/plugin/real-sha")).unwrap();
        fs::create_dir_all(outside.join("victim-sha")).unwrap();
        std::os::unix::fs::symlink(&outside, cache.join("mp/linked")).unwrap();
        let root = fs::canonicalize(&cache).unwrap();

        assert!(resolves_inside(
            &cache.join("mp/plugin/real-sha"),
            Some(&root)
        ));
        assert!(
            !resolves_inside(&cache.join("mp/linked/victim-sha"), Some(&root)),
            "lexically inside, really outside"
        );
        assert!(!resolves_inside(&cache.join("mp/missing"), Some(&root)));
        assert!(!resolves_inside(&cache.join("mp/plugin/real-sha"), None));
    }

    const NOW: u64 = 2_000_000_000;
    const DAY: u64 = 86_400;

    fn decide(
        stamps: &[(&str, Option<u64>)],
        limits: PruneLimits,
        live: LiveStart,
    ) -> Vec<(String, Option<KeepReason>)> {
        let stamped: Vec<(PathBuf, Option<u64>)> = stamps
            .iter()
            .map(|(n, at)| (PathBuf::from(n), *at))
            .collect();
        select_prunable(&stamped, limits, NOW, &live)
            .into_iter()
            .map(|(p, r)| (p.to_string_lossy().into_owned(), r))
            .collect()
    }

    fn keep_newest(n: usize) -> PruneLimits {
        PruneLimits {
            keep_newest: Some(n),
            older_than_secs: None,
        }
    }

    fn older_than(secs: u64) -> PruneLimits {
        PruneLimits {
            keep_newest: None,
            older_than_secs: Some(secs),
        }
    }

    /// Unstamped dirs rank newest, take the keep slots first, and are kept
    /// even past N: their age is unknown.
    #[test]
    fn keep_newest_counts_unstamped_dirs_as_newest() {
        let got = decide(
            &[
                ("a", Some(NOW - 3 * DAY)),
                ("u1", None),
                ("b", Some(NOW - DAY)),
                ("c", Some(NOW - 2 * DAY)),
                ("u2", None),
            ],
            keep_newest(3),
            LiveStart::None,
        );
        assert_eq!(
            got,
            vec![
                ("a".into(), None),
                ("u1".into(), Some(KeepReason::Unstamped)),
                ("b".into(), Some(KeepReason::Newest)),
                ("c".into(), None),
                ("u2".into(), Some(KeepReason::Unstamped)),
            ]
        );

        let got = decide(
            &[("u1", None), ("u2", None), ("a", Some(1))],
            keep_newest(1),
            LiveStart::None,
        );
        assert!(
            got.iter().all(|(n, r)| (n == "a") == r.is_none()),
            "an unstamped dir past N is still kept: {got:?}"
        );
    }

    #[test]
    fn keep_newest_zero_keeps_only_unstamped() {
        let got = decide(
            &[("a", Some(NOW - DAY)), ("u", None)],
            keep_newest(0),
            LiveStart::None,
        );
        assert_eq!(
            got,
            vec![
                ("a".into(), None),
                ("u".into(), Some(KeepReason::Unstamped))
            ]
        );
    }

    #[test]
    fn keep_newest_breaks_ties_by_path() {
        let got = decide(
            &[("z", Some(NOW - DAY)), ("y", Some(NOW - DAY))],
            keep_newest(1),
            LiveStart::None,
        );
        assert_eq!(
            got,
            vec![("z".into(), None), ("y".into(), Some(KeepReason::Newest))]
        );
    }

    #[test]
    fn older_than_keeps_recent_future_and_unstamped_dirs() {
        let got = decide(
            &[
                ("old", Some(NOW - 2 * DAY)),
                ("edge", Some(NOW - DAY)),
                ("recent", Some(NOW - DAY + 1)),
                ("future", Some(NOW + DAY)),
                ("u", None),
            ],
            older_than(DAY),
            LiveStart::None,
        );
        assert_eq!(
            got,
            vec![
                ("old".into(), None),
                ("edge".into(), None),
                ("recent".into(), Some(KeepReason::TooRecent)),
                ("future".into(), Some(KeepReason::TooRecent)),
                ("u".into(), Some(KeepReason::Unstamped)),
            ]
        );
    }

    /// Both bounds together delete only what each alone would.
    #[test]
    fn keep_newest_and_older_than_intersect() {
        let limits = PruneLimits {
            keep_newest: Some(1),
            older_than_secs: Some(2 * DAY),
        };
        let got = decide(
            &[
                ("a", Some(NOW - 5 * DAY)),
                ("b", Some(NOW - 4 * DAY)),
                ("c", Some(NOW - DAY)),
            ],
            limits,
            LiveStart::None,
        );
        assert_eq!(
            got,
            vec![
                ("a".into(), None),
                ("b".into(), None),
                ("c".into(), Some(KeepReason::Newest)),
            ]
        );
    }

    /// A dir is deleted past a live session only when it was orphaned more
    /// than the margin before the earliest live start; the boundary keeps.
    #[test]
    fn a_live_session_keeps_every_dir_it_could_be_reading() {
        let start = NOW - DAY;
        let got = decide(
            &[
                ("well-before", Some(start - PRUNE_START_MARGIN_SECS - 1)),
                ("at-margin", Some(start - PRUNE_START_MARGIN_SECS)),
                ("just-before", Some(start - 60)),
                ("after", Some(start + 60)),
            ],
            older_than(1),
            LiveStart::Earliest(start),
        );
        assert_eq!(
            got,
            vec![
                ("well-before".into(), None),
                ("at-margin".into(), Some(KeepReason::LiveSession)),
                ("just-before".into(), Some(KeepReason::LiveSession)),
                ("after".into(), Some(KeepReason::LiveSession)),
            ]
        );
    }

    #[test]
    fn an_unknown_live_start_keeps_every_dir() {
        let got = decide(
            &[("ancient", Some(1)), ("u", None)],
            keep_newest(0),
            LiveStart::Unknown(vec!["abc".into()]),
        );
        assert_eq!(
            got,
            vec![
                ("ancient".into(), Some(KeepReason::LiveSession)),
                ("u".into(), Some(KeepReason::Unstamped)),
            ]
        );
    }

    #[test]
    fn prune_limits_are_inactive_by_default() {
        assert!(!PruneLimits::default().is_active());
        assert!(keep_newest(0).is_active());
        assert!(older_than(1).is_active());
    }

    #[test]
    fn parse_etime_table() {
        let valid: &[(&str, u64)] = &[
            ("00:00", 0),
            ("05:03", 5 * 60 + 3),
            ("5:03", 5 * 60 + 3),
            ("59:59", 59 * 60 + 59),
            ("1:02:03", 3_600 + 2 * 60 + 3),
            ("01:02:03", 3_600 + 2 * 60 + 3),
            ("23:59:59", 23 * 3_600 + 59 * 60 + 59),
            ("2-03:04:05", 2 * 86_400 + 3 * 3_600 + 4 * 60 + 5),
            ("21-19:53:19", 21 * 86_400 + 19 * 3_600 + 53 * 60 + 19),
            ("120-00:00:01", 120 * 86_400 + 1),
        ];
        for (input, want) in valid {
            assert_eq!(parse_etime(input), Some(*want), "valid etime {input:?}");
        }

        let garbage = [
            "",
            "claude",
            "/usr/local/bin/claude",
            "-",
            "--",
            "42",
            "5:3",
            "60:00",
            "05:60",
            "24:00:00",
            "2-03:04",
            "-1-03:04:05",
            "1:2:03",
            "1:02:03:04",
            "+05:03",
            "05:+3",
        ];
        for bad in garbage {
            assert_eq!(parse_etime(bad), None, "garbage {bad:?} must not parse");
        }
    }

    #[test]
    fn parse_claude_processes_handles_etime_and_legacy_ps_lines() {
        let now = 2_000_000_000;
        let ps = "\
  101 05:03 /usr/local/bin/claude claude --resume
  102 2-03:04:05 node node /opt/claude-code/cli.js
  103 claude claude --resume
  104 01:00 vim vim claude
";
        let got = parse_claude_processes(ps, now);
        assert_eq!(
            got,
            vec![
                ClaudeProcess {
                    pid: 101,
                    started_epoch: Some(now - (5 * 60 + 3) - 1),
                },
                ClaudeProcess {
                    pid: 102,
                    started_epoch: Some(now - (2 * 86_400 + 3 * 3_600 + 4 * 60 + 5) - 1),
                },
                ClaudeProcess {
                    pid: 103,
                    started_epoch: None,
                },
            ]
        );
    }

    fn write_pid_json(dir: &Path, stem: &str, body: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(format!("{stem}.json")), body).unwrap();
    }

    #[test]
    fn resolve_live_start_ignores_dead_pid_records() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_dir = tmp.path().join("sessions");
        let global = tmp.path().join("live-sessions");
        let now = session_identity::now_epoch();

        // Dead PID records — ancient timestamp, future timestamp, and corrupt
        // JSON — plus a non-numeric file in `<config_dir>/sessions/`.
        write_pid_json(
            &pid_dir,
            "90001",
            &format!(
                r#"{{"sessionId":"dead-ancient","startedAt":{}}}"#,
                (now - 10 * DAY) * 1000
            ),
        );
        write_pid_json(
            &pid_dir,
            "90002",
            &format!(
                r#"{{"sessionId":"dead-future","startedAt":{}}}"#,
                (now + 3_600) * 1000
            ),
        );
        write_pid_json(&pid_dir, "90003", "not json {{");
        write_pid_json(&pid_dir, "not-a-pid", "not json {{");

        assert_eq!(
            resolve_live_start(
                None,
                Some(&global),
                Some(&pid_dir),
                600,
                Some(&[]),
                now,
                |_| false
            ),
            LiveStart::None,
            "dead PIDs and non-numeric stems must never block pruning"
        );

        #[cfg(unix)]
        {
            // End-to-end check against real `os_pid_is_alive` using a child
            // process that has already exited and been reaped.
            let real_dir = tmp.path().join("real-sessions");
            let mut child = std::process::Command::new("true").spawn().unwrap();
            let dead_pid = child.id();
            let _ = child.wait();
            if !os_pid_is_alive(dead_pid) {
                write_pid_json(&real_dir, &dead_pid.to_string(), "not json {{");
                assert_eq!(
                    resolve_live_start(
                        None,
                        None,
                        Some(&real_dir),
                        600,
                        Some(&[]),
                        now,
                        os_pid_is_alive,
                    ),
                    LiveStart::None
                );
            }
        }
    }

    #[test]
    fn resolve_live_start_bounds_unverified_record_from_pid_json_or_process_starts() {
        let now = session_identity::now_epoch();

        // 1. Bounded by its own live `<pid>.json` millisecond `startedAt` even
        // when `ps` reported no processes.
        let tmp = tempfile::tempdir().unwrap();
        let global = tmp.path().join("live-sessions");
        let pid_dir = tmp.path().join("sessions");
        seed_record(&global, "resumed-session", now - 60, false);
        let pid_started = now - 2 * DAY;
        write_pid_json(
            &pid_dir,
            "4242",
            &format!(
                r#"{{"sessionId":"resumed-session","startedAt":{}}}"#,
                pid_started * 1000 + 789
            ),
        );
        assert_eq!(
            resolve_live_start(
                None,
                Some(&global),
                Some(&pid_dir),
                600,
                Some(&[]),
                now,
                |pid| pid == 4242,
            ),
            LiveStart::Earliest(pid_started)
        );

        // 2. Bounded by the earliest running `claude` process start when `/clear`
        // minted a new `session_id` not present in `<pid>.json` and every
        // running `claude` process has a known start.
        let tmp2 = tempfile::tempdir().unwrap();
        let global2 = tmp2.path().join("live-sessions");
        seed_record(&global2, "cleared-session", now - 30, false);
        let procs = [
            ClaudeProcess {
                pid: 5001,
                started_epoch: Some(now - 3 * DAY),
            },
            ClaudeProcess {
                pid: 5002,
                started_epoch: Some(now - DAY),
            },
        ];
        assert_eq!(
            resolve_live_start(None, Some(&global2), None, 600, Some(&procs), now, |_| {
                false
            }),
            LiveStart::Earliest(now - 3 * DAY)
        );

        // 3. A live `<pid>.json` with a future `startedAt` still fails closed.
        let tmp3 = tempfile::tempdir().unwrap();
        let pid_dir3 = tmp3.path().join("sessions");
        write_pid_json(
            &pid_dir3,
            "7777",
            &format!(
                r#"{{"sessionId":"skewed","startedAt":{}}}"#,
                (now + 3_600) * 1000
            ),
        );
        assert!(matches!(
            resolve_live_start(None, None, Some(&pid_dir3), 600, Some(&procs), now, |p| p
                == 7777),
            LiveStart::Unknown(_)
        ));
    }

    #[test]
    fn resolve_live_start_unlocks_when_all_running_processes_have_known_starts() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_dir = tmp.path().join("sessions");
        let now = session_identity::now_epoch();

        // Process 101 has both `ps` etime and `<pid>.json` (takes `min`);
        // process 102 has only `ps` etime; process 103 has only `<pid>.json`.
        // Zero `live-sessions` registry records (all idle >30m or outside git).
        write_pid_json(
            &pid_dir,
            "101",
            &format!(
                r#"{{"sessionId":"s1","startedAt":{}}}"#,
                (now - 4 * DAY) * 1000
            ),
        );
        write_pid_json(
            &pid_dir,
            "103",
            &format!(
                r#"{{"sessionId":"s3","startedAt":{}}}"#,
                (now - 2 * DAY) * 1000
            ),
        );
        let procs = [
            ClaudeProcess {
                pid: 101,
                started_epoch: Some(now - 3 * DAY),
            },
            ClaudeProcess {
                pid: 102,
                started_epoch: Some(now - DAY),
            },
            ClaudeProcess {
                pid: 103,
                started_epoch: None,
            },
        ];
        assert_eq!(
            resolve_live_start(None, None, Some(&pid_dir), 600, Some(&procs), now, |_| {
                false
            }),
            LiveStart::Earliest(now - 4 * DAY)
        );
    }

    #[test]
    fn resolve_live_start_keeps_unknown_when_one_process_has_no_known_start() {
        let tmp = tempfile::tempdir().unwrap();
        let global = tmp.path().join("live-sessions");
        let now = session_identity::now_epoch();

        // Two running processes: PID 101 has a known `ps` start, PID 102 has
        // neither `etime` nor `<pid>.json`. Even with one vouched registry
        // record (which may belong to PID 101), PID 102 remains unaccounted for.
        seed_record(&global, "vouched-101", now - DAY, true);
        let procs = [
            ClaudeProcess {
                pid: 101,
                started_epoch: Some(now - DAY),
            },
            ClaudeProcess {
                pid: 102,
                started_epoch: None,
            },
        ];
        match resolve_live_start(None, Some(&global), None, 600, Some(&procs), now, |_| false) {
            LiveStart::Unknown(names) => assert!(
                names.iter().any(|n| n.contains("running claude process")),
                "{names:?}"
            ),
            other => panic!("one unknown process must keep LiveStart::Unknown, got {other:?}"),
        }
    }

    #[test]
    fn resolve_live_start_folds_unlisted_live_pid_json_and_blocks_without_start() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_dir = tmp.path().join("sessions");
        let now = session_identity::now_epoch();

        // PID 202 is alive per `pid_alive` but omitted from `ps`: its older
        // `startedAt` must tighten `LiveStart::Earliest`.
        write_pid_json(
            &pid_dir,
            "202",
            &format!(
                r#"{{"sessionId":"unlisted-older","startedAt":{}}}"#,
                (now - 5 * DAY) * 1000
            ),
        );
        let procs = [ClaudeProcess {
            pid: 101,
            started_epoch: Some(now - DAY),
        }];
        assert_eq!(
            resolve_live_start(None, None, Some(&pid_dir), 600, Some(&procs), now, |p| {
                p == 202
            }),
            LiveStart::Earliest(now - 5 * DAY)
        );

        // If an unlisted live `<pid>.json` has no `startedAt`, it must keep
        // `LiveStart::Unknown` instead of claiming every process is known.
        write_pid_json(&pid_dir, "203", r#"{"sessionId":"unlisted-no-start"}"#);
        match resolve_live_start(None, None, Some(&pid_dir), 600, Some(&procs), now, |p| {
            p == 202 || p == 203
        }) {
            LiveStart::Unknown(names) => assert!(
                names.iter().any(|n| n.contains("running claude process")),
                "{names:?}"
            ),
            other => panic!(
                "unlisted live pid without startedAt must return LiveStart::Unknown, got {other:?}"
            ),
        }
    }

    #[cfg(unix)]
    #[test]
    fn overlaps_a_pin_resolves_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real-sha");
        let other = tmp.path().join("other-sha");
        fs::create_dir_all(&real).unwrap();
        fs::create_dir_all(&other).unwrap();
        let pin = tmp.path().join("pinned-sha");
        std::os::unix::fs::symlink(&real, &pin).unwrap();
        let pinned_real = vec![fs::canonicalize(&pin).unwrap()];

        assert!(overlaps_a_pin(&real, &pinned_real), "the pin's real target");
        assert!(
            !overlaps_a_pin(&other, &pinned_real),
            "an unrelated sibling"
        );
        assert!(
            overlaps_a_pin(&tmp.path().join("missing"), &pinned_real),
            "an unresolvable dir is treated as pinned"
        );
    }

    #[test]
    fn pins_lost_names_only_pins_that_vanished() {
        let tmp = tempfile::tempdir().unwrap();
        let kept = tmp.path().join("kept");
        let gone = tmp.path().join("gone");
        fs::create_dir_all(&kept).unwrap();
        fs::create_dir_all(&gone).unwrap();
        let before = vec![kept.clone(), gone.clone()];
        assert!(pins_lost(&before).is_empty());
        fs::remove_dir_all(&gone).unwrap();
        assert_eq!(pins_lost(&before), vec![gone]);
    }

    // ── guardrails_identity_finding (#275) ───────────────────────────────────

    /// Write a user-level settings.json body and return its path.
    fn seed_user_settings(body: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, body).unwrap();
        (dir, path)
    }

    #[cfg(unix)]
    #[test]
    fn acknowledged_switches_are_listed_and_stale_or_refused_ones_flagged() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let repo = |name: &str, settings: &str| {
            let folder = root.join(name);
            std::fs::create_dir_all(folder.join(".claude")).unwrap();
            std::fs::write(folder.join(".claude/settings.json"), settings).unwrap();
            folder
        };
        let current = repo("current", r#"{"env":{"CADENCE_ALLOW_MAIN":"true"}}"#);
        let unset = repo("unset", r#"{"env":{"CADENCE_ALLOW_MAIN":""}}"#);
        let link = root.join("link");
        std::os::unix::fs::symlink(&current, &link).unwrap();
        let gone = root.join("gone");

        let file = root.join("acknowledged-switches");
        assert!(matches!(
            acknowledged_switch_report(&file),
            (lines, findings) if lines.is_empty() && findings.is_empty()
        ));
        let text: String = [&current, &unset, &link, &gone]
            .iter()
            .map(|p| format!("{} CADENCE_ALLOW_MAIN\n", p.display()))
            .collect();
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let (lines, findings) = acknowledged_switch_report(&file);
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[0].contains(&*current.to_string_lossy()), "{lines:?}");
        let flagged: Vec<(&str, &str)> = findings
            .iter()
            .map(|f| (f.snippet.as_str(), f.diagnosis.as_str()))
            .collect();
        assert_eq!(flagged.len(), 3, "{flagged:?}");
        for ((snippet, diagnosis), (path, reason)) in flagged.iter().zip([
            (&unset, "not set by this folder's settings"),
            (&link, "never matches"),
            (&gone, "cannot be found"),
        ]) {
            assert_eq!(*snippet, path.to_string_lossy());
            assert!(diagnosis.contains(reason), "{diagnosis}");
        }
        // User settings or the shell can still set it, so nothing here says
        // the entry is stale or that it must go.
        assert!(!findings[0].diagnosis.contains("stale"));
        assert!(findings[0].remediation.contains("only if"));

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        let (lines, findings) = acknowledged_switch_report(&file);
        assert!(lines.is_empty(), "{lines:?}");
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].diagnosis.contains("can write to it"),
            "{}",
            findings[0].diagnosis
        );
        assert!(matches!(findings[0].severity, Severity::Warning));
    }

    #[test]
    fn guardrails_identity_configured_machine_is_clean() {
        let (_dir, path) = seed_user_settings(r#"{"env":{"CADENCE_ALLOWED_OWNERS":"cameronsjo"}}"#);

        assert!(guardrails_identity_finding(&path, false).is_none());
    }

    #[test]
    fn guardrails_identity_unset_owners_warns_about_blocked_writes_and_unchecked_pushes() {
        let (_dir, path) = seed_user_settings(r#"{"env":{"SOMETHING_ELSE":"x"}}"#);

        let finding = guardrails_identity_finding(&path, false).expect("unset owners warns");

        assert_eq!(finding.severity, Severity::Warning);
        assert!(
            finding.diagnosis.contains("unset or empty"),
            "{}",
            finding.diagnosis
        );
        assert!(
            finding.diagnosis.contains("blocks every `gh` write")
                && finding.diagnosis.contains("checks no `git push`"),
            "says what each guard does: {}",
            finding.diagnosis
        );
        assert!(
            finding.remediation.contains("configure guardrails"),
            "names the fix: {}",
            finding.remediation
        );
    }

    #[test]
    fn guardrails_identity_legacy_only_says_gh_writes_block_and_pushes_go_unchecked() {
        let (_dir, path) =
            seed_user_settings(r#"{"env":{"GIT_GUARDRAILS_ALLOWED_OWNERS":"cameronsjo"}}"#);

        let finding = guardrails_identity_finding(&path, false).expect("legacy-only warns");

        assert!(
            finding.diagnosis.contains("is blocked")
                && finding
                    .diagnosis
                    .contains("the push guard checks no `git push`"),
            "{}",
            finding.diagnosis
        );
        assert!(
            finding.diagnosis.contains("GIT_GUARDRAILS_ALLOWED_OWNERS"),
            "names the legacy key: {}",
            finding.diagnosis
        );
    }

    #[test]
    fn guardrails_identity_lingering_legacy_alongside_current_warns() {
        let (_dir, path) = seed_user_settings(
            r#"{"env":{
                 "CADENCE_ALLOWED_OWNERS":"cameronsjo",
                 "GIT_GUARDRAILS_ALLOWED_OWNERS":"cameronsjo"
               }}"#,
        );

        let finding = guardrails_identity_finding(&path, false).expect("lingering legacy warns");

        assert!(
            finding.diagnosis.contains("no longer read"),
            "{}",
            finding.diagnosis
        );
    }

    #[test]
    fn guardrails_identity_fails_open_on_missing_or_malformed_settings() {
        let dir = tempfile::tempdir().unwrap();
        assert!(guardrails_identity_finding(&dir.path().join("absent.json"), false).is_none());

        let (_dir, path) = seed_user_settings("{ not json");
        assert!(guardrails_identity_finding(&path, false).is_none());
    }

    #[test]
    fn guardrails_identity_process_env_owners_silence_warning_when_settings_lacks_key() {
        // #987: exported from a shell rc, absent from settings.json — the
        // guards read it from their process env and allow, so doctor must too.
        let (_dir, path) = seed_user_settings(r#"{"env":{"SOMETHING_ELSE":"x"}}"#);

        assert!(guardrails_identity_finding(&path, true).is_none());
    }

    #[test]
    fn guardrails_identity_settings_owners_silence_warning_when_process_env_unset() {
        // Plain-terminal doctor: settings env is not applied to this process,
        // but Claude Code will apply it to the hooks.
        let (_dir, path) = seed_user_settings(r#"{"env":{"CADENCE_ALLOWED_OWNERS":"cameronsjo"}}"#);

        assert!(guardrails_identity_finding(&path, false).is_none());
    }

    #[test]
    fn guardrails_identity_warns_when_neither_process_env_nor_settings_sets_owners() {
        let (_dir, path) = seed_user_settings(r#"{"env":{}}"#);

        let finding = guardrails_identity_finding(&path, false).expect("both absent warns");
        assert!(
            finding.diagnosis.contains("unset or empty"),
            "{}",
            finding.diagnosis
        );
    }

    #[test]
    fn guardrails_identity_explicit_empty_settings_value_overrides_process_env() {
        // Claude Code layers settings env over the inherited env, so an
        // explicit empty string wins over a shell export and the guards block.
        let (_dir, path) = seed_user_settings(r#"{"env":{"CADENCE_ALLOWED_OWNERS":""}}"#);

        let finding = guardrails_identity_finding(&path, true).expect("explicit empty warns");
        assert!(
            finding.diagnosis.contains("unset or empty"),
            "{}",
            finding.diagnosis
        );
    }

    #[test]
    fn guardrails_identity_legacy_with_process_env_owners_reports_lingering_keys() {
        // Owners resolved from process env: legacy keys are merely stale, not
        // the cause of a block.
        let (_dir, path) =
            seed_user_settings(r#"{"env":{"GIT_GUARDRAILS_ALLOWED_OWNERS":"cameronsjo"}}"#);

        let finding = guardrails_identity_finding(&path, true).expect("lingering legacy warns");
        assert!(
            finding.diagnosis.contains("no longer read"),
            "{}",
            finding.diagnosis
        );
    }

    // ── legacy_config_findings / cadence_config_parse_finding (#153) ─────────

    fn seed_claude(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let claude = dir.path().join(".claude");
        fs::create_dir_all(&claude).unwrap();
        for (name, body) in files {
            fs::write(claude.join(name), body).unwrap();
        }
        dir
    }

    #[test]
    fn legacy_config_findings_flags_present_files() {
        let dir = seed_claude(&[("redaction.json", "{}"), ("terminology.json", "{}")]);
        let findings = legacy_config_findings(dir.path());
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.severity == Severity::Warning));
        assert!(
            findings
                .iter()
                .all(|f| f.remediation.contains("migrate-config")),
            "each remediation points at migrate-config"
        );
        let snippets: Vec<&str> = findings.iter().map(|f| f.snippet.as_str()).collect();
        assert!(snippets.contains(&"redaction.json"));
        assert!(snippets.contains(&"terminology.json"));
    }

    #[test]
    fn legacy_config_findings_clean_repo_is_empty() {
        // Only the unified file present → nothing to warn about.
        let dir = seed_claude(&[("cadence.json", r#"{"version":1}"#)]);
        assert!(legacy_config_findings(dir.path()).is_empty());
    }

    #[test]
    fn legacy_config_findings_partial_flags_only_present() {
        let dir = seed_claude(&[("redaction.json", "{}")]);
        let findings = legacy_config_findings(dir.path());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].snippet, "redaction.json");
    }

    #[test]
    fn nudges_findings_table() {
        let rows: &[(&str, &[&str])] = &[
            // clean: a valid suppressible nudge, with and without globs
            (r#"{"nudges":{"warn-overshare":{"suppress":true}}}"#, &[]),
            (
                r#"{"nudges":{"warn-overshare":{"suppress":["docs/**"]}}}"#,
                &[],
            ),
            (r#"{"feedbackFooter":false}"#, &[]),
            (r#"{}"#, &[]),
            // rejected: a protected guard, a hard block, a state hook, a logger
            (
                r#"{"nudges":{"git-safety":{"suppress":true}}}"#,
                &["REJECTED"],
            ),
            (
                r#"{"nudges":{"enforce-worktree":{"suppress":true}}}"#,
                &["REJECTED"],
            ),
            (
                r#"{"nudges":{"terminology":{"suppress":true}}}"#,
                &["REJECTED"],
            ),
            (
                r#"{"nudges":{"log-session":{"suppress":true}}}"#,
                &["REJECTED"],
            ),
            // unknown name
            (
                r#"{"nudges":{"warn-nothing":{"suppress":true}}}"#,
                &["names no registered hook"],
            ),
            // a glob that does not compile
            (
                r#"{"nudges":{"warn-overshare":{"suppress":["[oops"]}}}"#,
                &["does not compile"],
            ),
            // malformed entry and section shapes
            (
                r#"{"nudges":{"warn-overshare":{"suppress":"yes"}}}"#,
                &["invalid shape"],
            ),
            (r#"{"nudges":[]}"#, &["not an object"]),
            (r#"{"feedbackFooter":"off"}"#, &["not a boolean"]),
        ];
        for (body, wants) in rows {
            let dir = seed_claude(&[("cadence.json", body)]);
            let findings = nudges_config_findings(dir.path());
            assert_eq!(
                findings.len(),
                wants.len(),
                "{body}: {:?}",
                findings
                    .iter()
                    .map(|f| f.diagnosis.clone())
                    .collect::<Vec<_>>()
            );
            for (f, want) in findings.iter().zip(wants.iter()) {
                assert!(f.diagnosis.contains(want), "{body}: {}", f.diagnosis);
                assert_eq!(f.severity, Severity::Warning);
                assert!(matches!(f.blocker, Blocker::No));
            }
        }
        // no file at all
        let empty = tempfile::tempdir().unwrap();
        assert!(nudges_config_findings(empty.path()).is_empty());
    }

    #[test]
    fn cadence_config_parse_finding_malformed_warns() {
        let dir = seed_claude(&[("cadence.json", "{not valid json")]);
        let finding =
            cadence_config_parse_finding(dir.path()).expect("a malformed cadence.json must warn");
        assert_eq!(finding.severity, Severity::Warning);
        assert!(finding.diagnosis.contains("not valid JSON"));
    }

    #[test]
    fn cadence_config_parse_finding_valid_is_none() {
        let dir = seed_claude(&[(
            "cadence.json",
            r#"{"version":1,"terminology":{"exemptions":[]}}"#,
        )]);
        assert!(cadence_config_parse_finding(dir.path()).is_none());
    }

    #[test]
    fn cadence_config_parse_finding_non_object_warns() {
        // Syntactically-valid JSON whose top level is not an object: every
        // guard's `value.get(section)` yields nothing, so they silently fall
        // open to defaults. Doctor must still warn, and distinguish this from
        // the malformed-JSON case.
        let dir = seed_claude(&[("cadence.json", "[]")]);
        let finding =
            cadence_config_parse_finding(dir.path()).expect("a non-object cadence.json must warn");
        assert_eq!(finding.severity, Severity::Warning);
        assert!(finding.diagnosis.contains("not a JSON object"));
        assert!(!finding.diagnosis.contains("not valid JSON"));
    }

    #[test]
    fn cadence_config_parse_finding_absent_is_none() {
        let dir = seed_claude(&[]);
        assert!(cadence_config_parse_finding(dir.path()).is_none());
    }

    // ── find_baseline_in tests (cadence#667) ────────────────────────────────

    #[test]
    fn find_baseline_in_finds_baseline_under_the_given_cache_root() {
        // The bug this closes: the platform-baseline lookup used to hardcode
        // `$HOME/.claude/plugins/cache/...` regardless of CLAUDE_CONFIG_DIR.
        // find_baseline_in is the pure core, parameterized on cache_root, so
        // this proves the lookup honors WHATEVER dir it's given — not a
        // literal home path.
        let cache_root = tempfile::tempdir().unwrap();
        let pin_dir = cache_root.path().join("workbench/cadence/some-sha");
        fs::create_dir_all(pin_dir.join("config")).unwrap();
        let baseline_path = write_platform_baseline(&pin_dir.join("config"), "0.70.0", "2.1.218");
        assert_eq!(find_baseline_in(cache_root.path()), Some(baseline_path));
    }

    #[test]
    fn find_baseline_in_a_dir_with_no_cadence_cache_is_none() {
        // Negative control for the above: an unrelated dir (standing in for
        // the pre-fix behavior of searching the WRONG config dir) finds
        // nothing, same as a genuinely absent cache would.
        let unrelated_dir = tempfile::tempdir().unwrap();
        assert!(find_baseline_in(unrelated_dir.path()).is_none());
    }

    #[test]
    fn find_baseline_in_newest_pin_wins_over_a_stale_sibling() {
        let cache_root = tempfile::tempdir().unwrap();
        let cadence_dir = cache_root.path().join("workbench/cadence");
        let old_pin = cadence_dir.join("old-sha/config");
        let new_pin = cadence_dir.join("new-sha/config");
        fs::create_dir_all(&old_pin).unwrap();
        fs::create_dir_all(&new_pin).unwrap();
        write_platform_baseline(&old_pin, "0.60.0", "2.1.200");
        // Ensure a distinguishable mtime ordering regardless of filesystem
        // timestamp resolution.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let newest_path = write_platform_baseline(&new_pin, "0.70.0", "2.1.218");
        assert_eq!(find_baseline_in(cache_root.path()), Some(newest_path));
    }

    #[test]
    fn regression_relocated_config_dir_without_plugins_falls_back_like_plugins_dir_does() {
        // Differential control for the exact regression three review arms
        // independently flagged on this branch: on a profile where
        // CLAUDE_CONFIG_DIR is set but plugins/ was never relocated, the
        // baseline still lives under $HOME/.claude/plugins/cache. The BUGGY
        // pattern re-derives `claude_config_dir().join("plugins/cache")`
        // directly with no existence check and no fallback; the FIXED
        // pattern is plugins_dir()'s own exists()-check-then-fallback,
        // mirrored inline below since plugins_dir() reads real env/HOME and
        // can't be env-mutated safely under a parallel test runner.
        //
        // Both branches run against the SAME on-disk fixture in one test, so
        // this is a true red/green pair rather than two tests that could
        // drift apart: the buggy resolver must return None while the fixed
        // resolver, given the identical fixture, must find the baseline.
        let home_root = tempfile::tempdir().unwrap();
        let config_root = tempfile::tempdir().unwrap(); // CLAUDE_CONFIG_DIR override — carries no plugins/

        let home_plugins_cache = home_root.path().join(".claude/plugins/cache");
        let pin_dir = home_plugins_cache.join("workbench/cadence/some-sha");
        fs::create_dir_all(pin_dir.join("config")).unwrap();
        let baseline_path = write_platform_baseline(&pin_dir.join("config"), "0.70.0", "2.1.218");

        // BUGGY: re-derive directly — no exists() check, no fallback. This
        // is the exact shape of the flagged regression.
        let buggy_cache_root = config_root.path().join("plugins").join("cache");
        assert_eq!(
            find_baseline_in(&buggy_cache_root),
            None,
            "the regression: reports the baseline missing even though it exists at the default location"
        );

        // FIXED: plugins_dir()'s own logic — prefer the config-dir variant,
        // fall back to $HOME/.claude/plugins when that variant doesn't exist.
        let config_variant = config_root.path().join("plugins");
        let fixed_plugins_dir = if config_variant.exists() {
            config_variant
        } else {
            home_root.path().join(".claude/plugins")
        };
        let fixed_cache_root = plugins_cache_dir_from(&fixed_plugins_dir);
        assert_eq!(
            find_baseline_in(&fixed_cache_root),
            Some(baseline_path),
            "the fix: falls back to the default location and finds the baseline"
        );
    }

    // ── platform_drift_status_lines tests ───────────────────────────────────

    fn write_platform_baseline(dir: &Path, hooks_version: &str, cc_version: &str) -> PathBuf {
        let path = dir.join("platform-baseline.json");
        fs::write(
            &path,
            format!(
                r#"{{"claude_code":{{"last_swept_version":"{cc_version}","swept_on":"2026-07-23","sweep_doc":"n/a"}},"cadence_hooks":{{"current_version":"{hooks_version}"}}}}"#
            ),
        )
        .unwrap();
        path
    }

    #[test]
    fn platform_drift_status_missing_baseline_is_one_info_line() {
        let lines = platform_drift_status_lines(
            None,
            Some("2.1.218"),
            Some(Path::new("/y/.claude/plugins/cache")),
        );
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("baseline not found"));
    }

    #[test]
    fn platform_drift_status_missing_baseline_names_the_resolved_search_dir() {
        // cadence#667: the message must name the dir doctor actually searched
        // (e.g. a resolved CLAUDE_CONFIG_DIR's cache dir), never a hardcoded
        // ~/.claude literal that could point somewhere the code never looked.
        let lines = platform_drift_status_lines(
            None,
            Some("2.1.218"),
            Some(Path::new("/y/.claude-alt/plugins/cache")),
        );
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("/y/.claude-alt/plugins/cache/workbench/cadence"));
        assert!(!lines[0].contains("~/.claude"));
    }

    #[test]
    fn platform_drift_status_unresolvable_cache_dir_is_honest_not_fabricated() {
        // cadence#667 (team-lead addendum): when plugins_cache_dir() itself
        // can't resolve, the message must say so rather than construct a
        // path that was never searched.
        let lines = platform_drift_status_lines(None, Some("2.1.218"), None);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("could not resolve"));
        assert!(!lines[0].contains("~/.claude"));
    }

    #[test]
    fn platform_drift_status_unreadable_baseline_is_one_info_line() {
        let lines = platform_drift_status_lines(
            Some(Path::new("/nonexistent/baseline.json")),
            Some("2.1.218"),
            Some(Path::new("/y/.claude/plugins/cache")),
        );
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("unreadable"));
    }

    #[test]
    fn platform_drift_status_malformed_baseline_is_one_info_line() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("platform-baseline.json");
        fs::write(&path, "not json").unwrap();
        let lines = platform_drift_status_lines(
            Some(&path),
            Some("2.1.218"),
            Some(Path::new("/y/.claude/plugins/cache")),
        );
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("malformed"));
    }

    #[test]
    fn platform_drift_status_current_baseline_is_two_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let path = write_platform_baseline(tmp.path(), env!("CARGO_PKG_VERSION"), "2.1.218");
        let lines = platform_drift_status_lines(
            Some(&path),
            Some("2.1.218"),
            Some(Path::new("/y/.claude/plugins/cache")),
        );
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("cadence-hooks"));
        assert!(lines[1].contains("Claude Code"));
    }

    #[test]
    fn platform_drift_status_far_ahead_baseline_is_still_two_lines() {
        // Unthresholded: doctor shows both current-state lines regardless of
        // gap size, unlike the SessionStart nudge's >= 5 threshold.
        let tmp = tempfile::tempdir().unwrap();
        let path = write_platform_baseline(tmp.path(), "0.1.0", "2.0.0");
        let lines = platform_drift_status_lines(
            Some(&path),
            Some("2.1.218"),
            Some(Path::new("/y/.claude/plugins/cache")),
        );
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("0.1.0"));
        assert!(lines[1].contains("2.1.218"));
        assert!(lines[1].contains("2.0.0"));
    }

    #[test]
    fn platform_drift_status_missing_cc_version_notes_unavailable() {
        let tmp = tempfile::tempdir().unwrap();
        let path = write_platform_baseline(tmp.path(), env!("CARGO_PKG_VERSION"), "2.1.218");
        let lines = platform_drift_status_lines(
            Some(&path),
            None,
            Some(Path::new("/y/.claude/plugins/cache")),
        );
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("unavailable"));
    }

    #[test]
    fn stdin_hang_heuristic_table() {
        // (command, flagged) - #616. Static only; nothing is executed.
        for (cmd, want) in [
            ("cat", true),
            ("jq .tool_name", true),
            ("jq -r '.a'", true),
            ("read line", true),
            ("read -r line; echo $line", true),
            ("cat </dev/null", false),
            ("cat file.json", false),
            ("jq .a file.json", false),
            ("jq -n '{}'", false),
            ("jq . </dev/null", false),
            ("read -t 1 line", false),
            ("read line <<< x", false),
            ("echo x | jq .a", false),
            ("echo x | cat", false),
            ("cadence-hooks cadence guard-foo", false),
        ] {
            assert_eq!(stdin_hang_suspect(cmd).is_some(), want, "{cmd}");
        }
    }

    #[test]
    fn stdin_hang_is_an_advisory_warning_never_a_blocker() {
        let findings = stdin_hang_findings("cat", "p", Path::new("hooks.json"), Some(3));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].blocker, Blocker::No);
        assert!(!is_session_start_blocker(&findings[0]));
        assert!(stdin_hang_findings("cat x", "p", Path::new("h"), None).is_empty());
    }

    #[test]
    fn inert_bash_row_table() {
        // #578 / cadence-ecosystem#566. The rows #566 measured inert, plus
        // controls that must stay quiet.
        for (row, inert) in [
            ("Bash(dd if=/dev/zero of=/dev/*:*)", true),
            ("Bash(dd if=/dev/random of=/dev/*:*)", true),
            ("Bash(chmod -R 777 /*:*)", true),
            ("Bash(rm /var/log/*:*)", true),
            ("Bash(rm -rf /var/log/*:*)", true),
            ("Bash(rm -rf /var/log/*)", false),
            ("Bash(rm * /tmp/x *)", false),
            ("Bash(git * main)", false),
            ("Bash(> /var/log/*:*)", true),
            ("Bash(>> /var/log/x)", true),
            ("Bash(> /etc/passwd)", true),
            ("Bash(rm -rf /)", false),
            ("Bash(rm -rf ~/.ssh:*)", false),
            ("Bash(sudo rm:*)", false),
            ("Bash(sudo rm *)", false),
            ("Bash(*)", false),
            ("Bash(mkfs:*)", false),
            (
                "Bash(docker run -v /var/run/docker.sock:/var/run/docker.sock:*)",
                false,
            ),
            ("Read(./.env)", false),
            ("Edit(/var/log/*)", false),
            ("Edit(> x)", false),
            ("not a rule", false),
        ] {
            assert_eq!(inert_bash_row_reason(row).is_some(), inert, "{row}");
        }
    }

    #[test]
    fn inert_permission_findings_read_deny_and_ask_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(
            &path,
            r#"{"permissions":{"deny":["Bash(rm /var/log/*:*)","Bash(mkfs:*)"],"ask":["Bash(> /etc/x)"],"allow":["Bash(rm /tmp/*:*)"]}}"#,
        )
        .unwrap();
        let findings = inert_permission_findings(&path);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].snippet, "Bash(rm /var/log/*:*)");
        assert_eq!(findings[0].plugin, "permissions.deny");
        assert_eq!(findings[1].plugin, "permissions.ask");
        for f in &findings {
            assert_eq!(f.severity, Severity::Warning);
            assert_eq!(f.blocker, Blocker::No);
        }
        // Missing file, bad JSON, no permissions block, wrong types: quiet.
        assert!(inert_permission_findings(&dir.path().join("nope.json")).is_empty());
        std::fs::write(&path, "{not json").unwrap();
        assert!(inert_permission_findings(&path).is_empty());
        std::fs::write(&path, "{}").unwrap();
        assert!(inert_permission_findings(&path).is_empty());
        std::fs::write(&path, r#"{"permissions":{"deny":"x","ask":[1]}}"#).unwrap();
        assert!(inert_permission_findings(&path).is_empty());
    }

    #[test]
    fn extract_invocation_handles_inline_fast_path_standalone_and_group() {
        let standalone = r#"[ -z "${CADENCE_HOOKS_BIN:-}" ] && command -v cadence-hooks >/dev/null 2>&1 && exec cadence-hooks guardrails enforce-worktree || exec "${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" guardrails enforce-worktree"#;
        assert_eq!(
            extract_invocation(standalone),
            Some(("guardrails".to_string(), "enforce-worktree".to_string()))
        );

        let group = r#"[ -z "${CADENCE_HOOKS_BIN:-}" ] && command -v cadence-hooks >/dev/null 2>&1 && exec cadence-hooks group cadence/terminology cadence/memory-guard || exec "${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh" group cadence/terminology cadence/memory-guard"#;
        assert_eq!(
            extract_invocation(group),
            Some(("group".to_string(), "cadence/terminology".to_string()))
        );
        assert_eq!(
            group_members(group),
            Some(vec![
                "cadence/terminology".to_string(),
                "cadence/memory-guard".to_string(),
            ])
        );

        let which_form =
            r#"which cadence-hooks >/dev/null 2>&1 && exec cadence-hooks cadence git-safety"#;
        assert_eq!(
            extract_invocation(which_form),
            Some(("cadence".to_string(), "git-safety".to_string()))
        );
    }

    #[test]
    fn permission_settings_paths_cover_user_and_project() {
        let paths = permission_settings_paths(Path::new("/c"), Some(Path::new("/p")));
        assert_eq!(paths.len(), 4);
        assert!(paths.contains(&PathBuf::from("/c/settings.local.json")));
        assert!(paths.contains(&PathBuf::from("/p/.claude/settings.local.json")));
        assert_eq!(permission_settings_paths(Path::new("/c"), None).len(), 2);
    }

    #[test]
    fn hook_time_budget_findings_warns_when_p95_exceeds_budget_and_fails_open() {
        use cadence_hooks_metrics::hook_time::LatencyBudgets;

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_300_000);
        let ts = jiff::Timestamp::try_from(now - Duration::from_secs(3600))
            .unwrap()
            .to_string();
        let window = Duration::from_secs(7 * 86_400);

        // Missing metrics dir: fail-open, no findings.
        let missing = Path::new("/nonexistent/cadence-doctor-1742");
        assert!(
            hook_time_budget_findings(missing, window, now, LatencyBudgets::default()).is_empty()
        );

        let dir = tempfile::tempdir().unwrap();
        let sessions = dir.path().join("sessions.jsonl");

        // Under budget (tool 400ms <= 500ms, SessionStart 1200ms <= 1500ms): clean.
        let under = format!(
            r#"{{"ts":"{ts}","hookTime":{{"calls":11,"totalMs":5200,"byHook":{{"git-safety":{{"event":"PreToolUse","calls":10,"totalMs":4000,"p50Ms":350,"p95Ms":400,"maxMs":420}},"start":{{"event":"SessionStart","calls":1,"totalMs":1200,"p50Ms":1200,"p95Ms":1200,"maxMs":1200}}}}}}}}"#
        );
        std::fs::write(&sessions, format!("{under}\n")).unwrap();
        assert!(
            hook_time_budget_findings(dir.path(), window, now, LatencyBudgets::default())
                .is_empty()
        );

        // Over budget with custom tighter tool budget (300ms): warns, non-blocker.
        let tighter = LatencyBudgets {
            tool_ms: 300,
            session_start_ms: 1500,
        };
        let findings = hook_time_budget_findings(dir.path(), window, now, tighter);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].blocker, Blocker::No);
        assert!(findings[0].diagnosis.contains("git-safety [PreToolUse]"));
        assert!(findings[0].diagnosis.contains("p95 400ms > 300ms budget"));
        assert!(!findings[0].diagnosis.contains("start [SessionStart]"));
    }

    #[test]
    fn health_skew_findings_and_json_report_cover_drift_and_clean_states() {
        let dir = tempfile::tempdir().unwrap();
        let now: i64 = 1_796_256_000;
        let ts = "2026-12-02T12:00:00Z";
        let later = "2026-12-02T18:00:00Z";
        let cur = cadence_hooks_metrics::common::TOKEN_RECORD_SCHEMA_VERSION;
        let prices = cadence_hooks_metrics::prices::Prices::embedded();
        let no_bypass = bypass_json(None, None);

        // Clean ledgers -> no findings, JSON status "ok".
        std::fs::write(
            dir.path().join("sessions.jsonl"),
            format!(r#"{{"schemaVersion":{cur},"ts":"{ts}","unpricedModels":[]}}"#),
        )
        .unwrap();
        let clean = cadence_hooks_metrics::health::evaluate(dir.path(), "0.139.0", now, &prices);
        let findings = health_skew_findings(&clean, dir.path(), InstallChannel::Homebrew);
        assert!(findings.is_empty());
        let json_ok: serde_json::Value = serde_json::from_str(&render_json_report(
            Some("1 plugin"),
            &findings,
            Some(&clean),
            no_bypass.clone(),
            None,
        ))
        .unwrap();
        assert_eq!(json_ok["status"], "ok");
        assert_eq!(json_ok["health"]["status"], "ok");
        assert_eq!(json_ok["warnings"], 0);
        assert_eq!(json_ok["bypass"]["bypassEngaged"], false);
        assert!(json_ok["error"].is_null());

        // Stale writer + schema_drift + unpriced model -> 3 warnings.
        std::fs::write(
            dir.path().join("sessions.jsonl"),
            format!(
                "{}\n{}\n",
                format_args!(
                    r#"{{"schemaVersion":{cur},"ts":"{ts}","unpricedModels":["future-x"]}}"#
                ),
                format_args!(r#"{{"schemaVersion":{},"ts":"{later}"}}"#, cur - 1),
            ),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("failopen.jsonl"),
            format!(
                r#"{{"schemaVersion":2,"reason":"schema_drift","binaryVersion":"0.139.0","ts":"{ts}"}}"#
            ),
        )
        .unwrap();
        let skewed = cadence_hooks_metrics::health::evaluate(dir.path(), "0.139.0", now, &prices);
        let findings = health_skew_findings(&skewed, dir.path(), InstallChannel::Cargo);
        let snippets: Vec<&str> = findings.iter().map(|f| f.snippet.as_str()).collect();
        assert_eq!(snippets, ["schema-skew", "schema_drift", "unpriced-models"]);
        // Channel-aware advice, and the drift fix does not point at the plugin.
        assert!(findings.iter().all(|f| !f.remediation.contains("brew")));
        assert!(!findings[1].remediation.contains("claude plugin update"));
        let json_warn: serde_json::Value = serde_json::from_str(&render_json_report(
            Some("1 plugin"),
            &findings,
            Some(&skewed),
            no_bypass,
            None,
        ))
        .unwrap();
        assert_eq!(json_warn["status"], "warn");
        assert_eq!(json_warn["warnings"], 3);
        assert_eq!(json_warn["health"]["status"], "warn");
        assert_eq!(json_warn["health"]["unpricedModelCount"], 1);
        assert_eq!(
            json_warn["health"]["staleWriterSchemas"]["sessions"],
            cur - 1
        );
    }

    /// A hand-typed unknown subcommand is the fail-open findings' ad-hoc Note;
    /// the health findings add no second warning for it, so it cannot raise
    /// the exit code or advise an upgrade.
    #[test]
    fn adhoc_version_mismatch_adds_no_health_warning() {
        let dir = tempfile::tempdir().unwrap();
        let now: i64 = 1_796_256_000;
        let cur = cadence_hooks_metrics::common::TOKEN_RECORD_SCHEMA_VERSION;
        std::fs::write(
            dir.path().join("sessions.jsonl"),
            format!(r#"{{"schemaVersion":{cur},"ts":"2026-12-02T12:00:00Z"}}"#),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("failopen.jsonl"),
            r#"{"schemaVersion":2,"reason":"version_mismatch","namespace":"lab","subcommand":"nosuch","binaryVersion":"0.139.0","ts":"2026-12-02T12:00:00Z"}"#,
        )
        .unwrap();
        let snap = cadence_hooks_metrics::health::evaluate(
            dir.path(),
            "0.139.0",
            now,
            &cadence_hooks_metrics::prices::Prices::embedded(),
        );
        assert_eq!(snap.failopen_counts.get("version_mismatch"), Some(&1));
        let findings = health_skew_findings(&snap, dir.path(), InstallChannel::Homebrew);
        assert!(findings.is_empty(), "{} finding(s)", findings.len());
    }

    /// `--json` carries the bypass state the text report prints first.
    #[test]
    fn bypass_json_reports_bypass_and_disable() {
        let off = bypass_json(None, None);
        assert_eq!(off["bypassEngaged"], false);
        assert_eq!(off["disableSet"], false);
        assert!(
            off["lines"][0]
                .as_str()
                .unwrap()
                .starts_with("enforcement active")
        );

        let bypassed = bypass_json(Some("1"), None);
        assert_eq!(bypassed["bypassEngaged"], true);
        assert!(
            bypassed["lines"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l.as_str().unwrap().contains("CADENCE_BYPASS=1"))
        );

        let disabled = bypass_json(None, Some("warn-main-branch"));
        assert_eq!(disabled["disableSet"], true);
        assert!(
            disabled["lines"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l.as_str().unwrap().contains("warn-main-branch"))
        );
    }

    /// A configuration error still prints one JSON object.
    #[test]
    fn json_report_config_error_shape() {
        let v: serde_json::Value = serde_json::from_str(&render_json_report(
            None,
            &[],
            None,
            bypass_json(None, None),
            Some(("root-missing", "scan root does not exist: /x")),
        ))
        .unwrap();
        assert_eq!(v["status"], "error");
        assert!(v["scanned"].is_null());
        assert_eq!(v["error"]["code"], "root-missing");
        assert!(v["health"].is_null());
    }
}
