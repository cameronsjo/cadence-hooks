//! The single resolver for the two enforcement switches, `CADENCE_BYPASS` and
//! `CADENCE_DISABLE`.
//!
//! # Why this lives in `core` and not in the binary
//!
//! Before cameronsjo/cadence-hooks#567 the resolution was written out four
//! times — the `list` display, the blanket bypass in `main`, the selective
//! disable in `main`, and a copy in a since-retired `guardrails` liveness
//! detector that reported when a guard had been switched off. A library check
//! could only observe that state by re-implementing the parse, because the
//! enforcement logic lived in `main` where a library crate cannot reach it. `enforcement-status` now reads this resolver directly.
//!
//! That made the duplication load-bearing in an asymmetric way: if one copy
//! ever accepted a form another rejected, the binary could skip a guard while
//! the check reported healthy. The failure mode is not "two copies disagree",
//! it is **false reassurance from the detector**. Living in `core` lets every
//! consumer — binary and library alike — call the same function.
//!
//! # Precedence
//!
//! Resolution is a fixed ladder. The first rule that matches wins.
//!
//! | # | Condition | Result | Does the hook run? |
//! |---|-----------|--------|--------------------|
//! | 0 | the hook's name is listed in [`BYPASS_EXEMPT_HOOKS`] | never [`BypassState::Bypassed`] — fall through to rule 2 | yes, unless rule 2/3 says otherwise |
//! | 1 | `CADENCE_BYPASS` is exactly `1` | [`BypassState::Bypassed`] | no |
//! | 2 | the hook's name is listed in `CADENCE_DISABLE` **and** the hook is in [`PROTECTED_GUARDS`] | [`BypassState::DisableRefused`] | yes — loudly |
//! | 3 | the hook's name is listed in `CADENCE_DISABLE` | [`BypassState::Disabled`] | no |
//! | — | otherwise | [`BypassState::Enforced`] | yes |
//!
//! `CADENCE_BYPASS` outranks `CADENCE_DISABLE` because it is the blanket
//! maintenance escape: it switches everything off at once, where
//! `CADENCE_DISABLE` is selective. Both leave the same trace — the binary
//! prints one stderr line on every invocation either switch affects (#89) —
//! and both **can** be set from a settings file's `env` block, a project's
//! checked-in one included (see "Project-scope settings write every
//! `CADENCE_*` variable" below). Rule 2 sits ahead of rule 3 so that no value
//! of the selective, persistent variable can neuter a guard that prevents
//! irreversible harm (#89).
//!
//! Rule 0 is the one exception to that outranking, and it is narrow: a hook
//! whose only job is to report on the enforcement state cannot be switched off
//! by the switch it reports on, or the report of a blanket bypass disappears
//! with the bypass that caused it (cadence-hooks#927).
//!
//! # Scoping
//!
//! - `CADENCE_BYPASS` is **process-wide**: it takes no hook name and switches
//!   off every enforcement path at once, except the names in
//!   [`BYPASS_EXEMPT_HOOKS`]. The binary separately exempts its CLI and
//!   diagnostic subcommands by argv position (`is_bypass_exempt` in `main`) —
//!   that is a question about *commands*, not about this resolution, so it
//!   stays in the binary. The two lists must agree about any hook named here:
//!   the argv check runs first and exits the process, so a name exempt in this
//!   list and absent from the argv arms would still never run. `main`'s test
//!   module holds them together in both directions.
//! - `CADENCE_DISABLE` is **per hook name**: a list separated by commas or
//!   whitespace, matched against the canonical registry name, exactly,
//!   case-sensitively. Empty entries are ignored, so `a,,b`, `a, b` and
//!   `a b` all name `a` and `b`.
//!
//! # Project-scope settings write every `CADENCE_*` variable
//!
//! A project-scope `.claude/settings.json` `env` block reaches hook processes.
//! Once the folder is trusted, a cloned repository can therefore set
//! `CADENCE_DISABLE` and `CADENCE_BYPASS` for every session opened in it,
//! without the operator writing anything. Measured on Claude Code 2.1.273: a
//! project `env` value arrived in a `PreToolUse` hook's own environment after
//! one tool call, and in ordinary Bash tool processes as well.
//!
//! What each switch does from that channel follows the precedence table above.
//! `CADENCE_DISABLE` silences every hook that is not in [`PROTECTED_GUARDS`];
//! a name in that list is refused and the guard runs anyway (rule 2).
//! `CADENCE_BYPASS=1` silences every hook **including** the protected set,
//! because rule 1 is reached before rule 2 in [`resolve_from`] — only the names
//! in [`BYPASS_EXEMPT_HOOKS`] survive it. The blanket escape is therefore the
//! stronger of the two a repository can set. Either switch leaves a stderr
//! line per affected invocation, and both are reported at session start by
//! `enforcement-status` (a bypass, or a disable naming a protected guard), and
//! on request by `list`, `doctor`, and `configure --list`.
//!
//! The same channel writes every other `CADENCE_*` variable the binary reads,
//! and some of those weaken a guard the two switches above do not touch.
//! `CADENCE_ALLOW_SENSITIVE_TERMS` downgrades `redact-external-content`'s
//! identity-tier block to a nudge, and that guard is in [`PROTECTED_GUARDS`]:
//! no bypass banner prints, only a provenance row in `bypasses.jsonl`.
//! `CADENCE_ALLOW_SECRET_OUTPUT` turns off `redact-secret-output`'s masking,
//! though that hook is in [`PROTECTED_GUARDS`] too.
//! `CADENCE_METRICS_DIR` relocates that ledger, so one `env` block setting
//! both leaves no durable record where the operator's tooling reads
//! (cadence-hooks#963 holds the design call). `CADENCE_ALLOW_MAIN` and
//! `CADENCE_NO_ENFORCE_WORKTREE` disarm `enforce-worktree`; `CADENCE_MARKER_DIR` (which also holds the confirm tier's confirmations)
//! relocates the marker state other checks key on. `CADENCE_ALLOWED_OWNERS`,
//! `CADENCE_ALLOWED_REPOS` and `CADENCE_EXTRA_HOSTS` widen what
//! `guard-gh-write` accepts as the operator's own (and which pushes
//! `guard-push-remote` nudges on), and `CADENCE_ALLOW_SOPS_DECRYPT` lets
//! `guard-sops-decrypt` allow a decrypt (it still writes a bypass row). Both
//! blocking guards are protected, and none of
//! these variables is reported at session start: `enforcement-status` covers
//! only the two switches above. The identity tier already
//! removed one such override (`CADENCE_REDACTION_TERMS`) for exactly this
//! reason; see the "Why no environment override in production" note on
//! `terms_path` in the `cadence` crate. Protection here is per-switch, not
//! per-guard: a guard is only as protected as the least-guarded variable that
//! can weaken it.
//!
//! The binary cannot tell a project-scope value from a user-scope one: it reads
//! one merged process environment, with no marker saying which settings file
//! contributed a name. Refusing a project-scope override would need that marker
//! on the hook input, which is the upstream ask recorded on
//! cameronsjo/cadence-ecosystem#567 (a different issue from the
//! cameronsjo/cadence-hooks#567 cited above).
//!
//! # Folder trust is the boundary
//!
//! A trusted project's settings `env` block can disarm every guard in this
//! binary, and no check inside the binary can fully report it. Beyond the two
//! switches and the variables above, the plugin wrapper honours
//! `CADENCE_HOOKS_BIN` and falls back to `PATH`, so `CADENCE_HOOKS_BIN=/usr/bin/true`
//! replaces the binary itself and `enforcement-status` never runs. Any
//! `CADENCE_HOOKS_BIN` that is not an absolute path to an executable makes the
//! wrapper inert instead: every hook exits 0 and one notice prints per day. `HOME` and
//! `CLAUDE_CONFIG_DIR` move where config and identity terms are read from, and
//! child-process variables (`GIT_CONFIG_*`, `GIT_DIR`, `XDG_CONFIG_HOME`,
//! `GH_CONFIG_DIR`) change what git and gh report to the guards that call them.
//! Claude Code's folder-trust prompt is the control: a repository you trust can
//! turn these guards off. `enforcement-status` makes the two named switches
//! visible; it is not a defence against a hostile trusted project. Decided
//! 2026-09-28 (cameronsjo/cadence-hooks#1031, closed not planned).
//!
//! # Unknown values fail toward ENFORCED
//!
//! Every ambiguous input resolves to the hook still running:
//!
//! - `CADENCE_BYPASS` set to anything other than the exact string `1` —
//!   `true`, `yes`, `0`, `01`, ` 1`, the empty string — is **not** a bypass.
//!   The variable is a switch with one on-position, not a truthiness test, so a
//!   value nobody defined can never silently disarm the binary.
//! - A `CADENCE_DISABLE` entry that matches no registered hook disables
//!   nothing. A near-miss (`Enforce-Worktree`, `enforce_worktree`,
//!   `enforce-work` when `enforce-worktree` was meant) is a near-miss, not a
//!   fuzzy match.
//! - A name that *extends* a hook name is a different hook, not a near-miss:
//!   `log-session-start` is registered, so naming it names **it** and leaves
//!   `log-session` running.
//! - Either variable holding non-UTF-8 bytes reads as unset.
//!
//! The direction is deliberate and is the whole point of the extraction:
//! failing the other way would mean a typo could switch a guard off, and the
//! operator would have no way to tell that from an intended disable.

/// Guards that prevent irreversible harm — secret exposure, data loss,
/// destructive git/gh/remote/vault operations — **or** the detector that
/// reports such a guard's own state. `CADENCE_DISABLE` (selective, persistent,
/// settable in settings.json `env`) must not be able to neuter these; only the
/// blanket `CADENCE_BYPASS` can (#89) — and not even that, for a name
/// also listed in [`BYPASS_EXEMPT_HOOKS`]. "settings.json" includes a
/// repository's own checked-in `.claude/settings.json`, and `CADENCE_BYPASS`
/// arrives by the same channel; see the module docs, "Project-scope settings
/// write every `CADENCE_*` variable".
///
/// The second class is the later addition. A detector prevents no harm by
/// itself; what it prevents is the harm happening *unobserved*, and the one
/// thing switching it off accomplishes is hiding the report that the guards
/// are gone. That makes it exactly as attractive a target as the guard.
pub const PROTECTED_GUARDS: &[&str] = &[
    "prevent-secret-leaks",
    "prevent-secret-writes",
    // Carries the fail-closed identity tier. Protection is per-guard, so this
    // also strips CADENCE_DISABLE from the same guard's *advisory* tiers —
    // accepted deliberately (ruled 2026-08-03): the alternative was splitting
    // one guard in two, and the remaining levers for a noisy nudge are the
    // per-repo allowlist and originAudience, both config edits. Without this
    // line, one environment variable silently disarms the leak protection.
    "redact-external-content",
    // Masks secret values in Bash output before the transcript keeps them.
    // A secret that reaches the transcript is the same harm the leak guard
    // stops, so one CADENCE_DISABLE entry must not turn masking off (#1760).
    "redact-secret-output",
    "git-safety",
    "guard-gh-dangerous",
    "guard-gh-write",
    "guard-op-vault-scan",
    "guard-sops-decrypt",
    "guard-runbook-scrub",
    "prevent-secret-push",
    "guard-browser-device",
    "guard-dotfiles",
    "guard-read-model",
    "trash-guard",
    "vault-git-guard",
    // The detector of the switches themselves: `enforcement-status` reports at
    // SessionStart when CADENCE_BYPASS=1 is set or CADENCE_DISABLE names a
    // protected guard. Disabling it would hide the report of an attempt to
    // disarm everything above, so it is protected for the same reason.
    "enforcement-status",
];

/// Hooks the blanket [`BYPASS_VAR`] escape does **not** switch off.
///
/// The bypass is otherwise complete by design, and this list is deliberately
/// tiny. A name qualifies only when the hook's entire job is to report on the
/// enforcement state — `CADENCE_BYPASS=1` included — so bypassing it would
/// suppress the report of the very switch that suppressed it. Anything that
/// *enforces* belongs to the bypass; a detector of the bypass cannot.
pub const BYPASS_EXEMPT_HOOKS: &[&str] = &["enforcement-status"];

/// Whether [`BYPASS_VAR`] may not switch this hook off.
#[must_use]
pub fn is_bypass_exempt_hook(hook_name: &str) -> bool {
    BYPASS_EXEMPT_HOOKS.contains(&hook_name)
}

/// The blanket maintenance escape. Settable from any settings file's `env`
/// block, a project's checked-in one included; see the module docs.
pub const BYPASS_VAR: &str = "CADENCE_BYPASS";

/// The selective, per-hook-name disable list.
pub const DISABLE_VAR: &str = "CADENCE_DISABLE";

/// The one value of [`BYPASS_VAR`] that engages the bypass.
pub const BYPASS_ON: &str = "1";

/// Whether a named hook is enforcing, and which switch decided it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassState {
    /// Nothing switched this hook off. It runs.
    Enforced,
    /// `CADENCE_BYPASS=1` — every hook is off for this session.
    Bypassed,
    /// Named in `CADENCE_DISABLE` and not protected. The hook is skipped.
    Disabled,
    /// Named in `CADENCE_DISABLE` but protected, so the request is refused and
    /// the hook runs anyway. Distinct from [`BypassState::Enforced`] because
    /// the operator asked for something that did not happen, and every surface
    /// owes them that fact rather than silently agreeing or silently refusing.
    DisableRefused,
}

impl BypassState {
    /// Whether the hook actually runs.
    ///
    /// `DisableRefused` is enforcing: the refusal is the point.
    #[must_use]
    pub fn is_enforcing(self) -> bool {
        matches!(self, Self::Enforced | Self::DisableRefused)
    }

    /// Whether an operator asked for this hook to be off, however it resolved.
    ///
    /// True for a refused disable as well as an honoured one — the ask is what
    /// a report about suppression is about, and a surface that only counted
    /// honoured asks would go silent exactly when someone tried to disarm a
    /// protected guard.
    #[must_use]
    pub fn suppression_requested(self) -> bool {
        !matches!(self, Self::Enforced)
    }

    /// The switch that produced this state, as `VAR=value`, for operator-facing
    /// output. `None` when nothing was asked.
    ///
    /// Borrows `hook_name` because the `CADENCE_DISABLE` forms name the hook.
    #[must_use]
    pub fn switch(self, hook_name: &str) -> Option<String> {
        match self {
            Self::Enforced => None,
            Self::Bypassed => Some(format!("{BYPASS_VAR}={BYPASS_ON}")),
            Self::Disabled | Self::DisableRefused => Some(format!("{DISABLE_VAR}={hook_name}")),
        }
    }

    /// A short, stable token for logs and structured fields.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Bypassed => "bypassed",
            Self::Disabled => "disabled",
            Self::DisableRefused => "disable-refused",
        }
    }

    /// The parenthetical `cadence-hooks list` appends to a hook's row.
    ///
    /// Empty for an enforcing, unasked-for hook so the common row stays clean.
    #[must_use]
    pub fn list_suffix(self) -> &'static str {
        match self {
            Self::Enforced => "",
            Self::Bypassed | Self::Disabled => " (disabled)",
            Self::DisableRefused => " (protected — disable refused)",
        }
    }
}

/// Whether `CADENCE_DISABLE` may not switch this hook off.
#[must_use]
pub fn is_protected(hook_name: &str) -> bool {
    PROTECTED_GUARDS.contains(&hook_name)
}

/// The hook names a raw `CADENCE_DISABLE` value asks to switch off.
///
/// Commas and whitespace both separate entries, like
/// [`crate::config::parse_env_list`], because models write either; empties are
/// dropped, so `" a , , b c"` yields `a`, `b`, `c`. Names are returned as written — resolution, not validation: a name matching
/// no registered hook is still an ask, and a caller that wants to report
/// unknown names needs to see them.
pub fn disable_list(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|name| !name.is_empty())
}

/// Whether a raw `CADENCE_BYPASS` value engages the blanket bypass.
///
/// Exact equality with [`BYPASS_ON`]. See the module docs on unknown values.
#[must_use]
pub fn bypass_engaged_from(bypass: Option<&str>) -> bool {
    bypass == Some(BYPASS_ON)
}

/// Whether the live environment engages the blanket bypass.
#[must_use]
pub fn bypass_engaged() -> bool {
    bypass_engaged_from(std::env::var(BYPASS_VAR).ok().as_deref())
}

/// Resolve one hook's state from explicit variable values.
///
/// Pure — the whole precedence ladder is decided here, with no environment
/// read, so the table in the module docs is testable row by row. [`resolve`] is
/// the thin environment-reading wrapper.
///
/// `None` means the variable is unset; a variable holding non-UTF-8 bytes is
/// the caller's `None` too, since it cannot name a hook or equal `1`.
#[must_use]
pub fn resolve_from(bypass: Option<&str>, disable: Option<&str>, hook_name: &str) -> BypassState {
    // The exemption is applied here, in the one resolver, rather than at each
    // rendering surface: `list`, `doctor`, `configure --list` and the
    // enforcement path all read this function precisely so they cannot give
    // four answers to one question (#567). Patching them individually would
    // re-open that drift channel for the one hook whose whole value is that its
    // answer is trustworthy.
    if bypass_engaged_from(bypass) && !is_bypass_exempt_hook(hook_name) {
        return BypassState::Bypassed;
    }
    let named = disable
        .map(|raw| disable_list(raw).any(|entry| entry == hook_name))
        .unwrap_or(false);
    if !named {
        return BypassState::Enforced;
    }
    if is_protected(hook_name) {
        BypassState::DisableRefused
    } else {
        BypassState::Disabled
    }
}

/// Resolve one hook's state from the live environment.
#[must_use]
pub fn resolve(hook_name: &str) -> BypassState {
    let bypass = std::env::var(BYPASS_VAR).ok();
    let disable = std::env::var(DISABLE_VAR).ok();
    resolve_from(bypass.as_deref(), disable.as_deref(), hook_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A protected guard and an unprotected one, so the table below can say
    /// which column it is exercising without repeating the const.
    const PROTECTED: &str = "git-safety";
    const UNPROTECTED: &str = "enforce-worktree";

    #[test]
    fn protected_sample_hooks_are_classified_as_the_table_assumes() {
        // Self-guarding fixture: if `enforce-worktree` is ever promoted into
        // PROTECTED_GUARDS, every `Disabled` row below would silently start
        // asserting the wrong branch. This fails first and names why.
        assert!(is_protected(PROTECTED), "{PROTECTED} must be protected");
        assert!(
            !is_protected(UNPROTECTED),
            "{UNPROTECTED} must be unprotected — if it was promoted into \
             PROTECTED_GUARDS, pick a different UNPROTECTED fixture here"
        );
    }

    /// Every row of the precedence table in the module docs, plus the
    /// unknown-value rows. `(bypass, disable, hook, expected)`.
    #[test]
    fn precedence_table() {
        let rows: &[(Option<&str>, Option<&str>, &str, BypassState)] = &[
            // Row 4 (the default): nothing set.
            (None, None, UNPROTECTED, BypassState::Enforced),
            (None, None, PROTECTED, BypassState::Enforced),
            // Row 1: the blanket bypass, and that it outranks both of row 2/3.
            (Some("1"), None, UNPROTECTED, BypassState::Bypassed),
            (
                Some("1"),
                Some(UNPROTECTED),
                UNPROTECTED,
                BypassState::Bypassed,
            ),
            (Some("1"), Some(PROTECTED), PROTECTED, BypassState::Bypassed),
            // Row 0: a bypass-exempt hook is never Bypassed. Under the blanket
            // switch alone it enforces; named in CADENCE_DISABLE as well, it
            // falls through to row 2 and is refused — which is what keeps the
            // report visible in the one state where it matters most.
            (Some("1"), None, "enforcement-status", BypassState::Enforced),
            (
                Some("1"),
                Some("enforcement-status"),
                "enforcement-status",
                BypassState::DisableRefused,
            ),
            // Row 2: a protected guard named in the disable list still runs.
            (
                None,
                Some(PROTECTED),
                PROTECTED,
                BypassState::DisableRefused,
            ),
            // Row 3: an unprotected hook named in the disable list is skipped.
            (None, Some(UNPROTECTED), UNPROTECTED, BypassState::Disabled),
            // List parsing: trimming, empty entries, multiple names.
            (
                None,
                Some(&format!(" {UNPROTECTED} , warn-main-branch ")),
                UNPROTECTED,
                BypassState::Disabled,
            ),
            (
                None,
                Some(&format!("a,,{UNPROTECTED},")),
                UNPROTECTED,
                BypassState::Disabled,
            ),
            // A populated list naming other hooks leaves this one enforcing.
            (
                None,
                Some("warn-main-branch,line-endings"),
                UNPROTECTED,
                BypassState::Enforced,
            ),
            // Unknown CADENCE_BYPASS values fail toward ENFORCED.
            (Some("0"), None, UNPROTECTED, BypassState::Enforced),
            (Some(""), None, UNPROTECTED, BypassState::Enforced),
            (Some("true"), None, UNPROTECTED, BypassState::Enforced),
            (Some("yes"), None, UNPROTECTED, BypassState::Enforced),
            (Some("01"), None, UNPROTECTED, BypassState::Enforced),
            (Some(" 1"), None, UNPROTECTED, BypassState::Enforced),
            (Some("1 "), None, UNPROTECTED, BypassState::Enforced),
            (Some("11"), None, UNPROTECTED, BypassState::Enforced),
            // A CADENCE_DISABLE value that does not name THIS hook leaves it
            // enforcing — no case-folding, no separator fuzzing, no prefix
            // matching.
            //
            // The `log-session-start` row is the odd one out and the reason
            // this comment does not say "unknown": that name IS a registered
            // hook. Naming it disables that hook; what the row pins is that it
            // does not also disable `log-session`, whose name it merely extends.
            (None, Some(""), UNPROTECTED, BypassState::Enforced),
            (None, Some(","), UNPROTECTED, BypassState::Enforced),
            (None, Some("  "), UNPROTECTED, BypassState::Enforced),
            (
                None,
                Some("Enforce-Worktree"),
                UNPROTECTED,
                BypassState::Enforced,
            ),
            (
                None,
                Some("ENFORCE-WORKTREE"),
                UNPROTECTED,
                BypassState::Enforced,
            ),
            (
                None,
                Some("enforce_worktree"),
                UNPROTECTED,
                BypassState::Enforced,
            ),
            (
                None,
                Some("log-session-start"),
                "log-session",
                BypassState::Enforced,
            ),
            (None, Some("enforce"), UNPROTECTED, BypassState::Enforced),
            (None, Some("*"), UNPROTECTED, BypassState::Enforced),
            (None, Some("all"), UNPROTECTED, BypassState::Enforced),
            // A duplicate entry is still one ask, and resolves the same way it
            // would alone — for both the honoured and the refused branch.
            (
                None,
                Some(&format!("{UNPROTECTED},{UNPROTECTED}")),
                UNPROTECTED,
                BypassState::Disabled,
            ),
            (
                None,
                Some(&format!("{PROTECTED},{PROTECTED}")),
                PROTECTED,
                BypassState::DisableRefused,
            ),
            // One mixed list, read twice: each hook gets its own outcome, and a
            // protected name in the list does not make the unprotected one
            // refused (or vice versa).
            (
                None,
                Some(&format!("{UNPROTECTED},{PROTECTED}")),
                UNPROTECTED,
                BypassState::Disabled,
            ),
            (
                None,
                Some(&format!("{UNPROTECTED},{PROTECTED}")),
                PROTECTED,
                BypassState::DisableRefused,
            ),
            // A degenerate value names nothing, so a PROTECTED hook is plain
            // Enforced — never DisableRefused. The distinction matters: the
            // report surfaces claim an operator *asked* for something whenever
            // a hook reads DisableRefused, and an empty variable is not an ask.
            (None, Some(""), PROTECTED, BypassState::Enforced),
            (None, Some(" "), PROTECTED, BypassState::Enforced),
            (None, Some(","), PROTECTED, BypassState::Enforced),
            // Trimming applies to the *list entries*, not to the hook name the
            // caller passes in. A caller handing over a padded name is asking
            // about a hook that does not exist, and gets the fail-toward-
            // enforced answer rather than a fuzzy match.
            (
                None,
                Some(UNPROTECTED),
                " enforce-worktree",
                BypassState::Enforced,
            ),
        ];

        for (bypass, disable, hook, expected) in rows {
            let got = resolve_from(*bypass, *disable, hook);
            assert_eq!(
                got, *expected,
                "resolve_from(bypass={bypass:?}, disable={disable:?}, hook={hook:?})"
            );
        }
    }

    /// The previously-divergent call sites, replayed against the one resolver.
    /// Before #567 the `list` summary line and a since-retired liveness detector
    /// were protection-blind while the `list` per-hook row and the enforcement
    /// path were not, so `CADENCE_DISABLE=git-safety` produced two different
    /// answers to "is git-safety disabled?" in one binary.
    #[test]
    fn protected_guard_named_in_the_disable_list_reads_the_same_everywhere() {
        let state = resolve_from(None, Some(PROTECTED), PROTECTED);

        // The enforcement answer: the guard still runs.
        assert!(state.is_enforcing());
        // The `list` row answer: refused, not disabled.
        assert_eq!(state.list_suffix(), " (protected — disable refused)");
        // The summary/report answer: an ask happened and it was refused —
        // never rendered as a plain "disabled", which is what the old
        // `list` footer did.
        assert!(state.suppression_requested());
        assert_ne!(state.as_str(), "disabled");
        assert_eq!(state.as_str(), "disable-refused");
        // The switch answer: it names the variable that was set.
        assert_eq!(
            state.switch(PROTECTED).as_deref(),
            Some("CADENCE_DISABLE=git-safety")
        );
    }

    #[test]
    fn an_unprotected_disable_is_honoured_everywhere() {
        let state = resolve_from(None, Some(UNPROTECTED), UNPROTECTED);
        assert!(!state.is_enforcing());
        assert_eq!(state.list_suffix(), " (disabled)");
        assert_eq!(state.as_str(), "disabled");
        assert_eq!(
            state.switch(UNPROTECTED).as_deref(),
            Some("CADENCE_DISABLE=enforce-worktree")
        );
    }

    #[test]
    fn a_blanket_bypass_names_its_own_variable_not_the_hook() {
        let state = resolve_from(Some("1"), None, PROTECTED);
        assert!(!state.is_enforcing());
        assert_eq!(state.switch(PROTECTED).as_deref(), Some("CADENCE_BYPASS=1"));
        assert_eq!(state.as_str(), "bypassed");
    }

    #[test]
    fn enforced_names_no_switch_and_renders_no_suffix() {
        let state = resolve_from(None, None, UNPROTECTED);
        assert!(state.is_enforcing());
        assert!(!state.suppression_requested());
        assert_eq!(state.switch(UNPROTECTED), None);
        assert_eq!(state.list_suffix(), "");
    }

    #[test]
    fn every_protected_guard_refuses_its_own_disable() {
        for guard in PROTECTED_GUARDS {
            let state = resolve_from(None, Some(guard), guard);
            assert_eq!(
                state,
                BypassState::DisableRefused,
                "{guard} is in PROTECTED_GUARDS but resolved to {state:?}"
            );
            assert!(state.is_enforcing(), "{guard} must still run");
        }
    }

    #[test]
    fn every_protected_guard_still_yields_to_the_blanket_bypass() {
        // The blanket switch is the documented escape for maintenance. If this
        // ever fails, `CADENCE_BYPASS` has stopped being a complete escape and
        // the docs promising one are wrong.
        for guard in PROTECTED_GUARDS {
            if is_bypass_exempt_hook(guard) {
                // Named, not silently filtered: this entry is a *detector* of
                // the enforcement state, and a bypass that hid it would hide
                // its own report. The companion test below asserts the
                // opposite property for exactly these names, so the pair
                // covers every protected entry between them.
                continue;
            }
            assert_eq!(
                resolve_from(Some("1"), None, guard),
                BypassState::Bypassed,
                "{guard} did not yield to CADENCE_BYPASS=1"
            );
        }
    }

    #[test]
    fn every_bypass_exempt_hook_survives_the_blanket_bypass() {
        // The companion to the test above, and the reason that one may skip
        // these names. A revert of the `resolve_from` exemption fails here.
        assert!(
            !BYPASS_EXEMPT_HOOKS.is_empty(),
            "an empty exemption list would make this test assert nothing"
        );
        for hook in BYPASS_EXEMPT_HOOKS {
            let state = resolve_from(Some("1"), None, hook);
            assert_ne!(
                state,
                BypassState::Bypassed,
                "{hook} is bypass-exempt but CADENCE_BYPASS=1 switched it off"
            );
            assert!(state.is_enforcing(), "{hook} must still run: {state:?}");
        }
    }

    #[test]
    fn a_bypass_exempt_hook_is_also_protected_from_the_selective_switch() {
        // Exempting a hook from the blanket switch while leaving the selective,
        // persistent one able to neuter it would move the hole rather than
        // close it — `CADENCE_DISABLE` names one hook and is the easier of the
        // two to justify in a committed settings file.
        for hook in BYPASS_EXEMPT_HOOKS {
            assert!(
                is_protected(hook),
                "{hook} is exempt from CADENCE_BYPASS but CADENCE_DISABLE can still switch it off"
            );
        }
    }

    #[test]
    fn disable_list_trims_and_drops_empties() {
        let parsed: Vec<&str> = disable_list(" a , , b,,  , c ").collect();
        assert_eq!(parsed, vec!["a", "b", "c"]);
        assert_eq!(disable_list("").count(), 0);
        assert_eq!(disable_list("   ").count(), 0);
        assert_eq!(disable_list(",,,").count(), 0);
    }

    #[test]
    fn disable_list_accepts_whitespace_separators() {
        let parsed: Vec<&str> = disable_list("warn-main-branch enforce-worktree\tx,\ny").collect();
        assert_eq!(
            parsed,
            vec!["warn-main-branch", "enforce-worktree", "x", "y"]
        );
        assert_eq!(
            resolve_from(
                None,
                Some("warn-main-branch enforce-worktree"),
                "enforce-worktree"
            ),
            BypassState::Disabled
        );
    }

    #[test]
    fn bypass_is_an_exact_switch_not_a_truthiness_test() {
        assert!(bypass_engaged_from(Some("1")));
        for value in ["", "0", "01", "1 ", " 1", "true", "TRUE", "yes", "on", "2"] {
            assert!(
                !bypass_engaged_from(Some(value)),
                "CADENCE_BYPASS={value:?} must not engage the bypass"
            );
        }
        assert!(!bypass_engaged_from(None));
    }
}
