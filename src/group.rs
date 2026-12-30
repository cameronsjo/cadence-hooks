//! `cadence-hooks group <namespace>/<hook>...`: run several hook checks against
//! one stdin payload in one process.
//!
//! A hooks.json entry per check means one process launch per check, and on a
//! Write that was a dozen launches for checks that each decide in well under a
//! millisecond. Wiring one `group` entry in their place keeps the checks and
//! drops the launches. The per-check behavior (audit rows, `CADENCE_DISABLE`,
//! panic handling) lives in [`crate::dispatch::run_logged_group`]; this module
//! only turns the member names into checks.
//!
//! Members resolve through the same static dispatch table
//! ([`crate::parse_plain_hook_command`] + [`crate::check_plan`]) a standalone
//! run uses, so `group cadence/x` and `cadence x` cannot dispatch different
//! checks and resolving N members never constructs `clap::Command`. A member
//! that does not resolve is skipped with a notice and the rest still run, which
//! is what a separate process for an unknown hook did: fail open for that one
//! hook.

use crate::dispatch::{self, GroupMember};
use crate::{
    CadenceCommands, Commands, ObsidianCommands, check_plan, group_logger_plan, hook_name,
    is_known_cli_action, parse_plain_hook_command,
};
use cadence_hooks_core::HookEvent;
use cadence_hooks_core::bypass::{self, BypassState};

/// Why a member spec could not join the group.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Rejected {
    /// Not `<namespace>/<hook>`, or no such hook in this build (likely a
    /// plugin that expects a newer binary).
    Unknown,
    /// A logger outside the lifecycle set, a CLI action, or a check on an
    /// event `group` does not run (tool events and SessionStart only).
    NotAToolCheck,
    /// `=<value>` on a member that takes no option.
    NoOption,
    /// Listed twice.
    Duplicate,
    /// In [`bypass::BYPASS_EXEMPT_HOOKS`]: it must run during a
    /// `CADENCE_BYPASS`, and `main`'s bypass gate exits before a group
    /// resolves anything, so inside a group it would go silent exactly when
    /// it has something to report.
    BypassExempt,
    /// In [`crate::registry::ASYNC_REWAKE_HOOKS`]: it must be wired on its own
    /// with `asyncRewake: true`. A group runs its members synchronously and
    /// never renders the exit-2 stderr that wakes Claude, so inside a group it
    /// would hold the group for its whole wait and its report would wake no one.
    AsyncRewake,
}

/// The one option a member can carry, as `<namespace>/<hook>=<value>`: the
/// path a hooks.json entry passes as a flag when it runs the hook on its own.
/// `cadence/platform-drift=<path>` is `platform-drift --baseline <path>`.
fn with_option(cmd: Commands, value: &str) -> Result<Commands, Rejected> {
    match cmd {
        Commands::Cadence(CadenceCommands::PlatformDrift { .. }) => {
            Ok(Commands::Cadence(CadenceCommands::PlatformDrift {
                baseline: Some(value.to_string()),
            }))
        }
        Commands::Cadence(CadenceCommands::GuardHeldClose { .. }) => {
            Ok(Commands::Cadence(CadenceCommands::GuardHeldClose {
                ledger: Some(value.to_string()),
            }))
        }
        Commands::Obsidian(ObsidianCommands::VaultGitGuard { .. }) => {
            Ok(Commands::Obsidian(ObsidianCommands::VaultGitGuard {
                vault: Some(value.to_string()),
            }))
        }
        _ => Err(Rejected::NoOption),
    }
}

/// Resolve `spec` to its canonical name and check, or say why not.
///
/// A member is a PreToolUse or PostToolUse check, a SessionStart check, or one
/// of the lifecycle loggers ([`group_logger_plan`]).
pub(crate) fn resolve(spec: &str) -> Result<(&'static str, dispatch::CheckPlan), Rejected> {
    let (path, option) = match spec.split_once('=') {
        Some((_, "")) => return Err(Rejected::Unknown),
        Some((path, value)) => (path, Some(value)),
        None => (spec, None),
    };
    let (namespace, hook) = path.split_once('/').ok_or(Rejected::Unknown)?;
    if namespace.is_empty() || hook.is_empty() || hook.contains('/') {
        return Err(Rejected::Unknown);
    }
    let mut cmd = match parse_plain_hook_command(namespace, hook) {
        Some(cmd) => cmd,
        None if is_known_cli_action(namespace, hook) => return Err(Rejected::NotAToolCheck),
        None => return Err(Rejected::Unknown),
    };
    if let Some(value) = option {
        cmd = with_option(cmd, value)?;
    }
    let name = hook_name(&cmd).ok_or(Rejected::NotAToolCheck)?;
    if bypass::is_bypass_exempt_hook(name) {
        return Err(Rejected::BypassExempt);
    }
    if crate::registry::is_async_rewake(name) {
        return Err(Rejected::AsyncRewake);
    }
    if let Some(plan) = group_logger_plan(&cmd) {
        return Ok((name, plan));
    }
    let plan = check_plan(&cmd).ok_or(Rejected::NotAToolCheck)?;
    if !matches!(
        plan.event(),
        HookEvent::PreToolUse | HookEvent::PostToolUse | HookEvent::SessionStart
    ) {
        return Err(Rejected::NotAToolCheck);
    }
    Ok((name, plan))
}

fn resolve_members(specs: &[String]) -> (Vec<GroupMember>, Vec<String>, Vec<String>) {
    let mut members: Vec<GroupMember> = Vec::new();
    let mut notices: Vec<String> = Vec::new();
    let mut stderr_lines: Vec<String> = Vec::new();
    let bypass_env = std::env::var(bypass::BYPASS_VAR).ok();
    let disable_env = std::env::var(bypass::DISABLE_VAR).ok();
    let is_remote = cadence_hooks_core::remote::is_remote();
    for spec in specs {
        let resolved = resolve(spec).and_then(|(name, plan)| {
            if members.iter().any(|m| m.hook == name) {
                Err(Rejected::Duplicate)
            } else {
                Ok((name, plan))
            }
        });
        let (name, plan) = match resolved {
            Ok(resolved) => resolved,
            Err(why) => {
                // The notice rides the group's merged output (stderr on a
                // block or when nothing else is said, context otherwise), so
                // it is not also printed here.
                if why == Rejected::Unknown {
                    // The row a standalone run of an unknown hook writes.
                    let (namespace, hook) = spec.split_once('/').unwrap_or((spec, ""));
                    cadence_hooks_metrics::log_failopen(
                        "version_mismatch",
                        Some(namespace),
                        Some(hook),
                        env!("CARGO_PKG_VERSION"),
                        Some("group member"),
                        None,
                    );
                    // The group runs on every matching tool call; a notice
                    // alone exits 1, which Claude Code shows as "hook
                    // failed". Say it once a day per member (#1848).
                    if !cadence_hooks_metrics::claim_version_mismatch_notice(
                        env!("CARGO_PKG_VERSION"),
                        Some(namespace),
                        Some(hook),
                    ) {
                        continue;
                    }
                }
                notices.push(rejection_notice(spec, &why));
                continue;
            }
        };
        // The same per-hook switch `main` applies to a standalone run, with the
        // same stderr trace (#89).
        match bypass::resolve_from(bypass_env.as_deref(), disable_env.as_deref(), name) {
            BypassState::Disabled => {
                stderr_lines.push(format!(
                    "⚠️  cadence-hooks: '{name}' disabled via CADENCE_DISABLE"
                ));
                continue;
            }
            BypassState::DisableRefused => stderr_lines.push(format!(
                "⚠️  cadence-hooks: refusing to disable protected guard '{name}' \
                 via CADENCE_DISABLE (it still runs). Use CADENCE_BYPASS=1 for a \
                 blanket maintenance bypass."
            )),
            BypassState::Bypassed | BypassState::Enforced => {}
        }
        // Cloud sessions: a self-disabled member is skipped like a disabled one.
        // (No hook declares BlockWithReason yet; when one does, a group needs its
        // own semantics for it rather than this skip.)
        if crate::registry::remote_gate(name, is_remote).is_some() {
            continue;
        }
        members.push(GroupMember {
            hook: name,
            plan,
            only_on: lifecycle_event(name),
        });
    }
    (members, notices, stderr_lines)
}

/// Resolve every member, apply `CADENCE_DISABLE` per member, and run the group.
pub(crate) fn run(specs: &[String]) -> ! {
    let (members, notices, stderr_lines) = resolve_members(specs);
    for line in stderr_lines {
        eprintln!("{line}");
    }
    dispatch::run_logged_group(members, notices);
}

/// In-process counterpart to [`run`], used by [`crate::antigravity`] so the
/// adapter runs hook groups without spawning a child `cadence-hooks` process.
pub(crate) fn run_in_process(specs: &[String], payload: &[u8]) -> dispatch::InProcessOutput {
    if bypass::bypass_engaged() {
        crate::record_global_gate(
            cadence_hooks_core::BypassKind::GlobalBypass,
            "CADENCE_BYPASS=1",
            Some("group"),
        );
        let mut lines = bypass_gate_notices(specs.iter().cloned());
        lines.push("⚠️  cadence-hooks: all enforcement bypassed (CADENCE_BYPASS=1)".to_string());
        return dispatch::InProcessOutput {
            code: 0,
            stdout: String::new(),
            stderr: format!("{}\n", lines.join("\n")),
        };
    }
    let (members, notices, stderr_lines) = resolve_members(specs);
    let pre_stderr = if stderr_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", stderr_lines.join("\n"))
    };
    dispatch::run_logged_group_bytes(members, notices, payload, pre_stderr)
}

fn rejection_notice(spec: &str, why: &Rejected) -> String {
    let installed = env!("CARGO_PKG_VERSION");
    match why {
        Rejected::Unknown => format!(
            "cadence-hooks v{installed}: group member '{spec}' is not a known hook, so \
             it did not run; the other members did. A plugin may expect a newer \
             cadence-hooks: `cadence-hooks doctor` names the update command. Shown once \
             a day for this member."
        ),
        Rejected::NotAToolCheck => format!(
            "cadence-hooks: group member '{spec}' is not a tool-event or SessionStart \
             check or a lifecycle logger, so it cannot run in a group; wire it as its \
             own hook."
        ),
        Rejected::NoOption => format!(
            "cadence-hooks: group member '{spec}' takes no `=<value>` option; it was \
             not run."
        ),
        Rejected::Duplicate => {
            format!("cadence-hooks: group member '{spec}' is listed twice; it ran once.")
        }
        Rejected::BypassExempt => format!(
            "cadence-hooks: group member '{spec}' must keep running under CADENCE_BYPASS, \
             which a group does not, so it was not run; wire it as its own hook."
        ),
        Rejected::AsyncRewake => format!(
            "cadence-hooks: group member '{spec}' is an asyncRewake hook, which a group \
             would run in the foreground without waking Claude, so it was not run; wire it \
             as its own hook with `asyncRewake: true`."
        ),
    }
}

/// The rejection notices for bypass-exempt members, for `main`'s
/// `CADENCE_BYPASS` gate to print before it exits: the gate stops the group
/// before [`run`] resolves anything, and this is the one rejection that matters
/// most during a bypass (the member it names is the bypass report).
pub(crate) fn bypass_gate_notices<I: IntoIterator<Item = String>>(specs: I) -> Vec<String> {
    specs
        .into_iter()
        .filter(|spec| resolve(spec).err() == Some(Rejected::BypassExempt))
        .map(|spec| rejection_notice(&spec, &Rejected::BypassExempt))
        .collect()
}

/// The `hook_event_name` a lifecycle logger belongs to, or `None` for every
/// other member. A group runs every member whatever the payload's event, which
/// is right for a check (a standalone run of it would too) but not for these:
/// `session/end` wired into a PreToolUse group would deregister the session on
/// every tool call. [`dispatch::run_logged_group`] skips a member whose event
/// this names when the payload carries a different one.
pub(crate) fn lifecycle_event(name: &str) -> Option<&'static str> {
    match name {
        "log-session-start" => Some("SessionStart"),
        "end" | "backstop-record" => Some("SessionEnd"),
        _ => None,
    }
}

/// Whether a member pinned to `only_on` runs for a payload whose
/// `hook_event_name` is `payload_event`. An unpinned member always runs; a
/// pinned one runs only on its own event, so a payload with no event name
/// does not run it.
pub(crate) fn runs_on(only_on: Option<&str>, payload_event: Option<&str>) -> bool {
    only_on.is_none_or(|wanted| payload_event == Some(wanted))
}

/// The notice for a lifecycle logger skipped because the payload's event is
/// not its own.
pub(crate) fn wrong_event_notice(hook: &str, wanted: &str, payload_event: Option<&str>) -> String {
    let got = payload_event.unwrap_or("no hook_event_name");
    format!(
        "cadence-hooks: group member '{hook}' is a {wanted} logger and this payload is \
         {got}, so it was not run; wire it in a {wanted} group."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_a_pre_tool_use_check_to_its_canonical_name() {
        let (name, plan) = resolve("cadence/terminology").expect("resolves");
        assert_eq!(name, "terminology");
        assert_eq!(plan.event(), HookEvent::PreToolUse);
    }

    #[test]
    fn rejects_malformed_and_unknown_specs() {
        for spec in [
            "terminology",
            "cadence/",
            "/terminology",
            "cadence/terminology/x",
            "cadence/no-such-hook",
            "no-such-ns/terminology",
            "cadence/terminology --flag",
        ] {
            assert_eq!(
                resolve(spec).err(),
                Some(Rejected::Unknown),
                "{spec} must not resolve"
            );
        }
    }

    #[test]
    fn rejects_other_loggers_and_cli_actions() {
        for spec in [
            "metrics/snapshot",
            "metrics/log-commit",
            "metrics/grade",
            "guardrails/dismiss-main-branch-warn",
            "session/declare",
        ] {
            assert_eq!(
                resolve(spec).err(),
                Some(Rejected::NotAToolCheck),
                "{spec} must not join a group"
            );
        }
    }

    #[test]
    fn resolves_session_start_checks_and_lifecycle_loggers() {
        for (spec, name) in [
            ("session/start", "start"),
            ("session/backstop-warn", "backstop-warn"),
            ("cadence/platform-drift", "platform-drift"),
            ("metrics/warn-stale", "warn-stale"),
            ("metrics/log-session-start", "log-session-start"),
            ("session/end", "end"),
            ("session/backstop-record", "backstop-record"),
        ] {
            let (resolved, _) = resolve(spec)
                .unwrap_or_else(|e| panic!("{spec} should resolve for a group, got {e:?}"));
            assert_eq!(resolved, name, "{spec}");
        }
    }

    #[test]
    fn a_member_option_reaches_the_check_and_only_where_one_exists() {
        let (name, _) = resolve("cadence/platform-drift=/some/dir/platform-baseline.json")
            .expect("platform-drift takes a baseline path");
        assert_eq!(name, "platform-drift");
        let (vault_name, vault_plan) = resolve("obsidian/vault-git-guard=/some/vault")
            .expect("vault-git-guard takes an optional vault path");
        assert_eq!(vault_name, "vault-git-guard");
        assert!(vault_plan.fails_closed_on_parse_error());
        assert_eq!(
            resolve("session/start=/x").err(),
            Some(Rejected::NoOption),
            "a member with no option refuses one"
        );
        assert_eq!(
            resolve("cadence/platform-drift=").err(),
            Some(Rejected::Unknown),
            "an empty value is not a path"
        );
    }

    /// The path in `=<path>` is the one `--baseline <path>` carries: a drifted
    /// baseline file nudges through the group exactly as it does standalone.
    #[test]
    fn a_member_baseline_option_is_the_standalone_baseline_flag() {
        let via_group = crate::parse_plain_hook_command("cadence", "platform-drift")
            .and_then(|cmd| with_option(cmd, "/p.json").ok());
        match via_group {
            Some(Commands::Cadence(CadenceCommands::PlatformDrift { baseline })) => {
                assert_eq!(baseline.as_deref(), Some("/p.json"));
            }
            _ => panic!("platform-drift did not take the baseline"),
        }
    }

    #[test]
    fn rejects_every_bypass_exempt_hook() {
        assert!(!bypass::BYPASS_EXEMPT_HOOKS.is_empty());
        for hook in crate::registry::HOOKS {
            if !bypass::BYPASS_EXEMPT_HOOKS.contains(&hook.name) {
                continue;
            }
            let spec = format!("{}/{}", hook.namespace, hook.name);
            assert_eq!(
                resolve(&spec).err(),
                Some(Rejected::BypassExempt),
                "{spec} must not join a group"
            );
            assert_eq!(bypass_gate_notices([spec.clone()]).len(), 1, "{spec}");
        }
        assert!(bypass_gate_notices(["cadence/terminology".to_string()]).is_empty());
    }

    /// An asyncRewake hook only works wired on its own: a group would run its
    /// wait in the foreground and never wake Claude with its report.
    #[test]
    fn rejects_every_async_rewake_hook() {
        assert_eq!(
            resolve("guardrails/verify-pr-autoclose-wait").err(),
            Some(Rejected::AsyncRewake)
        );
        assert!(!crate::registry::ASYNC_REWAKE_HOOKS.is_empty());
        for hook in crate::registry::HOOKS {
            if !crate::registry::is_async_rewake(hook.name) {
                continue;
            }
            let spec = format!("{}/{}", hook.namespace, hook.name);
            assert_eq!(
                resolve(&spec).err(),
                Some(Rejected::AsyncRewake),
                "{spec} must not join a group"
            );
        }
        assert!(resolve("guardrails/verify-pr-autoclose").is_ok());
    }

    /// Each lifecycle logger is pinned to the event its registry entry names,
    /// and no check is pinned.
    #[test]
    fn lifecycle_loggers_are_pinned_to_their_event() {
        for spec in [
            "metrics/log-session-start",
            "session/end",
            "session/backstop-record",
        ] {
            let (name, _) = resolve(spec).expect("resolves");
            let wanted = lifecycle_event(name).unwrap_or_else(|| panic!("{spec} is not pinned"));
            let entry = crate::registry::HOOKS
                .iter()
                .find(|h| h.name == name)
                .expect("registered");
            assert!(
                entry.description.ends_with(&format!("({wanted})")),
                "{spec}: {} vs {wanted}",
                entry.description
            );
        }
        for spec in ["session/start", "cadence/terminology", "metrics/warn-stale"] {
            let (name, _) = resolve(spec).expect("resolves");
            assert_eq!(lifecycle_event(name), None, "{spec}");
        }
    }

    #[test]
    fn a_pinned_member_runs_only_on_its_own_event() {
        assert!(runs_on(None, Some("PreToolUse")));
        assert!(runs_on(None, None));
        assert!(runs_on(Some("SessionEnd"), Some("SessionEnd")));
        assert!(!runs_on(Some("SessionEnd"), Some("PreToolUse")));
        assert!(!runs_on(Some("SessionEnd"), Some("SessionStart")));
        assert!(!runs_on(Some("SessionEnd"), None));
    }

    /// Every registered PreToolUse/PostToolUse hook that is a check resolves,
    /// except the asyncRewake hooks, which must be wired on their own.
    /// This is what keeps `check_plan` complete: a check arm left in `main`'s
    /// match instead would fail here.
    #[test]
    fn every_registered_tool_check_can_join_a_group() {
        let loggers = ["snapshot"];
        for hook in crate::registry::HOOKS {
            if !matches!(
                hook.event(),
                Some(HookEvent::PreToolUse | HookEvent::PostToolUse)
            ) || loggers.contains(&hook.name)
                || crate::registry::is_async_rewake(hook.name)
            {
                continue;
            }
            let spec = format!("{}/{}", hook.namespace, hook.name);
            let (name, _) = resolve(&spec)
                .unwrap_or_else(|e| panic!("{spec} should resolve for a group, got {e:?}"));
            assert_eq!(name, hook.name);
        }
    }
}
