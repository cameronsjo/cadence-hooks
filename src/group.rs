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
    CadenceCommands, Commands, check_plan, group_logger_plan, hook_name, is_known_cli_action,
    parse_plain_hook_command,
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

/// Resolve every member, apply `CADENCE_DISABLE` per member, and run the group.
pub(crate) fn run(specs: &[String]) -> ! {
    let mut members: Vec<GroupMember> = Vec::new();
    let mut notices: Vec<String> = Vec::new();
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
                let notice = rejection_notice(spec, &why);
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
                }
                notices.push(notice);
                continue;
            }
        };
        // The same per-hook switch `main` applies to a standalone run, with the
        // same stderr trace (#89).
        match bypass::resolve_from(bypass_env.as_deref(), disable_env.as_deref(), name) {
            BypassState::Disabled => {
                eprintln!("⚠️  cadence-hooks: '{name}' disabled via CADENCE_DISABLE");
                continue;
            }
            BypassState::DisableRefused => eprintln!(
                "⚠️  cadence-hooks: refusing to disable protected guard '{name}' \
                 via CADENCE_DISABLE (it still runs). Use CADENCE_BYPASS=1 for a \
                 blanket maintenance bypass."
            ),
            BypassState::Bypassed | BypassState::Enforced => {}
        }
        // Cloud sessions: a self-disabled member is skipped like a disabled one.
        // (No hook declares BlockWithReason yet; when one does, a group needs its
        // own semantics for it rather than this skip.)
        if crate::registry::remote_gate(name, is_remote).is_some() {
            continue;
        }
        members.push(GroupMember { hook: name, plan });
    }
    dispatch::run_logged_group(members, notices);
}

fn rejection_notice(spec: &str, why: &Rejected) -> String {
    let installed = env!("CARGO_PKG_VERSION");
    match why {
        Rejected::Unknown => format!(
            "cadence-hooks v{installed}: group member '{spec}' is not a known hook \
             (expected <namespace>/<hook>). A plugin may expect a newer cadence-hooks; \
             the other members still ran."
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
    }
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

    /// Every registered PreToolUse/PostToolUse hook that is a check resolves.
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
