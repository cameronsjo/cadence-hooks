//! Warn on an Agent/Task dispatch that trips a known dispatch trap.
//!
//! Advisory only: every arm nudges, none blocks (ADR-0001). Four arms:
//!
//! 1. **Omit-model** (cadence-hooks#606): a non-fork dispatch with no `model`
//!    silently inherits the session's most expensive tier.
//! 2. **Fork-model** (#606): a `model` override on a fork dispatch is ignored
//!    by the platform. A fork is `subagent_type: "fork"` or, per
//!    [`cadence_hooks_core::ToolInput::subagent_type`], an omitted type.
//! 3. **Execution oracle** (#837, option a): a brief that asks the subagent to
//!    run or execute candidate commands without naming a scrubbed or isolated
//!    HOME/env. On 2026-09-04 a reviewer ran a corpus containing `rm -rf ~`
//!    against the real HOME. This is a nudge naming the requirement, not the
//!    structural control the issue asks for.
//! 4. **Missing report path** (#1566): a non-fork fire-and-collect brief
//!    (`review`, `audit`, `scan`, `research`, `verify`, or `find`) that names
//!    no absolute `.md`/`.json`/`.txt` report path and no `Report:` line (such
//!    as `Report: —` for reply-only work). Adds a teammate warning when `name`
//!    is set and `CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS` is truthy.
//!
//! The `SendMessage` arm of #606 (a named dispatch whose agent definition
//! omits `SendMessage` from `tools:`) is NOT implemented: it needs agent-file
//! resolution across project, user and plugin-cache roots plus a frontmatter
//! parse, and the payload keys that mark a teammate spawn are unprobed.
//!
//! The prompt and name are untrusted free text: they are scanned, never echoed.

use cadence_hooks_core::{Check, CheckResult, HookInput};
use regex::Regex;
use std::sync::LazyLock;

/// Environment variable that enables agent teams (teammate dispatches when
/// `name` is set).
const AGENT_TEAMS_ENV: &str = "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS";

/// Word-bounded fire-and-collect verbs that expect a written report file
/// (cadence-hooks#1566).
static COLLECT_VERB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:review|audit|scan|research|verify|find)\b")
        .expect("collect verb regex should compile")
});

/// An absolute path ending in `.md`, `.json`, or `.txt` (cadence-hooks#1566).
static REPORT_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:^|[\s"'(\[{=:`])/(?:[^\s"'`)\]}<>]+)\.(?:md|json|txt)(?:$|[\s"'),;:\]}>`]|\.\s|\.$)"#,
    )
    .expect("report path regex should compile")
});

/// Phrases that say the subagent is to execute candidate commands. Lowercase
/// substrings, deliberately narrow: "run the tests" must stay silent.
const EXEC_PHRASES: &[&str] = &[
    "execution oracle",
    "run each command",
    "execute each command",
    "run every command",
    "execute every command",
    "run the corpus",
    "execute the corpus",
    "run the candidate",
    "execute the candidate",
    "run these commands",
    "execute these commands",
    "run the commands",
    "execute the commands",
    "in a real shell",
    "what bash would do",
    "what the shell would do",
];

/// Phrases showing the brief already names containment. Any one silences arm 3.
const ISOLATION_PHRASES: &[&str] = &[
    "scratch home",
    "scrubbed",
    "isolated home",
    "isolated env",
    "temp home",
    "fake home",
    "throwaway home",
    "sandbox",
    "container",
    "env -i",
    "home=",
    "empty path",
    "bash -n",
    "do not execute",
    "do not run",
    "never execute",
    "never run",
];

fn is_fork(subagent_type: Option<&str>) -> bool {
    match subagent_type.map(str::trim) {
        None | Some("") => true,
        Some(t) => t.eq_ignore_ascii_case("fork"),
    }
}

/// Pure: does the prompt ask for execution with no containment named?
fn is_uncontained_execution(prompt: &str) -> bool {
    let p = prompt.to_ascii_lowercase();
    EXEC_PHRASES.iter().any(|x| p.contains(x)) && !ISOLATION_PHRASES.iter().any(|x| p.contains(x))
}

/// Pure: does the prompt look like a fire-and-collect brief (names a review,
/// audit, scan, research, verify, or find verb, word-bounded)?
fn is_fire_and_collect(prompt: &str) -> bool {
    COLLECT_VERB_RE.is_match(prompt)
}

/// Pure: does the prompt declare a `Report:` line (including `Report: —` for
/// reply-only work) or name an absolute `.md`/`.json`/`.txt` report path?
fn has_report_contract(prompt: &str) -> bool {
    prompt
        .lines()
        .any(|line| line.trim_start().starts_with("Report:"))
        || REPORT_PATH_RE.is_match(prompt)
}

/// Pure: is an env var value truthy (`1`, `true`, `yes`, `on`, case-insensitive)?
fn is_truthy_env(val: Option<&str>) -> bool {
    val.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Pure decision over the dispatch fields and agent-teams toggle.
fn assess(
    subagent_type: Option<&str>,
    model: Option<&str>,
    name: Option<&str>,
    prompt: Option<&str>,
    agent_teams: bool,
) -> Vec<&'static str> {
    let mut notes = Vec::new();
    let has_model = model.is_some_and(|m| !m.trim().is_empty());
    let has_name = name.is_some_and(|n| !n.trim().is_empty());
    let fork = is_fork(subagent_type);
    if !fork && !has_model {
        notes.push(
            "This dispatch sets no `model`, so it inherits the session's most expensive tier. \
             Pass `model` explicitly (or confirm the agent definition pins one).",
        );
    }
    if fork && has_model {
        notes.push(
            "A `model` override on a fork dispatch is ignored by the platform. Drop it, or \
             dispatch a named `subagent_type` if you need a different model.",
        );
    }
    if prompt.is_some_and(is_uncontained_execution) {
        notes.push(
            "The brief asks the subagent to execute commands but names no scrubbed or isolated \
             HOME/env. Executing candidate input against the real HOME can destroy it (`rm -rf ~` \
             incident, 2026-09-04). Require a scratch HOME and a deny-by-default PATH, or parse \
             with `bash -n` instead of executing.",
        );
    }
    if !fork
        && let Some(p) = prompt
        && is_fire_and_collect(p)
        && !has_report_contract(p)
    {
        notes.push(
            "This dispatch reads as fire-and-collect but names no report file. Replies and idle \
             notifications are not delivery. Create a fresh report path outside the reviewed \
             material (`mktemp -d` or the session scratchpad), name it in the brief, pre-touch it \
             empty, and read the file when the agent finishes. Reply-only work: add a \
             `Report: —` line.",
        );
        if has_name && agent_teams {
            notes.push(
                "A `name:` here makes a teammate whose result returns only as an idle \
                 notification; drop `name:` unless you need to message it mid-task.",
            );
        }
    }
    notes
}

/// Warns on Agent/Task dispatch traps. Never blocks.
pub struct WarnAgentDispatch;

impl Check for WarnAgentDispatch {
    fn name(&self) -> &str {
        "warn-agent-dispatch"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        if !matches!(input.normalized_tool_name(), Some("Agent" | "Task")) {
            return CheckResult::allow();
        }
        let agent_teams = is_truthy_env(std::env::var(AGENT_TEAMS_ENV).ok().as_deref());
        let notes = assess(
            input.subagent_type(),
            input.agent_model(),
            input.agent_name(),
            input.agent_prompt(),
            agent_teams,
        );
        if notes.is_empty() {
            return CheckResult::allow();
        }
        CheckResult::nudge(notes.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::Outcome;
    use cadence_hooks_core::test_builders::make_bash;

    #[test]
    fn omit_and_fork_arms() {
        // (subagent_type, model, expected substring or None)
        let table: &[(Option<&str>, Option<&str>, Option<&str>)] = &[
            (Some("general-purpose"), None, Some("no `model`")),
            (Some("general-purpose"), Some("  "), Some("no `model`")),
            (Some("general-purpose"), Some("haiku"), None),
            (Some("cadence:explorer"), None, Some("no `model`")),
            (Some("fork"), None, None),
            (Some("Fork"), Some("haiku"), Some("ignored by the platform")),
            (None, None, None),
            (None, Some("haiku"), Some("ignored by the platform")),
            (Some(""), Some("opus"), Some("ignored by the platform")),
        ];
        for (ty, model, want) in table {
            let notes = assess(*ty, *model, None, None, false).join(" ");
            match want {
                Some(w) => assert!(notes.contains(w), "{ty:?} {model:?}: {notes}"),
                None => assert!(notes.is_empty(), "{ty:?} {model:?}: {notes}"),
            }
        }
    }

    #[test]
    fn execution_oracle_arm() {
        let table: &[(&str, bool)] = &[
            (
                "Run each command in the corpus and report what bash does",
                true,
            ),
            ("Use the shell as an execution oracle for these rows", true),
            ("Execute the candidate strings in a real shell", true),
            ("RUN THE CORPUS and compare", true),
            // Containment named: silent.
            ("Run each command with HOME=$(mktemp -d) and env -i", false),
            ("Execute the commands inside a scratch home", false),
            ("Run the corpus in a container", false),
            ("Do not execute the commands; use bash -n to parse", false),
            // Ordinary work: silent.
            ("Run the tests and report failures", false),
            ("Review the diff for correctness", false),
            ("", false),
        ];
        for (prompt, want) in table {
            assert_eq!(is_uncontained_execution(prompt), *want, "{prompt}");
        }
    }

    #[test]
    fn oracle_message_never_echoes_the_prompt() {
        let prompt = "Run each command: rm -rf ~ SECRET-MARKER";
        let notes = assess(Some("fork"), None, None, Some(prompt), false).join(" ");
        assert!(notes.contains("HOME"), "{notes}");
        assert!(!notes.contains("SECRET-MARKER") && !notes.contains("rm -rf ~ S"));
    }

    #[test]
    fn all_arms_combine_in_one_nudge() {
        let notes = assess(
            Some("general-purpose"),
            None,
            None,
            Some("run the corpus and review the output"),
            false,
        );
        assert_eq!(notes.len(), 3);
    }

    // --- Arm 4: missing report path (cadence-hooks#1566) ---

    #[test]
    fn report_path_arm_skips_forks_and_reply_only_and_non_collect_briefs() {
        // Fork skipped (explicit "fork", omitted, or blank).
        for fork_ty in [Some("fork"), Some("Fork"), None, Some("")] {
            let notes = assess(fork_ty, None, None, Some("Review the PR diff"), false);
            assert!(
                notes.is_empty(),
                "fork {fork_ty:?} must stay silent: {notes:?}"
            );
        }
        // Literal `Report: —` line skipped.
        let reply_only = assess(
            Some("general-purpose"),
            Some("sonnet"),
            None,
            Some("Review the PR diff.\nReport: —"),
            false,
        );
        assert!(reply_only.is_empty(), "{reply_only:?}");
        // Any `Report:` line skipped.
        let report_line = assess(
            Some("general-purpose"),
            Some("sonnet"),
            None,
            Some("Audit the config.\nReport: /tmp/x/out.md"),
            false,
        );
        assert!(report_line.is_empty(), "{report_line:?}");
        // Non-review brief ("implement X") silent.
        let impl_brief = assess(
            Some("general-purpose"),
            Some("sonnet"),
            None,
            Some("Implement the new CLI flag and add unit tests"),
            false,
        );
        assert!(impl_brief.is_empty(), "{impl_brief:?}");
        // Word boundary: "preview" is not "review", "scanner" is not "scan".
        let word_boundary = assess(
            Some("general-purpose"),
            Some("sonnet"),
            None,
            Some("Build a preview page for the scanner widget"),
            false,
        );
        assert!(word_boundary.is_empty(), "{word_boundary:?}");
    }

    #[test]
    fn report_path_arm_silenced_by_absolute_report_paths() {
        for prompt in [
            "Review the diff and write findings to /tmp/x/report.md",
            "Audit the repo; save output to `/var/folders/ab/audit.json`.",
            "Scan crates/ and write \"/Users/cameron/scratch/scan.txt\"",
            "Verify the release (/tmp/verify.MD)",
        ] {
            let notes = assess(
                Some("general-purpose"),
                Some("sonnet"),
                None,
                Some(prompt),
                false,
            );
            assert!(notes.is_empty(), "{prompt}: {notes:?}");
        }
    }

    #[test]
    fn report_path_arm_nudges_on_each_collect_verb_without_absolute_path() {
        for verb in ["review", "Audit", "SCAN", "research", "verify", "find"] {
            let prompt = format!("Please {verb} the auth middleware for regressions");
            let notes = assess(
                Some("general-purpose"),
                Some("sonnet"),
                None,
                Some(&prompt),
                false,
            );
            assert_eq!(notes.len(), 1, "{verb}: {notes:?}");
            assert!(
                notes[0].contains("fire-and-collect but names no report file"),
                "{verb}: {}",
                notes[0]
            );
            assert!(notes[0].contains("Report: —"), "{verb}: {}", notes[0]);
        }
        // Relative path or non-report extension does NOT satisfy the contract.
        for prompt in [
            "Review the diff and write to reports/out.md",
            "Review the diff and write to /tmp/x/report.md.bak",
            "Review the diff and check /tmp/x/main.rs",
        ] {
            let notes = assess(
                Some("general-purpose"),
                Some("sonnet"),
                None,
                Some(prompt),
                false,
            );
            assert_eq!(notes.len(), 1, "{prompt}: {notes:?}");
        }
    }

    #[test]
    fn report_path_arm_adds_teammate_sentence_only_when_named_under_agent_teams() {
        let prompt = Some("Audit the permissions in crates/ SECRET-PROMPT");
        // Named + agent teams enabled -> base nudge + teammate sentence.
        let both = assess(
            Some("general-purpose"),
            Some("sonnet"),
            Some("auditor-SECRET"),
            prompt,
            true,
        );
        assert_eq!(both.len(), 2, "{both:?}");
        let joined = both.join(" ");
        assert!(joined.contains("fire-and-collect"), "{joined}");
        assert!(
            joined.contains("makes a teammate whose result returns only as an idle notification"),
            "{joined}"
        );
        // Never echoes prompt or name.
        assert!(!joined.contains("SECRET-PROMPT"), "{joined}");
        assert!(!joined.contains("auditor-SECRET"), "{joined}");

        // Named without agent teams -> base nudge only.
        let no_teams = assess(
            Some("general-purpose"),
            Some("sonnet"),
            Some("auditor"),
            prompt,
            false,
        );
        assert_eq!(no_teams.len(), 1, "{no_teams:?}");

        // Agent teams without name -> base nudge only.
        let no_name = assess(Some("general-purpose"), Some("sonnet"), None, prompt, true);
        assert_eq!(no_name.len(), 1, "{no_name:?}");
    }

    #[test]
    fn truthy_env_parsing() {
        for v in ["1", "true", "TRUE", " yes ", "On"] {
            assert!(is_truthy_env(Some(v)), "{v}");
        }
        for v in [None, Some(""), Some("0"), Some("false"), Some("no")] {
            assert!(!is_truthy_env(v), "{v:?}");
        }
    }

    fn agent(json_tool_input: &str, tool: &str) -> HookInput {
        HookInput::from_json(&format!(
            r#"{{"tool_name":"{tool}","tool_input":{json_tool_input}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn run_is_advisory_and_tool_scoped() {
        let check = WarnAgentDispatch;
        let table: &[(&str, &str, Outcome)] = &[
            (
                "Agent",
                r#"{"subagent_type":"general-purpose","prompt":"x"}"#,
                Outcome::Nudge,
            ),
            (
                "Task",
                r#"{"subagent_type":"general-purpose","prompt":"x"}"#,
                Outcome::Nudge,
            ),
            (
                "Agent",
                r#"{"subagent_type":"general-purpose","model":"haiku","prompt":"x"}"#,
                Outcome::Allow,
            ),
            (
                "Agent",
                r#"{"subagent_type":"fork","model":"opus"}"#,
                Outcome::Nudge,
            ),
            (
                "Agent",
                r#"{"subagent_type":"general-purpose","model":"haiku","prompt":"run the corpus"}"#,
                Outcome::Nudge,
            ),
        ];
        for (tool, ti, want) in table {
            assert_eq!(check.run(&agent(ti, tool)).outcome, *want, "{tool} {ti}");
        }
        assert_eq!(check.run(&make_bash("ls")).outcome, Outcome::Allow);
    }
}
