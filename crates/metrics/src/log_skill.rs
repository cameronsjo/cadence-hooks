//! `Skill` tool invocations and slash-command skill loads — append one line
//! per call to `<metrics_dir>/skills.jsonl`.
//!
//! A lifecycle audit log only — no token or cost data (sibling of
//! [`crate::log_subagent`]). Privacy-by-construction (D5): the skill id is
//! recorded in clear (it's not sensitive — it's a plugin:directory name), but
//! the skill's `args` string (or trailing slash-command text) is NEVER logged
//! raw. Instead, `argsHash` carries a non-reversible
//! [`std::collections::hash_map::DefaultHasher`] digest of it — the same
//! fixed-key, stable-across-processes hash [`cadence_hooks_core::markers`]
//! uses for its marker filenames.
//!
//! Handles two events:
//! - `PostToolUse` with `tool_name == "Skill"` (skill invoked via the `Skill`
//!   tool).
//! - `UserPromptSubmit` when the prompt begins with a slash skill command
//!   (`/name` or `/plugin:name`, excluding Claude Code built-in slash
//!   commands), recording `"source": "slash"` (cameronsjo/cadence-hooks#1604).
//!
//! Stamps `schemaVersion` (`common::SKILL_SCHEMA_VERSION`) on every row. Unlike
//! its [`crate::log_subagent`] sibling, the record also carries a `repo` field
//! (basename of the cwd) — a skill invocation is meaningful *per repo* (the
//! co-fire matrix groups by project), whereas a subagent lifecycle event is
//! already attributable via its `parentSessionId` chain.

use crate::common;
use cadence_hooks_core::{Logger, MetricsInput};
use serde_json::{Value, json};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::Write;

/// Maximum character length of a single slash-command segment (`plugin` or
/// `name`), keeping pathological inputs out of `skills.jsonl`.
const MAX_SEGMENT_LEN: usize = 64;

/// Claude Code built-in slash commands (unqualified `/name` forms) that are
/// harness controls rather than skills, so they never pollute `skills.jsonl`.
const BUILTIN_SLASH_COMMANDS: &[&str] = &[
    "add-dir",
    "agents",
    "btw",
    "bug",
    "chrome",
    "clear",
    "color",
    "compact",
    "config",
    "context",
    "copy",
    "cost",
    "desktop",
    "diff",
    "doctor",
    "effort",
    "exit",
    "export",
    "extra-usage",
    "fast",
    "feedback",
    "help",
    "hooks",
    "ide",
    "init",
    "insights",
    "install-github-app",
    "keybindings",
    "login",
    "logout",
    "mcp",
    "memory",
    "model",
    "output-style",
    "passes",
    "permissions",
    "plan",
    "plugin",
    "plugins",
    "pr-comments",
    "quit",
    "release-notes",
    "reload-plugins",
    "remote-control",
    "rename",
    "resume",
    "review",
    "rewind",
    "sandbox",
    "security-review",
    "skills",
    "stats",
    "status",
    "statusline",
    "stickers",
    "tasks",
    "teleport",
    "terminal-setup",
    "theme",
    "upgrade",
    "usage",
    "vim",
    "voice",
];

/// Appends a line to `skills.jsonl` for each `Skill` tool invocation or
/// `UserPromptSubmit` slash skill command.
pub struct LogSkill;

impl Logger for LogSkill {
    fn name(&self) -> &str {
        "log-skill"
    }

    fn run(&self, input: &MetricsInput) {
        let debug = std::env::var("CADENCE_METRICS_DEBUG").as_deref() == Ok("1");
        let record = match input.hook_event_name.as_deref() {
            Some("PostToolUse") if input.tool_name.as_deref() == Some("Skill") => {
                build_skill_record(input, &common::utc_timestamp(), debug)
            }
            Some("UserPromptSubmit") => {
                let Some((skill, args)) = input.prompt.as_deref().and_then(parse_slash_skill)
                else {
                    return;
                };
                build_slash_skill_record(input, &skill, args, &common::utc_timestamp(), debug)
            }
            _ => return,
        };

        let dir = common::metrics_dir();
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }

        if let Ok(mut file) = common::open_ledger(dir.join("skills.jsonl")) {
            // Build the whole line (record + newline) and write it in one
            // write_all, matching log_subagent.rs — a single O_APPEND write is
            // atomic, so concurrent appends can't interleave a record with its
            // trailing newline (#94).
            let mut line = record.to_string();
            line.push('\n');
            let _ = file.write_all(line.as_bytes());
        }
    }
}

/// True when `seg` is a valid skill or plugin identifier segment: 1..=64 ASCII
/// chars, starting with an ASCII letter or digit, containing only
/// `[A-Za-z0-9_-]`.
fn is_valid_skill_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= MAX_SEGMENT_LEN
        && seg
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Extract `(skill_id, optional_args)` from a `UserPromptSubmit` prompt when
/// it starts with a slash skill command (`/name` or `/plugin:name`).
///
/// Returns `None` for ordinary prose, file paths (`/Users/foo`, `/tmp/x.md`),
/// comments (`// ...`, `/* ... */`), malformed names, and Claude Code built-in
/// slash commands (unqualified `/compact`, `/clear`, `/help`, etc.).
fn parse_slash_skill(prompt: &str) -> Option<(String, Option<&str>)> {
    let trimmed = prompt.trim_start();
    let rest = trimmed.strip_prefix('/')?;
    let (token, tail) = match rest.find(char::is_whitespace) {
        Some(idx) => (&rest[..idx], rest[idx..].trim()),
        None => (rest, ""),
    };
    if token.is_empty() {
        return None;
    }

    let skill = match token.split_once(':') {
        Some((plugin, name)) => {
            if !is_valid_skill_segment(plugin) || !is_valid_skill_segment(name) {
                return None;
            }
            format!(
                "{}:{}",
                plugin.to_ascii_lowercase(),
                name.to_ascii_lowercase()
            )
        }
        None => {
            if !is_valid_skill_segment(token) {
                return None;
            }
            let lower = token.to_ascii_lowercase();
            if BUILTIN_SLASH_COMMANDS.contains(&lower.as_str()) {
                return None;
            }
            lower
        }
    };

    let args = if tail.is_empty() { None } else { Some(tail) };
    Some((skill, args))
}

/// Non-reversible digest of a skill's `args` string, hex-encoded. `None`
/// (JSON `null`) when `args` is absent — never hash an absent value into a
/// spurious "empty string" digest.
fn args_hash(args: Option<&str>) -> Option<String> {
    args.map(|s| {
        let mut h = DefaultHasher::new();
        s.hash(&mut h);
        format!("{:016x}", h.finish())
    })
}

/// Build the JSONL record for a `Skill` tool invocation. Pure — no I/O.
fn build_skill_record(input: &MetricsInput, ts: &str, include_keys: bool) -> Value {
    let skill = input.tool_input.as_ref().and_then(|ti| ti.skill.clone());
    let args = input.tool_input.as_ref().and_then(|ti| ti.args.as_deref());

    let mut record = json!({
        "schemaVersion": common::SKILL_SCHEMA_VERSION,
        "ts": ts,
        "event": "skill",
        "sessionId": input.session_id,
        "repo": common::repo_basename(input.cwd.as_deref()),
        "skill": skill,
        "argsHash": args_hash(args),
        "agentId": input.agent_id,
        "agentType": input.agent_type,
        "parentSessionId": input.parent_session_id,
    });

    if include_keys && let Some(obj) = record.as_object_mut() {
        obj.insert("_keys".to_string(), json!(input.raw_keys));
    }

    record
}

/// Build the JSONL record for a slash-command skill invocation on
/// `UserPromptSubmit` (`source: "slash"`). Pure — no I/O.
fn build_slash_skill_record(
    input: &MetricsInput,
    skill: &str,
    args: Option<&str>,
    ts: &str,
    include_keys: bool,
) -> Value {
    let mut record = json!({
        "schemaVersion": common::SKILL_SCHEMA_VERSION,
        "ts": ts,
        "event": "skill",
        "source": "slash",
        "sessionId": input.session_id,
        "repo": common::repo_basename(input.cwd.as_deref()),
        "skill": skill,
        "argsHash": args_hash(args),
        "agentId": input.agent_id,
        "agentType": input.agent_type,
        "parentSessionId": input.parent_session_id,
    });

    if include_keys && let Some(obj) = record.as_object_mut() {
        obj.insert("_keys".to_string(), json!(input.raw_keys));
    }

    record
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::ToolInput;

    fn skill_event() -> MetricsInput {
        MetricsInput {
            hook_event_name: Some("PostToolUse".into()),
            tool_name: Some("Skill".into()),
            session_id: Some("s1".into()),
            agent_id: Some("a1".into()),
            agent_type: Some("Explore".into()),
            tool_input: Some(ToolInput {
                skill: Some("cadence:attune".into()),
                args: Some("execute C8".into()),
                ..Default::default()
            }),
            raw_keys: vec!["hook_event_name".into(), "tool_name".into()],
            ..Default::default()
        }
    }

    #[test]
    fn name_is_log_skill() {
        assert_eq!(LogSkill.name(), "log-skill");
    }

    #[test]
    fn record_carries_skill_in_clear_and_hashed_args() {
        let record = build_skill_record(&skill_event(), "2026-07-07T00:00:00Z", false);
        assert_eq!(record["schemaVersion"], common::SKILL_SCHEMA_VERSION);
        assert_eq!(record["event"], "skill");
        assert_eq!(record["skill"], "cadence:attune");
        assert_eq!(record["ts"], "2026-07-07T00:00:00Z");
        let hash = record["argsHash"].as_str().expect("argsHash present");
        assert_ne!(hash, "execute C8", "raw args must never be logged");
        assert!(record.get("_keys").is_none());
    }

    #[test]
    fn args_hash_is_stable_across_builds() {
        let a = build_skill_record(&skill_event(), "2026-07-07T00:00:00Z", false);
        let b = build_skill_record(&skill_event(), "2026-07-07T00:00:00Z", false);
        assert_eq!(a["argsHash"], b["argsHash"]);
    }

    #[test]
    fn wrong_hook_event_is_noop() {
        let input = MetricsInput {
            hook_event_name: Some("PreToolUse".into()),
            tool_name: Some("Skill".into()),
            ..Default::default()
        };
        LogSkill.run(&input);
    }

    #[test]
    fn wrong_tool_name_is_noop() {
        let input = MetricsInput {
            hook_event_name: Some("PostToolUse".into()),
            tool_name: Some("Bash".into()),
            ..Default::default()
        };
        LogSkill.run(&input);
    }

    #[test]
    fn absent_args_yields_null_hash() {
        let mut input = skill_event();
        input.tool_input = Some(ToolInput {
            skill: Some("cadence:attune".into()),
            args: None,
            ..Default::default()
        });
        let record = build_skill_record(&input, "2026-07-07T00:00:00Z", false);
        assert!(record["argsHash"].is_null());
    }

    #[test]
    fn debug_adds_keys() {
        let record = build_skill_record(&skill_event(), "2026-07-07T00:00:00Z", true);
        let keys = record["_keys"].as_array().unwrap();
        assert!(keys.contains(&json!("tool_name")));
    }

    #[test]
    fn record_serializes_to_single_line() {
        // #94: the single-write_all fix is only atomic-per-record if the record
        // has no embedded newline. Compact JSON guarantees this; lock it down.
        let line = build_skill_record(&skill_event(), "2026-07-07T00:00:00Z", true).to_string();
        assert!(!line.contains('\n'), "record must be one line: {line}");
    }

    #[test]
    fn parse_slash_skill_accepts_qualified_and_bare_skills() {
        assert_eq!(
            parse_slash_skill("/cadence:attune plan secret-feature"),
            Some(("cadence:attune".into(), Some("plan secret-feature")))
        );
        assert_eq!(
            parse_slash_skill("  /Cadence:Outro  "),
            Some(("cadence:outro".into(), None))
        );
        assert_eq!(parse_slash_skill("/polish"), Some(("polish".into(), None)));
        assert_eq!(
            parse_slash_skill("/triage backlog\nmore details"),
            Some(("triage".into(), Some("backlog\nmore details")))
        );
        // Qualified plugin:plan is a plugin skill, not the bare /plan built-in.
        assert_eq!(
            parse_slash_skill("/cadence:plan foo"),
            Some(("cadence:plan".into(), Some("foo")))
        );
    }

    #[test]
    fn parse_slash_skill_rejects_builtins_paths_prose_and_malformed() {
        for prompt in [
            "",
            "   ",
            "please run /cadence:attune",
            "/",
            "// comment",
            "/* block comment */",
            "/Users/cameron/file.md",
            "/tmp/notes.txt",
            "/etc/hosts",
            "/compact",
            "/CLEAR",
            "/help",
            "/model opus",
            "/plan",
            "/cadence:",
            "/:attune",
            "/a:b:c",
            "/-leading-dash",
            "/cadence:-bad",
            "/foo.bar",
            &format!("/{}", "a".repeat(MAX_SEGMENT_LEN + 1)),
        ] {
            assert_eq!(
                parse_slash_skill(prompt),
                None,
                "expected None for prompt: {prompt:?}"
            );
        }
    }

    #[test]
    fn slash_skill_record_sets_source_slash_and_never_logs_raw_args() {
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("my-repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let payload = json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-slash",
            "cwd": repo_dir.to_str().unwrap(),
            "prompt": "/cadence:capture secret idea text"
        })
        .to_string();
        let input = MetricsInput::from_json(&payload).expect("parse UserPromptSubmit");
        let (skill, args) = parse_slash_skill(input.prompt.as_deref().unwrap()).unwrap();
        let record = build_slash_skill_record(&input, &skill, args, "2026-12-03T00:00:00Z", false);
        assert_eq!(record["schemaVersion"], common::SKILL_SCHEMA_VERSION);
        assert_eq!(record["event"], "skill");
        assert_eq!(record["source"], "slash");
        assert_eq!(record["sessionId"], "s-slash");
        assert_eq!(record["repo"], "my-repo");
        assert_eq!(record["skill"], "cadence:capture");
        assert_eq!(record["ts"], "2026-12-03T00:00:00Z");
        let hash = record["argsHash"].as_str().expect("argsHash present");
        assert_eq!(hash.len(), 16);
        let serialized = record.to_string();
        assert!(
            !serialized.contains("secret idea text"),
            "raw prompt args must never appear in skills.jsonl: {serialized}"
        );
        assert!(!serialized.contains('\n'));
    }

    #[test]
    fn user_prompt_submit_writes_slash_row_and_skips_non_skills() {
        let _guard = common::ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("app");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let prev = std::env::var("CADENCE_METRICS_DIR").ok();
        struct Restore(Option<String>);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: guarded by `common::ENV_LOCK`.
                unsafe {
                    match &self.0 {
                        Some(v) => std::env::set_var("CADENCE_METRICS_DIR", v),
                        None => std::env::remove_var("CADENCE_METRICS_DIR"),
                    }
                }
            }
        }
        let _restore = Restore(prev);
        // SAFETY: guarded by `common::ENV_LOCK`.
        unsafe {
            std::env::set_var("CADENCE_METRICS_DIR", dir.path());
        }

        let ignored = MetricsInput::from_json(
            r#"{"hook_event_name":"UserPromptSubmit","session_id":"s1","prompt":"/compact"}"#,
        )
        .unwrap();
        LogSkill.run(&ignored);
        assert!(
            !dir.path().join("skills.jsonl").exists(),
            "built-in slash command must not write a row"
        );

        let slash_payload = json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s1",
            "cwd": repo_dir.to_str().unwrap(),
            "prompt": "/outro wrap up"
        })
        .to_string();
        let slash = MetricsInput::from_json(&slash_payload).unwrap();
        LogSkill.run(&slash);

        let body = std::fs::read_to_string(dir.path().join("skills.jsonl")).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 1);
        let row: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(row["event"], "skill");
        assert_eq!(row["source"], "slash");
        assert_eq!(row["skill"], "outro");
        assert_eq!(row["sessionId"], "s1");
        assert_eq!(row["repo"], "app");
        assert!(row["argsHash"].is_string());
        assert!(!body.contains("wrap up"));
    }
}
