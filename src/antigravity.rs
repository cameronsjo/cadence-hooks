//! `cadence-hooks antigravity [--event E] <namespace>/<hook>...`: run hooks
//! for Google Antigravity (`agy`), whose hook contract differs from Claude
//! Code's (cameronsjo/cadence-hooks#1691).
//!
//! Antigravity sends camelCase JSON (`toolCall.name`, `toolCall.args`,
//! `conversationId`) and reads its answer from stdout. This module rewrites
//! that payload into the Claude Code shape, runs the named hooks as a child of
//! this same binary (one hook on its own, several through `group`), and
//! rewrites the child's answer. No guard knows about Antigravity, so a guard
//! gives the same verdict under both.
//!
//! **Every path exits 0 with one JSON object on stdout.** Depending on the
//! Antigravity release, a `PreToolUse` hook that exits non-zero, prints
//! nothing, or prints `{}` either denies the call or is ignored. So a block
//! must be spelled `"decision":"deny"` and an allow `"decision":"allow"`, and
//! this command's own failures answer allow (ADR-0001).
//!
//! Antigravity's hook docs now say `"allow"` hands the call on to its normal
//! permission checks, and that `"auto_approve"` is what skips the prompt.
//! `"ask"` is not used for an unblocked call: it asks for a prompt the user's
//! own settings may not want. An October 2026 copy of the same page said
//! `"allow"` approves the call outright, so an older release may skip its own
//! prompt. No live run has confirmed either.

use crate::sigpipe;
use clap::ValueEnum;
use serde_json::{Map, Value, json};
use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

/// User-level `<claude_config_dir>/settings.{local.,}json` `.env` keys hydrated
/// into the adapter process when unset in the inherited environment. Antigravity
/// launches hook processes directly without reading Claude Code's settings file,
/// so hydrating these three keys keeps vault, repo-ownership, and runbook-scrub
/// guards armed identically across harnesses.
const HYDRATED_SETTINGS_ENV_KEYS: &[&str] = &[
    "OBSIDIAN_VAULT",
    "CADENCE_ALLOWED_OWNERS",
    "CADENCE_RUNBOOKS_DIR",
];

/// The Antigravity hook events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Event {
    #[value(name = "SessionStart")]
    SessionStart,
    #[value(name = "PreToolUse")]
    PreToolUse,
    #[value(name = "PostToolUse")]
    PostToolUse,
    /// Before each model call. Claude Code has no such event, so no hook runs.
    #[value(name = "PreInvocation")]
    PreInvocation,
    /// After each model call. Claude Code has no such event, so no hook runs.
    #[value(name = "PostInvocation")]
    PostInvocation,
    #[value(name = "Stop")]
    Stop,
}

impl Event {
    /// The event of one invocation: `--event`, else the payload's
    /// `hookEventName` (older Antigravity releases do not send it), else
    /// `PreToolUse`, the only event where a wrong answer can deny a call.
    fn of(flag: Option<Event>, payload: Option<&Value>) -> Event {
        flag.or_else(|| {
            let name = payload?.get("hookEventName")?.as_str()?;
            Event::from_str(name, false).ok()
        })
        .unwrap_or(Event::PreToolUse)
    }

    /// The Claude Code event name, or `None` for an event it does not have.
    fn claude_name(self) -> Option<&'static str> {
        match self {
            Event::SessionStart => Some("SessionStart"),
            Event::PreToolUse => Some("PreToolUse"),
            Event::PostToolUse => Some("PostToolUse"),
            Event::Stop => Some("Stop"),
            Event::PreInvocation | Event::PostInvocation => None,
        }
    }

    /// The answer that changes nothing.
    fn neutral(self) -> Value {
        match self {
            Event::PreToolUse => json!({ "decision": "allow" }),
            _ => json!({}),
        }
    }
}

/// What the child hook process did.
struct ChildAnswer {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// The answer to print, and what to say on stderr beside it.
#[derive(Debug, PartialEq)]
struct Reply {
    stdout: Value,
    stderr: String,
}

/// Run `members` against the Antigravity payload on stdin. Never returns.
pub(crate) fn run(flag: Option<Event>, members: &[String]) -> ! {
    cadence_hooks_core::guard_interactive_terminal(
        "antigravity",
        Some(cadence_hooks_core::HookEvent::PreToolUse),
        Some(
            r#"{"hookEventName":"PreToolUse","toolCall":{"name":"run_command","args":{"CommandLine":"git status"}}}"#,
        ),
    );
    let raw = read_stdin();
    let payload = serde_json::from_slice::<Value>(&raw).ok();
    let event = Event::of(flag, payload.as_ref());

    // A panic must still print an answer: an empty stdout can deny the call.
    // The flag makes the global panic hook return instead of exiting.
    crate::PANIC_GUARDED.with(|guarded| guarded.set(true));
    let reply = catch_unwind(AssertUnwindSafe(|| {
        // Hydrate process environment on the main thread before any worker or parser
        // threads are spawned (safe under Rust 2024 `std::env::set_var` rules).
        hydrate_process_env(payload.as_ref().and_then(project_dir).as_deref());
        answer(event, members, &raw, payload.as_ref())
    }))
    .unwrap_or_else(|_| Reply {
        stdout: event.neutral(),
        stderr: String::new(),
    });
    crate::PANIC_GUARDED.with(|guarded| guarded.set(false));
    finish(&reply)
}

fn hydrate_process_env(project: Option<&str>) {
    let missing: Vec<&str> = HYDRATED_SETTINGS_ENV_KEYS
        .iter()
        .copied()
        .filter(|key| std::env::var_os(key).is_none())
        .collect();
    for (key, val) in cadence_hooks_core::config::user_settings_env_vars(&missing) {
        if !val.is_empty() && !val.contains('\0') {
            // SAFETY: called once on the main thread before any threads spawn.
            unsafe {
                std::env::set_var(key, val);
            }
        }
    }
    // The harness label on every ledger row (`metrics::common::harness`).
    // SAFETY: called once on the main thread before any threads spawn.
    unsafe {
        std::env::set_var("AI_AGENT", "antigravity");
    }
    if let Some(project) = project.filter(|p| !p.contains('\0')) {
        // Stand in for the `CLAUDE_PROJECT_DIR` Claude Code sets, without which
        // `session/stop-check` runs nothing.
        // SAFETY: called once on the main thread before any threads spawn.
        unsafe {
            std::env::set_var("CLAUDE_PROJECT_DIR", project);
        }
    }
}

/// Answer a command line clap could not parse. Exits 0 with the neutral
/// answer and `why` on stderr, since a bare error exit can deny every call.
pub(crate) fn run_unparsed(why: String) -> ! {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        eprintln!("{why}");
        std::process::exit(1);
    }
    let payload = serde_json::from_slice::<Value>(&read_stdin()).ok();
    let argv: Vec<String> = std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    finish(&Reply {
        stdout: Event::of(event_flag(&argv), payload.as_ref()).neutral(),
        stderr: why,
    })
}

/// `--event` read by hand from a command line clap refused.
fn event_flag(argv: &[String]) -> Option<Event> {
    let value = argv.iter().enumerate().find_map(|(i, arg)| {
        if arg == "--event" {
            argv.get(i + 1).map(String::as_str)
        } else {
            arg.strip_prefix("--event=")
        }
    })?;
    Event::from_str(value, false).ok()
}

fn read_stdin() -> Vec<u8> {
    let mut raw = Vec::new();
    // A failed read leaves what arrived, which then fails to parse.
    let _ = std::io::stdin().read_to_end(&mut raw);
    raw
}

/// Print the answer, then the notes. The answer goes first and a failed note is
/// ignored, so a closed or full stderr cannot cost the verdict.
fn finish(reply: &Reply) -> ! {
    cadence_hooks_core::outln!("{}", reply.stdout);
    let note = reply.stderr.trim_end();
    if !note.is_empty() {
        let _sigpipe = sigpipe::IgnoreGuard::new();
        let _ = writeln!(std::io::stderr(), "{note}");
    }
    std::process::exit(0);
}

fn answer(event: Event, members: &[String], raw: &[u8], payload: Option<&Value>) -> Reply {
    let neutral = |stderr: String| Reply {
        stdout: event.neutral(),
        stderr,
    };
    let Some(claude_event) = event.claude_name() else {
        return neutral(format!(
            "cadence-hooks: Claude Code has no {event:?} event, so no hook ran."
        ));
    };
    let plan = match dispatch_plan(members) {
        Ok(plan) => plan,
        Err(why) => return neutral(why),
    };
    // A payload that does not parse goes to the hook inside `tool_input`, so
    // the failure is logged and judged where every other one is: malformed JSON
    // allows (except an armed `obsidian/vault-git-guard`), JSON nested too
    // deeply to inspect blocks a security guard. Sent bare it would pass: the
    // parser skips a key it does not know, such as `toolCall`, however deep it
    // goes.
    let translated = payload.map(|p| to_claude(claude_event, p));
    let bytes = match &translated {
        Some((claude, _)) => claude.to_string().into_bytes(),
        None => [&br#"{"tool_input":"#[..], raw, b"}"].concat(),
    };
    let child = run_in_process(&plan, &bytes);
    let mut reply = from_claude(event, &child);
    if let Some((_, Some(note))) = translated {
        reply.stderr = format!("{note}\n{}", reply.stderr);
    }
    reply
}

enum DispatchPlan<'a> {
    Single { namespace: &'a str, hook: &'a str },
    Group(&'a [String]),
}

/// How `members` runs in-process: `Group` for several (or zero), or for one
/// that carries an option (only `group` reads `=<value>`), and `Single` for one
/// bare `<namespace>/<hook>`. `group` refuses hooks such as
/// `guardrails/enforcement-status` that must run on their own, which is why one
/// bare member does not go through it.
fn dispatch_plan(members: &[String]) -> Result<DispatchPlan<'_>, String> {
    let [member] = members else {
        return Ok(DispatchPlan::Group(members));
    };
    if member.contains('=') {
        return Ok(DispatchPlan::Group(members));
    }
    let known = member
        .split_once('/')
        .filter(|(ns, hook)| crate::registry::entry(ns, hook).is_some());
    let Some((namespace, hook)) = known else {
        return Err(format!(
            "cadence-hooks: '{member}' is not a known hook, so it did not run. Name it \
             <namespace>/<hook>; `cadence-hooks list` shows every hook."
        ));
    };
    if crate::registry::is_async_rewake(hook) {
        return Err(format!(
            "cadence-hooks: '{member}' waits in the background and wakes Claude Code, which \
             Antigravity cannot do, so it did not run."
        ));
    }
    Ok(DispatchPlan::Single { namespace, hook })
}

/// Run the hook or group directly in-process without re-execing `cadence-hooks`.
fn run_in_process(plan: &DispatchPlan<'_>, payload: &[u8]) -> ChildAnswer {
    let out = match *plan {
        DispatchPlan::Single { namespace, hook } => {
            crate::dispatch::run_single_in_process(namespace, hook, payload)
        }
        DispatchPlan::Group(specs) => crate::group::run_in_process(specs, payload),
    };
    ChildAnswer {
        code: Some(out.code),
        stdout: out.stdout,
        stderr: out.stderr,
    }
}

// ---------------------------------------------------------------------------
// Antigravity payload -> Claude Code payload
// ---------------------------------------------------------------------------

const PATH_KEYS: &[&str] = &["TargetFile", "AbsolutePath", "FilePath", "Path", "File"];

/// The Claude Code payload for `payload`, and a note when a tool this adapter
/// knows arrived without the argument its guards read, or a command's result
/// is not text.
///
/// `transcriptPath` is left out: Antigravity's transcript is not in Claude
/// Code's format, and a hook that read it would conclude that nothing it
/// looks for ever happened. An absent transcript is a case every hook handles.
fn to_claude(event: &str, payload: &Value) -> (Value, Option<String>) {
    let mut out = Map::new();
    out.insert("hook_event_name".into(), event.into());
    copy(payload, "conversationId", &mut out, "session_id");
    copy(payload, "modelName", &mut out, "model");
    if event == "SessionStart" {
        out.insert("source".into(), "startup".into());
    }
    if event == "Stop" {
        // Only a `true` is passed on. A release that never sets it would
        // otherwise restart `stop-check`'s failure count on every stop, and
        // the agent would be sent back forever.
        if payload.get("continuationActive") == Some(&Value::Bool(true)) {
            out.insert("stop_hook_active".into(), true.into());
        }
        if payload.get("fullyIdle") == Some(&Value::Bool(false)) {
            out.insert("background_tasks".into(), json!([{ "status": "running" }]));
        }
    }

    let mut cwd = session_cwd(payload);
    let mut notes: Vec<String> = Vec::new();
    if let Some(call) = payload.get("toolCall") {
        // Some releases send `args` as a JSON string rather than an object.
        let args = match call.get("args") {
            Some(Value::String(text)) => {
                serde_json::from_str(text).unwrap_or_else(|_| text.as_str().into())
            }
            Some(args) => args.clone(),
            None => json!({}),
        };
        let name = call.get("name").and_then(Value::as_str).unwrap_or("");
        let tool = to_claude_tool(name, &args);
        if tool.name == "Bash" {
            cwd = command_cwd(cwd, args.get("Cwd").and_then(path_text));
            match payload.get("result") {
                Some(Value::String(result)) => {
                    out.insert(
                        "tool_response".into(),
                        json!({ "stdout": result, "stderr": "", "interrupted": false, "isImage": false }),
                    );
                }
                None | Some(Value::Null) => {}
                Some(_) => {
                    notes.push(format!(
                        "cadence-hooks: this {name} call's result is not text, so hooks could \
                         not read the output and any secret in it was not redacted."
                    ));
                }
            }
        }
        if let Some(missing) = tool.missing {
            notes.push(format!(
                "cadence-hooks: this {name} call has no {missing} this adapter can read, so \
                 guards could not judge it. Antigravity may have renamed the argument."
            ));
        }
        out.insert("tool_name".into(), tool.name.into());
        out.insert("tool_input".into(), tool.input);
        // One tool call's hooks must agree on an id, and a retry must get a
        // new one: the call's own id, else its step number.
        if let Some(id) = call.get("id").and_then(Value::as_str) {
            out.insert("tool_use_id".into(), id.into());
        } else if let Some(step) = payload.get("stepIdx").and_then(Value::as_u64) {
            out.insert("tool_use_id".into(), format!("step-{step}").into());
        }
    }
    if let Some(cwd) = cwd {
        out.insert("cwd".into(), cwd.into());
    }
    let note = (!notes.is_empty()).then(|| notes.join("\n"));
    (Value::Object(out), note)
}

fn copy(from: &Value, key: &str, to: &mut Map<String, Value>, new_key: &str) {
    if let Some(text) = from.get(key).and_then(Value::as_str) {
        to.insert(new_key.into(), text.into());
    }
}

fn session_cwd(payload: &Value) -> Option<String> {
    let cwd = payload.get("cwd").and_then(path_text);
    cwd.or_else(|| workspace(payload))
}

/// The project root: the first workspace, else the session's directory.
fn project_dir(payload: &Value) -> Option<String> {
    workspace(payload)
        .or_else(|| session_cwd(payload))
        .filter(|dir| Path::new(dir).is_absolute())
}

fn workspace(payload: &Value) -> Option<String> {
    payload.get("workspacePaths")?.get(0).and_then(path_text)
}

/// A path argument's text, or `None` when it is empty or not a string. Some
/// releases encode a path twice, so it arrives inside quotes.
fn path_text(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    let decoded = text
        .starts_with('"')
        .then(|| serde_json::from_str::<String>(text).ok())
        .flatten();
    Some(decoded.unwrap_or_else(|| text.to_string())).filter(|path| !path.is_empty())
}

/// Where a `run_command` runs: its own `Cwd`, against the session's when it is
/// relative.
fn command_cwd(session: Option<String>, own: Option<String>) -> Option<String> {
    match (session, own) {
        (Some(base), Some(own)) => Some(Path::new(&base).join(own).to_string_lossy().into_owned()),
        (session, own) => own.or(session),
    }
}

struct ClaudeTool {
    name: String,
    input: Value,
    /// What the guards for this tool read, when the call did not carry it.
    missing: Option<&'static str>,
}

/// The Claude Code tool and `tool_input` for an Antigravity call.
///
/// Values keep their JSON type, so an argument of the wrong type reaches the
/// guards as one and is judged there. The file tools have two sets of names:
/// `view_file`/`write_to_file`/`replace_file_content` and, in newer releases,
/// `read_file`/`write_file`/`edit_file`. A tool not listed keeps its name and
/// arguments.
///
/// Arguments that are not an object cannot be renamed, so they are passed as
/// they came: a security guard refuses a `tool_input` of the wrong type.
fn to_claude_tool(name: &str, args: &Value) -> ClaudeTool {
    let mut input = Map::new();
    let (tool, missing) = match name {
        "run_command" => {
            put(args, &["CommandLine"], &mut input, "command");
            (
                "Bash",
                (!input.contains_key("command")).then_some("command"),
            )
        }
        "view_file" | "read_file" => ("Read", put_path(args, &mut input)),
        "write_to_file" | "write_file" => {
            put(args, &["CodeContent", "Content"], &mut input, "content");
            ("Write", put_path(args, &mut input))
        }
        "replace_file_content" | "multi_replace_file_content" | "edit_file" => {
            put_edits(args, &mut input);
            // Always `Edit`: some guards match only `Write|Edit`, and the
            // `edits` list is read whatever the tool is called.
            ("Edit", put_path(args, &mut input))
        }
        "grep_search" => {
            put(args, &["Query"], &mut input, "pattern");
            put(args, &["SearchPath", "Path"], &mut input, "path");
            decode_path(&mut input, "path");
            ("Grep", None)
        }
        other => (other, None),
    };
    // An unmapped tool put nothing in `input`, and neither did a non-object.
    if !args.is_object() || tool == name {
        return ClaudeTool {
            name: tool.to_string(),
            input: args.clone(),
            missing: None,
        };
    }
    ClaudeTool {
        name: tool.to_string(),
        input: Value::Object(input),
        missing,
    }
}

/// Copy the first of `keys` that `args` carries to `new_key`.
fn put(args: &Value, keys: &[&str], input: &mut Map<String, Value>, new_key: &str) {
    let present = |key: &&str| args.get(key).filter(|value| !value.is_null());
    if let Some(value) = keys.iter().find_map(present) {
        input.insert(new_key.into(), value.clone());
    }
}

fn put_path(args: &Value, input: &mut Map<String, Value>) -> Option<&'static str> {
    put(args, PATH_KEYS, input, "file_path");
    decode_path(input, "file_path");
    (!input.contains_key("file_path")).then_some("file path")
}

fn decode_path(input: &mut Map<String, Value>, key: &str) {
    if let Some(value) = input.get_mut(key)
        && let Some(path) = path_text(value)
    {
        *value = path.into();
    }
}

fn put_edits(args: &Value, input: &mut Map<String, Value>) {
    let edit = |from: &Value| {
        let mut one = Map::new();
        put(from, &["TargetContent"], &mut one, "old_string");
        put(from, &["ReplacementContent"], &mut one, "new_string");
        put(from, &["AllowMultiple"], &mut one, "replace_all");
        one
    };
    let chunks = match args.get("ReplacementChunks") {
        // A list sent as JSON text, as `args` itself can be.
        Some(Value::String(text)) => {
            serde_json::from_str(text).unwrap_or_else(|_| text.as_str().into())
        }
        Some(chunks) => chunks.clone(),
        None => Value::Null,
    };
    match chunks {
        Value::Null => input.extend(edit(args)),
        Value::Array(chunks) if chunks.len() == 1 => input.extend(edit(&chunks[0])),
        Value::Array(chunks) => {
            let edits: Vec<Value> = chunks.iter().map(|c| Value::Object(edit(c))).collect();
            input.insert("edits".into(), edits.into());
        }
        Value::Object(_) => input.extend(edit(&chunks)),
        // Not a list of edits: left as it is, for the guards to refuse.
        other => {
            input.insert("edits".into(), other);
        }
    }
}

// ---------------------------------------------------------------------------
// Claude Code answer -> Antigravity answer
// ---------------------------------------------------------------------------

/// The Antigravity answer for what the child printed.
///
/// `PostToolUse` has no field for a message, so a nudge or block there goes to
/// stderr only; the one thing it can do is replace the tool's output.
fn from_claude(event: Event, child: &ChildAnswer) -> Reply {
    let envelope: Value = serde_json::from_str(child.stdout.trim()).unwrap_or(Value::Null);
    let text = |pointer: &str| {
        envelope
            .pointer(pointer)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_string)
    };
    let context = text("/hookSpecificOutput/additionalContext");
    let child_stderr = child.stderr.trim().to_string();
    // The reason a block gives: stderr on exit 2, or the `decision` envelope.
    let block = if child.code == Some(2) {
        Some(child_stderr.clone())
    } else if text("/decision").as_deref() == Some("block") {
        Some(text("/reason").unwrap_or_default())
    } else {
        None
    };
    // What stdout has no field for, so the hook log still shows it.
    let mut aside: Vec<String> = Vec::new();
    aside.extend(text("/systemMessage"));

    let stdout = match event {
        Event::PreToolUse => {
            let permission = text("/hookSpecificOutput/permissionDecision");
            let reason = text("/hookSpecificOutput/permissionDecisionReason");
            let (decision, reason) = match (block, permission.as_deref()) {
                (Some(block), _) => ("deny", Some(block)),
                (None, Some("deny")) => ("deny", reason),
                // `ask` is skipped when the user once chose "always allow";
                // a guard's ask is about this one command.
                (None, Some("ask")) => (
                    "force_ask",
                    match (reason, context.clone()) {
                        (Some(reason), Some(context)) => Some(format!("{reason}\n\n{context}")),
                        (reason, context) => reason.or(context),
                    },
                ),
                _ => ("allow", context.clone()),
            };
            let mut answer = json!({ "decision": decision });
            if let Some(reason) = reason.filter(|reason| !reason.is_empty()) {
                answer["reason"] = reason.into();
            }
            answer
        }
        Event::PostToolUse => {
            aside.extend(block);
            aside.extend(context);
            match rewritten_output(&envelope) {
                Some(output) => json!({ "overwriteResult": output }),
                None => event.neutral(),
            }
        }
        Event::SessionStart => match block.or(context).filter(|text| !text.is_empty()) {
            Some(message) => {
                json!({ "injectSteps": [{ "systemMessage": { "systemMessage": message } }] })
            }
            None => event.neutral(),
        },
        Event::Stop => match block {
            Some(reason) => json!({ "decision": "continue", "reason": reason }),
            None => {
                aside.extend(context);
                event.neutral()
            }
        },
        Event::PreInvocation | Event::PostInvocation => event.neutral(),
    };
    if !child_stderr.is_empty() && !aside.contains(&child_stderr) {
        aside.push(child_stderr);
    }
    Reply {
        stdout,
        stderr: aside.join("\n"),
    }
}

/// The text of a rewritten command output. Antigravity's result is one string,
/// so the masked stdout and stderr are joined.
fn rewritten_output(envelope: &Value) -> Option<String> {
    let output = envelope.pointer("/hookSpecificOutput/updatedToolOutput")?;
    if let Some(text) = output.as_str() {
        return Some(text.to_string());
    }
    let part = |key: &str| output.get(key).and_then(Value::as_str).unwrap_or("");
    Some(format!("{}{}", part("stdout"), part("stderr")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(name: &str, args: Value) -> Value {
        to_claude(
            "PreToolUse",
            &json!({ "toolCall": { "name": name, "args": args } }),
        )
        .0
    }

    fn child(code: i32, stdout: &str, stderr: &str) -> ChildAnswer {
        ChildAnswer {
            code: Some(code),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    #[test]
    fn run_command_becomes_bash() {
        let (out, note) = to_claude(
            "PreToolUse",
            &json!({
                "conversationId": "c-1", "cwd": "/repo", "stepIdx": 4,
                "transcriptPath": "/t.jsonl",
                "toolCall": { "name": "run_command", "args": { "CommandLine": "ls", "Cwd": "sub" } }
            }),
        );
        assert_eq!(note, None);
        assert_eq!(
            out,
            json!({
                "hook_event_name": "PreToolUse", "session_id": "c-1", "tool_use_id": "step-4",
                "cwd": Path::new("/repo").join("sub").to_string_lossy(),
                "tool_name": "Bash", "tool_input": { "command": "ls" }
            })
        );
    }

    #[test]
    fn file_tools_map_under_both_names() {
        for name in ["view_file", "read_file"] {
            let out = tool(name, json!({ "AbsolutePath": "/r/a" }));
            assert_eq!(out["tool_name"], "Read", "{name}");
            assert_eq!(out["tool_input"], json!({ "file_path": "/r/a" }), "{name}");
        }
        for name in ["write_to_file", "write_file"] {
            let out = tool(name, json!({ "TargetFile": "/r/a", "CodeContent": "x" }));
            assert_eq!(out["tool_name"], "Write", "{name}");
            let want = json!({ "file_path": "/r/a", "content": "x" });
            assert_eq!(out["tool_input"], want, "{name}");
        }
        for name in ["replace_file_content", "edit_file"] {
            let out = tool(
                name,
                json!({ "TargetFile": "/r/a", "TargetContent": "x", "ReplacementContent": "y" }),
            );
            assert_eq!(out["tool_name"], "Edit", "{name}");
            let want = json!({ "file_path": "/r/a", "old_string": "x", "new_string": "y" });
            assert_eq!(out["tool_input"], want, "{name}");
        }
    }

    #[test]
    fn several_chunks_become_an_edits_list() {
        let out = tool(
            "multi_replace_file_content",
            json!({ "TargetFile": "/r/a", "ReplacementChunks": [
                { "TargetContent": "a", "ReplacementContent": "b", "AllowMultiple": true },
                { "TargetContent": "c", "ReplacementContent": "d" }
            ]}),
        );
        assert_eq!(out["tool_name"], "Edit");
        assert_eq!(
            out["tool_input"]["edits"],
            json!([
                { "old_string": "a", "new_string": "b", "replace_all": true },
                { "old_string": "c", "new_string": "d" }
            ])
        );
    }

    #[test]
    fn string_args_and_quoted_paths_are_decoded() {
        let args = json!({ "TargetFile": "\"/r/.env\"", "CodeContent": "x" }).to_string();
        let out = tool("write_to_file", args.into());
        assert_eq!(out["tool_input"]["file_path"], "/r/.env");
    }

    #[test]
    fn every_directory_spelling_reaches_the_guards() {
        let cwd = |payload: Value| to_claude("PreToolUse", &payload).0["cwd"].clone();
        for blank in [json!(""), json!(null)] {
            let payload = json!({ "cwd": blank, "workspacePaths": ["/w"] });
            assert_eq!(cwd(payload), "/w");
        }
        let call =
            json!({ "name": "run_command", "args": { "CommandLine": "ls", "Cwd": "\"/q\"" } });
        assert_eq!(cwd(json!({ "toolCall": call })), "/q");
        let grep = tool("grep_search", json!({ "SearchPath": "\"/r/.env\"" }));
        assert_eq!(grep["tool_input"]["path"], "/r/.env");
        let read = tool(
            "view_file",
            json!({ "TargetFile": null, "AbsolutePath": "/r/.env" }),
        );
        assert_eq!(read["tool_input"]["file_path"], "/r/.env");
    }

    #[test]
    fn mistyped_arguments_are_not_dropped() {
        for args in [json!(5), json!(["rm"]), json!("rm -r x")] {
            assert_eq!(tool("run_command", args.clone())["tool_input"], args);
        }
        let chunk = json!({ "TargetContent": "a", "ReplacementContent": "b" });
        for chunks in [json!(json!([chunk]).to_string()), chunk.clone()] {
            let out = tool(
                "edit_file",
                json!({ "TargetFile": "/r/a", "ReplacementChunks": chunks }),
            );
            assert_eq!(out["tool_input"]["new_string"], "b");
        }
        let out = tool(
            "edit_file",
            json!({ "TargetFile": "/r/a", "ReplacementChunks": "x" }),
        );
        assert_eq!(out["tool_input"]["edits"], "x");
    }

    #[test]
    fn a_call_missing_what_guards_read_is_noted() {
        for name in ["run_command", "view_file", "write_file", "edit_file"] {
            let payload = json!({ "toolCall": { "name": name, "args": { "Renamed": "x" } } });
            let note = to_claude("PreToolUse", &payload).1;
            assert!(note.is_some_and(|n| n.contains(name)), "{name}");
        }
        let other = json!({ "toolCall": { "name": "browser_open", "args": { "Url": "x" } } });
        assert_eq!(to_claude("PreToolUse", &other).1, None);
    }

    #[test]
    fn a_result_that_is_not_text_is_noted() {
        let post = |result: Value| {
            let call = json!({ "name": "run_command", "args": { "CommandLine": "env" } });
            to_claude(
                "PostToolUse",
                &json!({ "toolCall": call, "result": result }),
            )
        };
        for result in [json!({ "output": "x" }), json!(["x"]), json!(7)] {
            let (out, note) = post(result.clone());
            assert!(out.get("tool_response").is_none(), "{result}");
            assert!(
                note.is_some_and(|n| n.contains("result is not text")),
                "{result}"
            );
        }
        for result in [json!("x"), json!(""), json!(null)] {
            assert_eq!(post(result.clone()).1, None, "{result}");
        }
    }

    #[test]
    fn a_wrongly_typed_command_keeps_its_type() {
        let out = tool("run_command", json!({ "CommandLine": ["rm", "x"] }));
        assert_eq!(out["tool_input"]["command"], json!(["rm", "x"]));
    }

    #[test]
    fn stop_never_reports_a_restart_it_cannot_trust() {
        let stop = |payload: Value| to_claude("Stop", &payload).0;
        let restart = stop(json!({ "continuationActive": false, "fullyIdle": true }));
        assert!(restart.get("stop_hook_active").is_none());
        assert!(restart.get("background_tasks").is_none());
        let busy = stop(json!({ "continuationActive": true, "fullyIdle": false }));
        assert_eq!(busy["stop_hook_active"], true);
        assert!(!busy["background_tasks"].as_array().unwrap().is_empty());
    }

    #[test]
    fn the_flag_then_the_payload_names_the_event() {
        let payload = json!({ "hookEventName": "Stop" });
        assert_eq!(Event::of(None, Some(&payload)), Event::Stop);
        let flag = Some(Event::SessionStart);
        assert_eq!(Event::of(flag, Some(&payload)), Event::SessionStart);
        assert_eq!(Event::of(None, Some(&json!({}))), Event::PreToolUse);
        assert_eq!(Event::of(None, None), Event::PreToolUse);
    }

    #[test]
    fn pre_tool_use_always_carries_a_decision() {
        let decide = |c: &ChildAnswer| from_claude(Event::PreToolUse, c).stdout;
        assert_eq!(decide(&child(0, "", "")), json!({ "decision": "allow" }));
        assert_eq!(
            decide(&child(1, "", "failed open")),
            json!({ "decision": "allow" })
        );
        let killed = ChildAnswer {
            code: None,
            ..child(0, "", "")
        };
        assert_eq!(decide(&killed), json!({ "decision": "allow" }));
        assert_eq!(
            decide(&child(2, "", "BLOCKED: no\n")),
            json!({ "decision": "deny", "reason": "BLOCKED: no" })
        );
        let nudge = r#"{"hookSpecificOutput":{"additionalContext":"heads up"}}"#;
        assert_eq!(
            decide(&child(0, nudge, "")),
            json!({ "decision": "allow", "reason": "heads up" })
        );
        let ask = r#"{"hookSpecificOutput":{"permissionDecision":"ask","permissionDecisionReason":"sure?","additionalContext":"also"}}"#;
        assert_eq!(
            decide(&child(0, ask, "")),
            json!({ "decision": "force_ask", "reason": "sure?\n\nalso" })
        );
    }

    #[test]
    fn post_tool_use_rewrites_output_and_logs_messages() {
        let rewrite = r#"{"hookSpecificOutput":{"updatedToolOutput":{"stdout":"a [redacted]","stderr":""},"additionalContext":"note"}}"#;
        let reply = from_claude(Event::PostToolUse, &child(0, rewrite, ""));
        assert_eq!(reply.stdout, json!({ "overwriteResult": "a [redacted]" }));
        assert_eq!(reply.stderr, "note");
        let block = from_claude(Event::PostToolUse, &child(2, "", "bad"));
        assert_eq!(block.stdout, json!({}));
        assert_eq!(block.stderr, "bad");
    }

    #[test]
    fn session_start_injects_and_stop_continues() {
        let nudge = r#"{"hookSpecificOutput":{"additionalContext":"hello"}}"#;
        assert_eq!(
            from_claude(Event::SessionStart, &child(0, nudge, "")).stdout,
            json!({ "injectSteps": [{ "systemMessage": { "systemMessage": "hello" } }] })
        );
        assert_eq!(
            from_claude(Event::Stop, &child(2, "", "fix it")).stdout,
            json!({ "decision": "continue", "reason": "fix it" })
        );
        for event in [Event::SessionStart, Event::Stop] {
            assert_eq!(from_claude(event, &child(0, "", "")).stdout, json!({}));
        }
    }

    #[test]
    fn one_member_runs_alone_and_several_run_as_a_group() {
        let to_vec = |m: &[&str]| m.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let single = to_vec(&["guardrails/enforcement-status"]);
        assert!(matches!(
            dispatch_plan(&single),
            Ok(DispatchPlan::Single {
                namespace: "guardrails",
                hook: "enforcement-status"
            })
        ));
        let multi = to_vec(&["cadence/git-safety", "cadence/terminology"]);
        assert!(matches!(dispatch_plan(&multi), Ok(DispatchPlan::Group(s)) if s == multi));
        let opt = to_vec(&["cadence/platform-drift=/b.json"]);
        assert!(matches!(dispatch_plan(&opt), Ok(DispatchPlan::Group(s)) if s == opt));
        for bad in [
            "cadence/nope",
            "metrics/cat",
            "git-safety",
            "cadence/--help",
            "guardrails/verify-pr-autoclose-wait",
        ] {
            let bad_vec = to_vec(&[bad]);
            assert!(dispatch_plan(&bad_vec).is_err(), "{bad}");
        }
    }
}
