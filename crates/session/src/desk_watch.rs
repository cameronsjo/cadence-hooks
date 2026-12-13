//! `session nudge-desk-watch` — UserPromptSubmit (Linear CAM-2555).
//!
//! `forgectl desk add <name>` (or `desk ask <name>`) queues a desk item for the
//! operator. Unless the session also starts `forgectl desk watch <name>`, it
//! never learns the item finished, and the operator has to say so. This hook
//! reminds the agent, once per item, to start the watch.
//!
//! **When it judges.** The rule is "by the end of the turn that ran the add".
//! The binary has no Stop check, and a PostToolUse check on the add itself
//! fires before a later call in the same turn can start the watch. So the hook
//! runs on the next UserPromptSubmit, when every turn in the transcript has
//! ended, and reads the transcript tail ([`TAIL_BYTES`]): an add or ask with no
//! later watch for the same name is pending. Every pending name it has not
//! already named this session is listed in one nudge, then recorded in
//! `<state>/<sid>.desk-watch` so it is never named again.
//!
//! **What counts as a watch.** Any `forgectl desk watch` Bash call after the
//! add, background or not, whose first operand is that name; a watch with no
//! name operand covers every add before it; `desk add --watch` covers itself.
//! A name this hook cannot read literally (a substitution, a quote it would
//! render, too long) is skipped, so the hook judges only what it read.
//!
//! Advisory only: it never blocks. A session that never ran forgectl reads no
//! state file and says nothing. Every failure allows (ADR-0001), including an
//! unreadable or unwritable state file.

use crate::identity;
use cadence_hooks_core::shell::{
    command_segments, command_word, executable_tokens, skip_transparent_prefixes,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// How much of the transcript's end is read. An add whose row falls outside
/// the tail is not seen, which only misses a nudge.
const TAIL_BYTES: u64 = 512 * 1024;

/// Largest state file read. One line per named item; a session that names
/// more than this many has had its reminders.
const MAX_STATE_BYTES: u64 = 16 * 1024;

/// Longest item name rendered into the nudge.
const MAX_NAME_LEN: usize = 64;

/// What one `forgectl desk` call does, as far as this hook cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeskCall {
    /// `desk add|ask <name>` with no `--watch`.
    Queue(String),
    /// `desk watch <name>`.
    Watch(String),
    /// `desk watch` with no name operand: covers every earlier add.
    WatchAll,
}

/// An item name the hook will track and render: 1 to [`MAX_NAME_LEN`] of
/// `[A-Za-z0-9._:/@+-]`, not starting with `-`. An allowlist, because the name
/// lands in text the agent reads as an instruction.
pub fn renderable_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/@+-".contains(&b))
}

/// Pure: every `forgectl desk add|ask|watch` call in `command`, in order.
pub fn desk_calls(command: &str) -> Vec<DeskCall> {
    if !command.contains("forgectl") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for segment in command_segments(command) {
        let tokens = executable_tokens(&segment);
        let argv = skip_transparent_prefixes(&tokens);
        if argv.first().map(|t| command_word(t)).as_deref() != Some("forgectl") {
            continue;
        }
        // Global flags may sit between `forgectl` and its group.
        let mut rest = argv[1..].iter().skip_while(|t| t.starts_with('-'));
        if rest.next().map(String::as_str) != Some("desk") {
            continue;
        }
        let Some(verb) = rest.next() else { continue };
        let operands: Vec<&String> = rest.collect();
        let name = operands
            .iter()
            .find(|t| !t.starts_with('-'))
            .map(|t| t.as_str());
        match verb.as_str() {
            "add" | "ask" => {
                if operands.iter().any(|t| t.as_str() == "--watch") {
                    continue;
                }
                if let Some(name) = name.filter(|n| renderable_name(n)) {
                    out.push(DeskCall::Queue(name.to_string()));
                }
            }
            "watch" => match name {
                None => out.push(DeskCall::WatchAll),
                Some(name) => out.push(DeskCall::Watch(name.to_string())),
            },
            _ => {}
        }
    }
    out
}

/// Pure: the Bash commands the main thread ran in `tail`, in order. Sidechain
/// rows and unparseable lines are skipped.
pub fn bash_commands(tail: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in tail.lines() {
        if !line.contains("forgectl") || !line.contains("\"tool_use\"") {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if row.get("type").and_then(Value::as_str) != Some("assistant")
            || row.get("isSidechain").and_then(Value::as_bool) == Some(true)
        {
            continue;
        }
        let Some(content) = row.pointer("/message/content").and_then(Value::as_array) else {
            continue;
        };
        for block in content {
            if block.get("type").and_then(Value::as_str) == Some("tool_use")
                && block.get("name").and_then(Value::as_str) == Some("Bash")
                && let Some(command) = block.pointer("/input/command").and_then(Value::as_str)
            {
                out.push(command.to_string());
            }
        }
    }
    out
}

/// Pure: the queued names no later watch covers, in first-queued order.
pub fn pending(commands: &[String]) -> Vec<String> {
    let mut queued: Vec<String> = Vec::new();
    for command in commands {
        for call in desk_calls(command) {
            match call {
                DeskCall::Queue(name) => {
                    if !queued.contains(&name) {
                        queued.push(name);
                    }
                }
                DeskCall::Watch(name) => queued.retain(|n| *n != name),
                DeskCall::WatchAll => queued.clear(),
            }
        }
    }
    queued
}

/// Pure: the names to name now (pending and not yet said), and the nudge text.
pub fn decide(pending: &[String], said: &BTreeSet<String>) -> Option<(Vec<String>, String)> {
    let fresh: Vec<String> = pending
        .iter()
        .filter(|n| !said.contains(*n))
        .cloned()
        .collect();
    let first = fresh.first()?;
    let list = fresh
        .iter()
        .map(|n| format!("`{n}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let text = format!(
        "forgectl desk item(s) {list} were queued with no `forgectl desk watch` started \
         for them. Start one in the background now (for example `forgectl desk watch {first}` \
         with run_in_background), so you learn when the item finishes without the operator \
         having to tell you."
    );
    Some((fresh, text))
}

/// Names already said, one per line. Missing or unreadable reads as none.
fn read_said(path: &Path) -> BTreeSet<String> {
    cadence_hooks_core::paths::read_capped(path, MAX_STATE_BYTES)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// Record `said`. A failed write is ignored: at worst the name is said again.
fn write_said(path: &Path, said: &BTreeSet<String>) {
    let mut text = said.iter().cloned().collect::<Vec<_>>().join("\n");
    text.push('\n');
    if let Some(dir) = path.parent()
        && std::fs::create_dir_all(dir).is_ok()
    {
        let _ = std::fs::write(path, text);
    }
}

/// Pure over its inputs apart from the state file at `marker`.
pub fn run_with(tail: &str, marker: &Path) -> CheckResult {
    let commands = bash_commands(tail);
    if commands.is_empty() {
        return CheckResult::allow();
    }
    let pending = pending(&commands);
    if pending.is_empty() {
        return CheckResult::allow();
    }
    let mut said = read_said(marker);
    let Some((fresh, text)) = decide(&pending, &said) else {
        return CheckResult::allow();
    };
    said.extend(fresh);
    write_said(marker, &said);
    CheckResult::nudge(text)
}

/// Desk-watch reminder on UserPromptSubmit.
pub struct NudgeDeskWatch;

impl Check for NudgeDeskWatch {
    fn name(&self) -> &str {
        "nudge-desk-watch"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let Some(sid) = input
            .session_id()
            .filter(|s| identity::is_safe_session_id(s))
        else {
            return CheckResult::allow();
        };
        let Some(tail) = input.transcript_path().and_then(|p| {
            cadence_hooks_core::transcript::read_tail_bounded(Path::new(p), TAIL_BYTES)
        }) else {
            return CheckResult::allow();
        };
        let marker = cadence_hooks_metrics::common::state_dir().join(format!("{sid}.desk-watch"));
        run_with(&tail, &marker)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::Outcome;
    use serde_json::json;

    fn bash(command: &str) -> String {
        json!({"type": "assistant", "message": {"content": [
            {"type": "text", "text": "running"},
            {"type": "tool_use", "name": "Bash", "input": {"command": command}}
        ]}})
        .to_string()
    }

    fn tail(commands: &[&str]) -> String {
        commands
            .iter()
            .map(|c| bash(c))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn marker() -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state").join("s.desk-watch");
        (tmp, path)
    }

    #[test]
    fn an_add_with_no_watch_nudges_once() {
        let (_tmp, path) = marker();
        let t = tail(&["forgectl desk add build-x --title 'Build x'"]);
        let first = run_with(&t, &path);
        assert_eq!(first.outcome, Outcome::Nudge);
        let msg = first.message.unwrap();
        assert!(msg.contains("`build-x`"), "{msg}");
        assert!(msg.contains("forgectl desk watch build-x"), "{msg}");
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
    }

    #[test]
    fn an_ask_with_no_watch_nudges() {
        let (_tmp, path) = marker();
        let t = tail(&["cd /x && forgectl desk ask approve-y"]);
        assert_eq!(run_with(&t, &path).outcome, Outcome::Nudge);
    }

    #[test]
    fn an_add_then_a_watch_for_that_name_is_silent() {
        let (_tmp, path) = marker();
        let t = tail(&[
            "forgectl desk add build-x",
            "echo between",
            "forgectl desk watch build-x",
        ]);
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
        assert!(!path.exists(), "a silent run writes no state");

        let same_call = tail(&["forgectl desk add build-x && forgectl desk watch build-x &"]);
        assert_eq!(run_with(&same_call, &path).outcome, Outcome::Allow);
    }

    #[test]
    fn a_watch_for_a_different_name_still_nudges() {
        let (_tmp, path) = marker();
        let t = tail(&["forgectl desk add build-x", "forgectl desk watch build-y"]);
        let result = run_with(&t, &path);
        assert_eq!(result.outcome, Outcome::Nudge);
        assert!(result.message.unwrap().contains("`build-x`"));
    }

    #[test]
    fn a_watch_before_the_add_does_not_cover_it() {
        let (_tmp, path) = marker();
        let t = tail(&["forgectl desk watch build-x", "forgectl desk add build-x"]);
        assert_eq!(run_with(&t, &path).outcome, Outcome::Nudge);
    }

    #[test]
    fn a_session_with_no_forgectl_is_silent() {
        let (_tmp, path) = marker();
        let t = tail(&["git status", "cargo test"]);
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
        assert_eq!(run_with("", &path).outcome, Outcome::Allow);
        assert!(!path.exists());
    }

    #[test]
    fn unreadable_state_does_not_block() {
        // The marker path is a directory: it cannot be read as a file or
        // written over. The hook still nudges (it cannot tell it already did)
        // and never blocks.
        let (_tmp, path) = marker();
        std::fs::create_dir_all(&path).unwrap();
        let t = tail(&["forgectl desk add build-x"]);
        let result = run_with(&t, &path);
        assert_ne!(result.outcome, Outcome::Block);
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    #[test]
    fn desk_calls_reads_the_shapes() {
        assert_eq!(
            desk_calls("/usr/local/bin/forgectl --json desk add a.b"),
            vec![DeskCall::Queue("a.b".into())]
        );
        assert_eq!(desk_calls("forgectl desk watch"), vec![DeskCall::WatchAll]);
        assert_eq!(desk_calls("forgectl desk add --watch a"), vec![]);
        assert_eq!(desk_calls("forgectl desk add \"$NAME\""), vec![]);
        assert_eq!(desk_calls("forgectl desk list"), vec![]);
        assert_eq!(desk_calls("forgectl env keys --file .env"), vec![]);
        assert_eq!(desk_calls("echo forgectl desk add a"), vec![]);
    }

    #[test]
    fn a_nameless_watch_covers_earlier_adds() {
        let (_tmp, path) = marker();
        let t = tail(&["forgectl desk add a", "forgectl desk watch"]);
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
    }

    #[test]
    fn sidechain_rows_are_skipped() {
        let row = json!({"type": "assistant", "isSidechain": true, "message": {"content": [
            {"type": "tool_use", "name": "Bash", "input": {"command": "forgectl desk add a"}}
        ]}})
        .to_string();
        assert!(bash_commands(&row).is_empty());
    }

    #[test]
    fn names_with_unsafe_bytes_are_not_rendered() {
        assert!(renderable_name("build-x_1.2"));
        assert!(!renderable_name("a b"));
        assert!(!renderable_name("a`b"));
        assert!(!renderable_name("-x"));
        assert!(!renderable_name(&"a".repeat(65)));
    }
}
