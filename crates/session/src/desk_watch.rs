//! `session nudge-desk-watch` — UserPromptSubmit (Linear CAM-2555).
//!
//! `forgectl desk add FILE` queues a script for the operator, and `forgectl
//! desk ask --title TEXT` queues a question. Unless the session also starts a
//! `forgectl desk watch` for that item, it never learns the item finished, and
//! the operator has to say so. This hook reminds the agent, once per item, to
//! start the watch.
//!
//! **forgectl's shapes.** `desk add FILE` names the item `NN-<basename stem>`
//! and prints it (`name=` line, or `"name"` under `--json`); the item is
//! followed with `desk watch NAME`. `desk ask` takes no name operand: forgectl
//! generates an `ask-…` id, followed with `desk watch --responses ID`, and an
//! ask made with `--notify` reports back on its own (forgectl accepts only
//! `self` or the session's `$HC_TERMINAL_ID` there and refuses anything else). The values of
//! forgectl's value-taking flags ([`VALUE_FLAGS`]) are never read as operands.
//!
//! **When it judges.** The rule is "by the end of the turn that ran the add".
//! The binary has no Stop check, and a PostToolUse check on the add itself
//! fires before a later call in the same turn can start the watch. So the hook
//! runs on the next UserPromptSubmit, when every turn in the transcript has
//! ended, and reads the transcript tail ([`TAIL_BYTES`]).
//!
//! **What it reads.** Main-thread Bash `tool_use` rows and their `tool_result`
//! rows only; a watch or add made through any other tool is not seen (a missed
//! add is silent; a watch outside Bash after a Bash add reads as missing). A
//! script item's name comes from the add's printed output; when the output is
//! not readable, a later `desk watch` whose name is the stem or ends in
//! `-<stem>` covers it. An add whose result is an error and printed no name
//! queued nothing and is not tracked. An ask whose id cannot be read is not
//! tracked. A `desk watch` whose name is a shell expansion (`"$name"`, as
//! in forgectl's own capture-and-watch pattern) covers every script before
//! it, while a literal that is no item name (`./fix.sh`) covers nothing, and `desk watch --responses` with no id, or one it cannot
//! read, covers every ask before it (ADR-0046 rule 3). A `desk watch` with no
//! name and no `--responses` is forgectl's usage error and covers nothing.
//!
//! Every item still pending is named once per session, then recorded in
//! `<state>/<sid>.desk-watch`. Advisory only: it never blocks. A session that
//! never ran forgectl reads no state file and says nothing. Every failure
//! allows (ADR-0001), including an unreadable or unwritable state file.

use crate::identity;
use cadence_hooks_core::shell::{
    command_segments, command_word, executable_tokens, skip_transparent_prefixes,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

/// How much of the transcript's end is read. An add whose row falls outside
/// the tail is not seen, which only misses a nudge.
const TAIL_BYTES: u64 = 512 * 1024;

/// Largest state file read. One line per named item; a session that names
/// more than this many has had its reminders.
const MAX_STATE_BYTES: u64 = 16 * 1024;

/// Longest item name rendered into the nudge.
const MAX_NAME_LEN: usize = 64;

/// forgectl desk flags that take a value as the next word. Their values are
/// never read as an item name, file or id.
pub const VALUE_FLAGS: &[&str] = &[
    "--deadline",
    "--skip",
    "--dir",
    "--since",
    "--what",
    "--why",
    "--name",
    "--after",
    "--title",
    "--bucket",
    "--link",
    "--from",
    "--allow",
    "--notify",
    "--steps-file",
];

/// What one `forgectl desk` call does, as far as this hook cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeskCall {
    /// `desk add FILE`: the stem forgectl names the item after (`--name`'s
    /// value when given, else FILE's basename without its extension).
    Add { stem: String },
    /// `desk ask …`; `notify_self` when it carries `--notify` (forgectl takes
    /// only `self` or `$HC_TERMINAL_ID`, both of which report back).
    Ask { notify_self: bool },
    /// `desk watch NAME`.
    Watch(String),
    /// `desk watch --responses [ID]`; `None` for no id or one this hook
    /// cannot read literally, which covers every ask before it.
    WatchResponses(Option<String>),
    /// `desk watch` with a name this hook cannot read literally (`"$name"`):
    /// covers every script before it (ADR-0046 rule 3).
    WatchAll,
}

/// An item name, stem or id the hook will track and render: 1 to
/// [`MAX_NAME_LEN`] of `[A-Za-z0-9._:@+-]`, not starting with `-`. An
/// allowlist, because the name lands in text the agent reads as an instruction.
pub fn renderable_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@+-".contains(&b))
}

/// A desk call's operands split into flags (`--flag` → value, `None` for a
/// bare flag) and positional words, with each value flag's value consumed.
struct Operands {
    flags: Vec<(String, Option<String>)>,
    positional: Vec<String>,
}

fn split_operands(words: &[String]) -> Operands {
    let mut flags = Vec::new();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let word = &words[i];
        if let Some((flag, value)) = word.split_once('=').filter(|_| word.starts_with("--")) {
            flags.push((flag.to_string(), Some(value.to_string())));
        } else if word.starts_with('-') {
            if VALUE_FLAGS.contains(&word.as_str()) {
                flags.push((word.clone(), words.get(i + 1).cloned()));
                i += 1;
            } else {
                flags.push((word.clone(), None));
            }
        } else {
            positional.push(word.clone());
        }
        i += 1;
    }
    Operands { flags, positional }
}

impl Operands {
    fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|(f, _)| f == flag)
    }

    fn value(&self, flag: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(f, _)| f == flag)
            .and_then(|(_, v)| v.as_deref())
    }
}

/// A word the shell expands (`"$name"`, a substitution), so this hook cannot
/// read what it names.
fn expands(word: &str) -> bool {
    word.contains(['$', '`'])
}

/// The stem forgectl names a script item after: the basename without its last
/// extension.
fn file_stem(file: &str) -> &str {
    let base = file.rsplit('/').next().unwrap_or(file);
    match base.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem,
        _ => base,
    }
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
        let words: Vec<String> = rest.cloned().collect();
        let ops = split_operands(&words);
        match verb.as_str() {
            "add" => {
                let stem = ops
                    .value("--name")
                    .or_else(|| ops.positional.first().map(String::as_str))
                    .map(file_stem);
                if let Some(stem) = stem.filter(|s| renderable_name(s)) {
                    out.push(DeskCall::Add {
                        stem: stem.to_string(),
                    });
                }
            }
            "ask" => out.push(DeskCall::Ask {
                notify_self: ops.has("--notify"),
            }),
            "watch" => {
                let first = ops.positional.first().cloned();
                if ops.has("--responses") {
                    let id = ops.value("--responses").map(str::to_string).or(first);
                    out.push(DeskCall::WatchResponses(id.filter(|id| !expands(id))));
                } else {
                    match first {
                        Some(name) if expands(&name) => out.push(DeskCall::WatchAll),
                        // A literal that is no item name (`./fix.sh`) is
                        // forgectl's error and covers nothing.
                        Some(name) => out.push(DeskCall::Watch(name)),
                        // No name and no `--responses` is forgectl's usage
                        // error (exit 2): it watches nothing.
                        None => {}
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Pure: the item names a `desk add` printed, in order: each `name=` word,
/// or the `"name"` of a `--json` object.
pub fn printed_names(output: &str) -> Vec<String> {
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(output.trim()) {
        return map
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| renderable_name(n))
            .map(|n| vec![n.to_string()])
            .unwrap_or_default();
    }
    output
        .split_whitespace()
        .filter_map(|w| w.strip_prefix("name="))
        .map(|v| v.trim_matches(|c| c == '"' || c == '\'' || c == ','))
        .filter(|n| renderable_name(n))
        .map(str::to_string)
        .collect()
}

/// Pure: the ask ids (`ask-` plus alphanumerics) a `desk ask` printed, in order.
pub fn printed_ask_ids(output: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = output;
    while let Some(at) = rest.find("ask-") {
        let boundary = rest[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '-');
        let tail = &rest[at + 4..];
        let len = tail
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(tail.len());
        if boundary && len > 0 {
            let id = format!("ask-{}", &tail[..len]);
            if renderable_name(&id) && !out.contains(&id) {
                out.push(id);
            }
        }
        rest = &tail[len..];
    }
    out
}

/// One main-thread Bash call: its command and, when the tail holds it, its
/// output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BashCall {
    pub command: String,
    pub output: Option<String>,
    /// The `tool_result` was an error (a nonzero exit).
    pub failed: bool,
}

fn main_thread_row(line: &str, kind: &str) -> Option<Value> {
    let row = serde_json::from_str::<Value>(line).ok()?;
    (row.get("type").and_then(Value::as_str) == Some(kind)
        && row.get("isSidechain").and_then(Value::as_bool) != Some(true))
    .then_some(row)
}

fn result_text(content: &Value) -> Option<String> {
    match content {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => Some(
            parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        _ => None,
    }
}

/// Pure: the forgectl Bash calls the main thread ran in `tail`, in order, each
/// joined to its `tool_result` by tool_use id. Sidechain rows and unparseable
/// lines are skipped.
pub fn bash_calls(tail: &str) -> Vec<BashCall> {
    let mut calls: Vec<(String, BashCall)> = Vec::new();
    for line in tail.lines() {
        if !line.contains("forgectl") || !line.contains("\"tool_use\"") {
            continue;
        }
        let Some(row) = main_thread_row(line, "assistant") else {
            continue;
        };
        let Some(content) = row.pointer("/message/content").and_then(Value::as_array) else {
            continue;
        };
        for block in content {
            if block.get("type").and_then(Value::as_str) == Some("tool_use")
                && block.get("name").and_then(Value::as_str) == Some("Bash")
                && let Some(command) = block.pointer("/input/command").and_then(Value::as_str)
                && command.contains("forgectl")
            {
                let id = block
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                calls.push((
                    id,
                    BashCall {
                        command: command.to_string(),
                        output: None,
                        failed: false,
                    },
                ));
            }
        }
    }
    if calls.is_empty() {
        return Vec::new();
    }
    let wanted: HashMap<String, usize> = calls
        .iter()
        .enumerate()
        .filter(|(_, (id, _))| !id.is_empty())
        .map(|(i, (id, _))| (id.clone(), i))
        .collect();
    for line in tail.lines() {
        if !line.contains("\"tool_result\"") {
            continue;
        }
        let Some(row) = main_thread_row(line, "user") else {
            continue;
        };
        let Some(content) = row.pointer("/message/content").and_then(Value::as_array) else {
            continue;
        };
        for block in content {
            if block.get("type").and_then(Value::as_str) != Some("tool_result") {
                continue;
            }
            let Some(&i) = block
                .get("tool_use_id")
                .and_then(Value::as_str)
                .and_then(|id| wanted.get(id))
            else {
                continue;
            };
            calls[i].1.output = block.get("content").and_then(result_text);
            calls[i].1.failed = block.get("is_error").and_then(Value::as_bool) == Some(true);
        }
    }
    calls.into_iter().map(|(_, call)| call).collect()
}

/// A queued item no watch has covered yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// A script; `name` is the printed `NN-…` name when the output was read.
    Script { name: Option<String>, stem: String },
    /// A question, by its printed id.
    Ask { id: String },
}

impl Item {
    /// The key recorded in the state file once the item is named.
    fn key(&self) -> String {
        match self {
            Item::Script { name: Some(n), .. } => n.clone(),
            Item::Script { name: None, stem } => format!("stem:{stem}"),
            Item::Ask { id } => id.clone(),
        }
    }

    fn covered_by(&self, call: &DeskCall) -> bool {
        match (self, call) {
            (Item::Script { .. }, DeskCall::WatchAll) => true,
            (Item::Script { name: Some(n), .. }, DeskCall::Watch(w)) => n == w,
            (Item::Script { name: None, stem }, DeskCall::Watch(w)) => {
                w == stem || w.ends_with(&format!("-{stem}"))
            }
            (Item::Ask { .. }, DeskCall::WatchResponses(None)) => true,
            (Item::Ask { id }, DeskCall::WatchResponses(Some(w))) => id == w,
            _ => false,
        }
    }

    fn render(&self) -> String {
        match self {
            Item::Script { name: Some(n), .. } => {
                format!("`{n}` (`forgectl desk watch {n}`)")
            }
            Item::Script { name: None, stem } => format!(
                "the `{stem}` script (`forgectl desk watch <NN>-{stem}`, with the name `desk add` printed)"
            ),
            Item::Ask { id } => format!("`{id}` (`forgectl desk watch --responses {id}`)"),
        }
    }
}

/// Pure: the queued items no later watch covers, in queue order.
pub fn pending(calls: &[BashCall]) -> Vec<Item> {
    let mut queued: Vec<Item> = Vec::new();
    for call in calls {
        let output = call.output.as_deref().unwrap_or_default();
        let mut names = printed_names(output).into_iter();
        let mut ids = printed_ask_ids(output).into_iter();
        for desk in desk_calls(&call.command) {
            let item = match &desk {
                // A failed call that printed no name queued nothing (a usage
                // error, a refused file), so there is nothing to watch.
                DeskCall::Add { stem } => match names.next() {
                    None if call.failed => None,
                    name => Some(Item::Script {
                        name,
                        stem: stem.clone(),
                    }),
                },
                DeskCall::Ask { notify_self } => {
                    let id = ids.next();
                    id.filter(|_| !notify_self).map(|id| Item::Ask { id })
                }
                watch => {
                    queued.retain(|item| !item.covered_by(watch));
                    None
                }
            };
            if let Some(item) = item
                && !queued.contains(&item)
            {
                queued.push(item);
            }
        }
    }
    queued
}

/// Pure: the items to name now (pending and not yet said), and the nudge text.
pub fn decide(pending: &[Item], said: &BTreeSet<String>) -> Option<(Vec<String>, String)> {
    let fresh: Vec<&Item> = pending
        .iter()
        .filter(|i| !said.contains(&i.key()))
        .collect();
    if fresh.is_empty() {
        return None;
    }
    let list = fresh
        .iter()
        .map(|i| i.render())
        .collect::<Vec<_>>()
        .join("; ");
    let text = format!(
        "forgectl desk item(s) were queued with no `forgectl desk watch` started for them: \
         {list}. Start each watch in the background (run_in_background), so you learn when \
         the item finishes without the operator having to tell you."
    );
    Some((fresh.iter().map(|i| i.key()).collect(), text))
}

/// Keys already said, one per line. Missing or unreadable reads as none.
fn read_said(path: &Path) -> BTreeSet<String> {
    cadence_hooks_core::paths::read_capped(path, MAX_STATE_BYTES)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// Record `said`. A failed write is ignored: at worst an item is named again.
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
    let calls = bash_calls(tail);
    if calls.is_empty() {
        return CheckResult::allow();
    }
    let pending = pending(&calls);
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

    /// One Bash call as the transcript records it: the assistant's tool_use
    /// row, then (when `output` is given) the user's tool_result row.
    fn call(id: &str, command: &str, output: Option<&str>) -> String {
        let mut rows = vec![
            json!({"type": "assistant", "message": {"content": [
                {"type": "text", "text": "running"},
                {"type": "tool_use", "id": id, "name": "Bash", "input": {"command": command}}
            ]}})
            .to_string(),
        ];
        if let Some(out) = output {
            rows.push(
                json!({"type": "user", "message": {"content": [
                    {"type": "tool_result", "tool_use_id": id,
                     "content": [{"type": "text", "text": out}]}
                ]}})
                .to_string(),
            );
        }
        rows.join("\n")
    }

    /// `forgectl desk add ./fix.sh …` stdout, verbatim from forgectl 03441d9
    /// (the number changed to 17).
    const ADD_FIX: &str = "name=17-fix\nkind=script\nsha256=ef3c0bb8493112da6a3c9f5162295f649d5c29e9e8fe7e9c80c4a9edb731e058\nduplicate=false\n";
    /// `forgectl desk ask --title …` stdout, verbatim from forgectl 03441d9
    /// (the id changed to ask-1a2b3c4d).
    const ASK_OUT: &str = "id=ask-1a2b3c4d\nbucket=now\nwatch=forgectl desk watch --responses ask-1a2b3c4d --deadline 540\n";

    fn marker() -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state").join("s.desk-watch");
        (tmp, path)
    }

    fn add_fix() -> String {
        call(
            "t1",
            "forgectl desk add ./fix.sh --what 'Fix x' --why 'needs sudo'",
            Some(ADD_FIX),
        )
    }

    #[test]
    fn an_add_with_no_watch_nudges_once() {
        let (_tmp, path) = marker();
        let t = add_fix();
        let first = run_with(&t, &path);
        assert_eq!(first.outcome, Outcome::Nudge);
        let msg = first.message.unwrap();
        assert!(msg.contains("`forgectl desk watch 17-fix`"), "{msg}");
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
    }

    #[test]
    fn an_add_then_a_watch_of_the_printed_name_is_silent() {
        let (_tmp, path) = marker();
        let t = [
            add_fix(),
            call("t2", "echo between", Some("between")),
            call("t3", "forgectl desk watch --deadline 540 17-fix", None),
        ]
        .join("\n");
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
        assert!(!path.exists(), "a silent run writes no state");
    }

    #[test]
    fn an_add_and_watch_in_one_call_is_silent() {
        let (_tmp, path) = marker();
        let t = call(
            "t1",
            "forgectl desk add ./fix.sh --what a --why b && forgectl desk watch 17-fix &",
            Some(ADD_FIX),
        );
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
    }

    #[test]
    fn a_watch_of_the_file_path_does_not_cover_the_item() {
        // forgectl refuses `desk watch ./fix.sh` (exit 2): not an item name.
        let (_tmp, path) = marker();
        let t = [add_fix(), call("t2", "forgectl desk watch ./fix.sh", None)].join("\n");
        assert_eq!(run_with(&t, &path).outcome, Outcome::Nudge);
    }

    #[test]
    fn a_watch_for_a_different_name_still_nudges() {
        let (_tmp, path) = marker();
        let t = [add_fix(), call("t2", "forgectl desk watch 18-other", None)].join("\n");
        let result = run_with(&t, &path);
        assert_eq!(result.outcome, Outcome::Nudge);
        assert!(result.message.unwrap().contains("`17-fix`"));
    }

    #[test]
    fn an_unread_add_output_matches_a_watch_by_stem() {
        let (_tmp, path) = marker();
        let add = call("t1", "forgectl desk add scripts/fix.sh", None);
        let covered = [add.clone(), call("t2", "forgectl desk watch 17-fix", None)].join("\n");
        assert_eq!(run_with(&covered, &path).outcome, Outcome::Allow);
        let result = run_with(&add, &path);
        assert_eq!(result.outcome, Outcome::Nudge);
        assert!(result.message.unwrap().contains("<NN>-fix"));
    }

    #[test]
    fn a_watch_before_the_add_does_not_cover_it() {
        let (_tmp, path) = marker();
        let t = [call("t0", "forgectl desk watch 17-fix", None), add_fix()].join("\n");
        assert_eq!(run_with(&t, &path).outcome, Outcome::Nudge);
    }

    #[test]
    fn an_ask_with_no_watch_nudges_by_its_id() {
        let (_tmp, path) = marker();
        let t = call(
            "t1",
            "forgectl desk ask --title 'Approve deploy?' --bucket now",
            Some(ASK_OUT),
        );
        let result = run_with(&t, &path);
        assert_eq!(result.outcome, Outcome::Nudge);
        let msg = result.message.unwrap();
        assert!(
            msg.contains("`forgectl desk watch --responses ask-1a2b3c4d`"),
            "{msg}"
        );
        assert!(!msg.contains("Approve"), "{msg}");
    }

    #[test]
    fn an_ask_then_a_responses_watch_is_silent() {
        let (_tmp, path) = marker();
        let ask = call("t1", "forgectl desk ask --title 'Go?'", Some(ASK_OUT));
        let by_id = [
            ask.clone(),
            call("t2", "forgectl desk watch --responses ask-1a2b3c4d", None),
        ]
        .join("\n");
        assert_eq!(run_with(&by_id, &path).outcome, Outcome::Allow);
        let self_notify = call(
            "t1",
            "forgectl desk ask --title 'Go?' --notify self",
            Some(ASK_OUT),
        );
        assert_eq!(run_with(&self_notify, &path).outcome, Outcome::Allow);
        let terminal_notify = call(
            "t1",
            "forgectl desk ask --title 'Go?' --notify \"$HC_TERMINAL_ID\"",
            Some(ASK_OUT),
        );
        assert_eq!(run_with(&terminal_notify, &path).outcome, Outcome::Allow);
    }

    #[test]
    fn an_unread_named_add_matches_a_watch_by_the_name_stem() {
        let (_tmp, path) = marker();
        let t = [
            call("t1", "forgectl desk add - --name deploy.sh", None),
            call("t2", "forgectl desk watch 17-deploy", None),
        ]
        .join("\n");
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
    }

    #[test]
    fn a_responses_watch_does_not_cover_a_script() {
        let (_tmp, path) = marker();
        let t = [
            add_fix(),
            call("t2", "forgectl desk watch --responses", None),
        ]
        .join("\n");
        assert_eq!(run_with(&t, &path).outcome, Outcome::Nudge);
    }

    #[test]
    fn a_session_with_no_forgectl_is_silent() {
        let (_tmp, path) = marker();
        let t = [
            call("t1", "git status", Some("clean")),
            call("t2", "cargo test", None),
        ]
        .join("\n");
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
        let result = run_with(&add_fix(), &path);
        assert_ne!(result.outcome, Outcome::Block);
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    #[test]
    fn desk_calls_reads_forgectl_shapes() {
        assert_eq!(
            desk_calls("/usr/local/bin/forgectl desk add --what a --why b ./x/fix.sh"),
            vec![DeskCall::Add { stem: "fix".into() }]
        );
        assert_eq!(
            desk_calls("forgectl desk add ./fix.sh --name rebuild"),
            vec![DeskCall::Add {
                stem: "rebuild".into()
            }]
        );
        // forgectl strips the extension from `--name` too: `NN-deploy`.
        assert_eq!(
            desk_calls("forgectl desk add - --name deploy.sh"),
            vec![DeskCall::Add {
                stem: "deploy".into()
            }]
        );
        assert_eq!(
            desk_calls("forgectl desk watch --deadline 540 --skip 2 17-fix"),
            vec![DeskCall::Watch("17-fix".into())]
        );
        // No name and no `--responses`: forgectl's usage error, no watch.
        assert_eq!(desk_calls("forgectl desk watch --since=3 --dir /d"), vec![]);
        assert_eq!(
            desk_calls("forgectl desk watch \"$name\""),
            vec![DeskCall::WatchAll]
        );
        assert_eq!(
            desk_calls("forgectl desk watch --responses ask-1"),
            vec![DeskCall::WatchResponses(Some("ask-1".into()))]
        );
        assert_eq!(
            desk_calls("forgectl desk ask --title now --notify self"),
            vec![DeskCall::Ask { notify_self: true }]
        );
        assert_eq!(
            desk_calls("forgectl desk ask --title now --notify \"$HC_TERMINAL_ID\""),
            vec![DeskCall::Ask { notify_self: true }]
        );
        assert_eq!(
            desk_calls("forgectl desk ask --title now"),
            vec![DeskCall::Ask { notify_self: false }]
        );
        assert_eq!(desk_calls("forgectl desk add \"$FILE\""), vec![]);
        assert_eq!(desk_calls("forgectl desk list"), vec![]);
        assert_eq!(desk_calls("forgectl env keys --file .env"), vec![]);
        assert_eq!(desk_calls("echo forgectl desk add a.sh"), vec![]);
    }

    #[test]
    fn printed_output_is_read() {
        assert_eq!(printed_names(ADD_FIX), vec!["17-fix".to_string()]);
        assert_eq!(
            printed_names(r#"{"name":"17-fix","bucket":"now"}"#),
            vec!["17-fix".to_string()]
        );
        assert!(printed_names("name=a`b").is_empty());
        assert_eq!(printed_ask_ids(ASK_OUT), vec!["ask-1a2b3c4d".to_string()]);
        assert_eq!(
            printed_ask_ids(r#"{"id":"ask-9f"}"#),
            vec!["ask-9f".to_string()]
        );
        assert!(printed_ask_ids("task-12 mask-x").is_empty());
    }

    #[test]
    fn a_bare_watch_covers_nothing() {
        // `desk watch` with no name and no `--responses` is forgectl's usage
        // error (exit 2): it follows no item.
        let (_tmp, path) = marker();
        let t = [add_fix(), call("t2", "forgectl desk watch", None)].join("\n");
        assert_eq!(run_with(&t, &path).outcome, Outcome::Nudge);
    }

    #[test]
    fn an_unreadable_watch_operand_covers_earlier_items_of_its_kind() {
        let (_tmp, path) = marker();
        let t = [
            add_fix(),
            call("t2", "forgectl desk watch \"$name\" --deadline 540", None),
        ]
        .join("\n");
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
        let ask = call("t3", "forgectl desk ask --title t", Some(ASK_OUT));
        let t = [
            ask,
            call("t4", "forgectl desk watch --responses \"$id\"", None),
        ]
        .join("\n");
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
    }

    #[test]
    fn a_captured_name_watched_in_the_same_call_is_silent() {
        // forgectl's own pattern: capture `name=` and watch it.
        let (_tmp, path) = marker();
        let t = call(
            "t1",
            "name=$(forgectl desk add ./fix.sh --what a --why b | sed -n 's/^name=//p') && forgectl desk watch \"$name\" --deadline 540",
            Some(""),
        );
        assert_eq!(run_with(&t, &path).outcome, Outcome::Allow);
    }

    #[test]
    fn a_failed_add_that_printed_no_name_is_not_tracked() {
        // `desk add` without `--what` exits 2 and queues nothing.
        let (_tmp, path) = marker();
        let rows = [
            json!({"type": "assistant", "message": {"content": [
                {"type": "tool_use", "id": "t1", "name": "Bash",
                 "input": {"command": "forgectl desk add ./fix.sh --why y"}}
            ]}}),
            json!({"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": "t1", "is_error": true,
                 "content": "Exit code 2\n\n   ERROR\n\n  Desk add: --what is required unless the file has a '# WHAT:' line (one line: what the script does)."}
            ]}}),
        ]
        .map(|r| r.to_string())
        .join("\n");
        assert_eq!(run_with(&rows, &path).outcome, Outcome::Allow);
    }

    #[test]
    fn sidechain_rows_are_skipped() {
        let row = json!({"type": "assistant", "isSidechain": true, "message": {"content": [
            {"type": "tool_use", "id": "x", "name": "Bash",
             "input": {"command": "forgectl desk add a.sh"}}
        ]}})
        .to_string();
        assert!(bash_calls(&row).is_empty());
    }

    #[test]
    fn names_with_unsafe_bytes_are_not_rendered() {
        assert!(renderable_name("17-fix_1.2"));
        assert!(!renderable_name("a b"));
        assert!(!renderable_name("a`b"));
        assert!(!renderable_name("a/b"));
        assert!(!renderable_name("-x"));
        assert!(!renderable_name(&"a".repeat(65)));
    }
}
