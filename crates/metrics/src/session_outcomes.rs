//! What a session produced, counted from its own transcript at `SessionEnd`:
//! pushes, PRs opened and merged, issues filed, and files written. Counts
//! only, never a name, so a `sessions.jsonl` row stays safe on any machine
//! (cameronsjo/cadence-hooks#1736). Commits come from the commits ledger, not
//! from here.
//!
//! Each count is of tool calls that tried the action, not of ones that
//! succeeded: a transcript row records the call before its result. A call is
//! counted once per kind however many times its command spells the action.
//! In Code Mode the inner calls are not in the transcript, so a Code Mode
//! session reads low.

use cadence_hooks_core::push::push_locations;
use cadence_hooks_core::shell::{basename, command_segments, executable_tokens};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

/// A plain pull request URL, as Claude Code's `pr-link` rows record it.
static PR_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^https://[A-Za-z0-9][A-Za-z0-9.-]*/[A-Za-z0-9][\w.-]*/[\w.-]+/pull/[0-9]{1,9}$")
        .expect("static regex")
});

/// The text Claude Code writes in a user row when the operator stops a turn.
const INTERRUPTED: &str = "[Request interrupted by user";

/// Links and interrupts read from the transcript, kept on the sessions row so
/// they outlive transcript cleanup (cameronsjo/cadence-hooks#1738). Unlike
/// [`OutcomeScanner`]'s counts, `prLinks` holds URLs: the ledger is local,
/// and a URL is what lets a report join a session to its PR later.
#[derive(Default)]
pub struct LinkScanner {
    pr_links: BTreeSet<String>,
    interrupts: u64,
}

impl LinkScanner {
    pub fn feed_line(&mut self, line: &str) {
        let link = line.contains(r#""pr-link""#);
        let stop = line.contains(INTERRUPTED);
        if !link && !stop {
            return;
        }
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            return;
        };
        match row.get("type").and_then(Value::as_str) {
            Some("pr-link") => {
                if let Some(url) = row.get("prUrl").and_then(Value::as_str)
                    && PR_URL.is_match(url)
                {
                    self.pr_links.insert(url.to_string());
                }
            }
            Some("user") if stop && interrupted(&row) => self.interrupts += 1,
            _ => {}
        }
    }

    /// `(prLinks, interrupts)` for the sessions row.
    pub fn finish(self) -> (Value, u64) {
        (json!(self.pr_links), self.interrupts)
    }
}

/// Whether a user row is Claude Code's interrupt notice: its content, or one
/// of its text blocks, starts with [`INTERRUPTED`]. A user who types the phrase
/// mid-sentence is not counted.
fn interrupted(row: &Value) -> bool {
    match row.pointer("/message/content") {
        Some(Value::String(text)) => text.starts_with(INTERRUPTED),
        Some(Value::Array(blocks)) => blocks.iter().any(|b| {
            b.get("type").and_then(Value::as_str) == Some("text")
                && b.get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.starts_with(INTERRUPTED))
        }),
        _ => false,
    }
}

/// File-writing tools and the input key that names their file.
const WRITE_TOOLS: [(&str, &str); 4] = [
    ("Write", "file_path"),
    ("Edit", "file_path"),
    ("MultiEdit", "file_path"),
    ("NotebookEdit", "notebook_path"),
];

/// Streams transcript lines and tallies outcome tool calls. Only lines that
/// carry a `tool_use` block are parsed.
#[derive(Default)]
pub struct OutcomeScanner {
    pushes: u64,
    prs_opened: u64,
    prs_merged: u64,
    issues_filed: u64,
    files: HashSet<String>,
    seen_ids: HashSet<String>,
}

#[derive(Default, Clone, Copy)]
struct Kinds {
    push: bool,
    pr_open: bool,
    pr_merge: bool,
    issue: bool,
}

impl OutcomeScanner {
    pub fn feed_line(&mut self, line: &str) {
        if !line.contains(r#""tool_use""#) {
            return;
        }
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            return;
        };
        let Some(blocks) = row.pointer("/message/content").and_then(Value::as_array) else {
            return;
        };
        for block in blocks {
            if block.get("type").and_then(Value::as_str) != Some("tool_use") {
                continue;
            }
            // A resumed transcript can repeat a call; count each id once.
            if let Some(id) = block.get("id").and_then(Value::as_str)
                && !self.seen_ids.insert(id.to_string())
            {
                continue;
            }
            let name = block.get("name").and_then(Value::as_str).unwrap_or("");
            let input = block.get("input").unwrap_or(&Value::Null);
            self.feed_call(name, input);
        }
    }

    fn feed_call(&mut self, name: &str, input: &Value) {
        if let Some((_, key)) = WRITE_TOOLS.iter().find(|(tool, _)| *tool == name) {
            if let Some(path) = input.get(*key).and_then(Value::as_str) {
                self.files.insert(path.to_string());
            }
            return;
        }
        let kinds = if name == "Bash" {
            input
                .get("command")
                .and_then(Value::as_str)
                .map(command_kinds)
                .unwrap_or_default()
        } else {
            mcp_kinds(name)
        };
        self.pushes += u64::from(kinds.push);
        self.prs_opened += u64::from(kinds.pr_open);
        self.prs_merged += u64::from(kinds.pr_merge);
        self.issues_filed += u64::from(kinds.issue);
    }

    pub fn finish(self) -> Value {
        json!({
            "pushes": self.pushes,
            "prsOpened": self.prs_opened,
            "prsMerged": self.prs_merged,
            "issuesFiled": self.issues_filed,
            "filesWritten": self.files.len(),
        })
    }
}

/// The outcome kinds a shell command attempts. `git push` comes from the
/// push reader the guards use; `gh pr create`, `gh pr merge` and
/// `gh issue create` from each executed segment's words.
fn command_kinds(command: &str) -> Kinds {
    let mut kinds = Kinds {
        push: !push_locations(command, ".").is_empty(),
        ..Kinds::default()
    };
    for segment in command_segments(command) {
        let tokens = executable_tokens(&segment);
        match gh_verb(&tokens) {
            Some(("pr", "create")) => kinds.pr_open = true,
            Some(("pr", "merge")) => kinds.pr_merge = true,
            Some(("issue", "create")) => kinds.issue = true,
            _ => {}
        }
    }
    kinds
}

/// `(noun, verb)` of a `gh` command, skipping flags and the value of `-R` /
/// `--repo`, which may come before the noun. A call that asks for help does
/// nothing, so it has none.
fn gh_verb(tokens: &[String]) -> Option<(&str, &str)> {
    let (head, rest) = tokens.split_first()?;
    if basename(head) != "gh" || rest.iter().any(|t| t == "--help" || t == "-h") {
        return None;
    }
    let mut words = Vec::with_capacity(2);
    let mut skip_value = false;
    for token in rest {
        if skip_value {
            skip_value = false;
        } else if token == "-R" || token == "--repo" {
            skip_value = true;
        } else if !token.starts_with('-') {
            words.push(token.as_str());
            if words.len() == 2 {
                return Some((words[0], words[1]));
            }
        }
    }
    None
}

/// GitHub MCP tools that open or merge a PR or file an issue, by the tool's
/// own name after its `mcp__<server>__` prefix.
fn mcp_kinds(name: &str) -> Kinds {
    let Some(rest) = name.strip_prefix("mcp__") else {
        return Kinds::default();
    };
    let tool = rest.rsplit("__").next().unwrap_or(rest);
    Kinds {
        push: false,
        pr_open: tool == "create_pull_request",
        pr_merge: tool == "merge_pull_request",
        issue: tool == "create_issue",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(id: &str, name: &str, input: Value) -> String {
        json!({"type": "assistant", "message": {"role": "assistant",
            "content": [{"type": "tool_use", "id": id, "name": name, "input": input}]}})
        .to_string()
    }

    fn scan(lines: &[String]) -> Value {
        let mut scanner = OutcomeScanner::default();
        for line in lines {
            scanner.feed_line(line);
        }
        scanner.finish()
    }

    fn bash(id: &str, command: &str) -> String {
        call(id, "Bash", json!({"command": command}))
    }

    #[test]
    fn counts_each_kind_once_per_call() {
        let got = scan(&[
            bash(
                "1",
                "git add -A && git commit -m x && git push -u origin feat",
            ),
            bash("2", "git push && git push origin feat"),
            bash("3", "gh pr create -R o/r --title t --body b"),
            bash("4", "gh -R o/r pr merge 7 --merge"),
            bash("5", "gh issue create --title t"),
            bash(
                "6",
                "git status && gh pr list && gh issue view 3 && gh pr create --help",
            ),
            call("7", "mcp__github__create_pull_request", json!({})),
            call("8", "mcp__github__merge_pull_request", json!({})),
            call("9", "mcp__github__create_issue", json!({})),
            call("10", "mcp__github__list_issues", json!({})),
        ]);
        assert_eq!(
            got,
            json!({"pushes": 2, "prsOpened": 2, "prsMerged": 2, "issuesFiled": 2, "filesWritten": 0})
        );
    }

    #[test]
    fn files_written_counts_distinct_paths() {
        let got = scan(&[
            call(
                "1",
                "Write",
                json!({"file_path": "/r/a.rs", "content": "x"}),
            ),
            call("2", "Edit", json!({"file_path": "/r/a.rs"})),
            call("3", "MultiEdit", json!({"file_path": "/r/b.rs"})),
            call("4", "NotebookEdit", json!({"notebook_path": "/r/c.ipynb"})),
            call("5", "Read", json!({"file_path": "/r/d.rs"})),
        ]);
        assert_eq!(got["filesWritten"], json!(3));
    }

    #[test]
    fn a_repeated_call_id_counts_once_and_text_is_not_a_call() {
        let push = bash("1", "git push");
        let talk = json!({"type": "user", "message": {"content": "run \"tool_use\" git push"}})
            .to_string();
        let got = scan(&[
            push.clone(),
            push,
            talk,
            "not json \"tool_use\"".to_string(),
        ]);
        assert_eq!(got["pushes"], json!(1));
    }

    #[test]
    fn links_and_interrupts_are_read_from_their_own_rows() {
        let link =
            |url: &str| json!({"type": "pr-link", "sessionId": "s", "prUrl": url}).to_string();
        let user = |content: Value| {
            json!({"type": "user", "message": {"role": "user", "content": content}}).to_string()
        };
        let lines = [
            link("https://github.com/o/r/pull/7"),
            link("https://github.com/o/r/pull/7"),
            link("https://github.com/o/r/pull/8"),
            link("https://github.com/o/r/issues/9"),
            link("javascript:alert(1)"),
            user(json!("[Request interrupted by user]")),
            user(json!([{"type": "text", "text": "[Request interrupted by user for tool use]"}])),
            user(json!("why did it say [Request interrupted by user] there?")),
            json!({"type": "assistant", "message": {"content": [{"type": "text", "text": "[Request interrupted by user]"}]}})
                .to_string(),
        ];
        let mut scanner = LinkScanner::default();
        for line in &lines {
            scanner.feed_line(line);
        }
        let (links, interrupts) = scanner.finish();
        assert_eq!(
            links,
            json!([
                "https://github.com/o/r/pull/7",
                "https://github.com/o/r/pull/8"
            ])
        );
        assert_eq!(interrupts, 2);
    }

    #[test]
    fn a_push_inside_a_wrapper_counts() {
        let got = scan(&[bash("1", "bash -c 'git push origin feat'")]);
        assert_eq!(got["pushes"], json!(1));
    }
}
