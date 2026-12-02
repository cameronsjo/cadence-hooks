//! `session nudge-context` — UserPromptSubmit (cameronsjo/cadence-hooks#1739).
//!
//! `log-session` grades a session's context size and grind only at
//! `SessionEnd`, after the spend. This hook reads the transcript tail when the
//! operator sends a prompt, which is when they can still act, and says once:
//!
//! - **Context:** the last main-thread turn carried at least
//!   `CADENCE_CONTEXT_NUDGE_TOKENS` (default 450,000) tokens of context.
//! - **Grind:** the previous prompt ran at least `CADENCE_GRIND_NUDGE_TURNS`
//!   (default 30, the grading's grind threshold) assistant turns.
//!
//! Each fires at most once per session, recorded in `<state>/<sid>.context-nudge`.
//! Advisory only: it never blocks. `CADENCE_NO_CONTEXT_NUDGE` (any non-empty
//! value) turns it off with no file read. Every failure allows (ADR-0001).

use crate::identity;
use cadence_hooks_core::{Check, CheckResult, HookInput};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

/// Turns the hook off when non-empty.
pub const OFF_VAR: &str = "CADENCE_NO_CONTEXT_NUDGE";
/// Context threshold override, in tokens.
pub const TOKENS_VAR: &str = "CADENCE_CONTEXT_NUDGE_TOKENS";
/// Grind threshold override, in assistant turns per prompt.
pub const TURNS_VAR: &str = "CADENCE_GRIND_NUDGE_TURNS";
pub const DEFAULT_TOKENS: u64 = 450_000;
pub const DEFAULT_TURNS: u64 = 30;

/// How much of the transcript's end is read. The last turn's usage sits in
/// its final lines; a long turn's earlier lines may fall outside, which only
/// undercounts its turns.
const TAIL_BYTES: u64 = 512 * 1024;

/// What the tail says about the session right now.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Live {
    /// Context on the last main-thread assistant turn.
    pub context: Option<u64>,
    /// Distinct assistant messages since the last prompt in the tail.
    pub turns_since_prompt: u64,
}

/// Pure: read the tail's last context size and the last prompt's turn count.
/// Sidechain rows are skipped. A prompt is a user row with string content
/// that is not `isMeta`, the same rule grading uses.
pub fn read_live(tail: &str) -> Live {
    let mut live = Live::default();
    let mut ids: HashSet<String> = HashSet::new();
    for line in tail.lines() {
        if !(line.contains("\"assistant\"") || line.contains("\"user\"")) {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if row.get("isSidechain").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        match row.get("type").and_then(Value::as_str) {
            Some("user") => {
                let prompt = row.get("isMeta").and_then(Value::as_bool) != Some(true)
                    && row
                        .pointer("/message/content")
                        .is_some_and(Value::is_string);
                if prompt {
                    ids.clear();
                }
            }
            Some("assistant") => {
                let Some(usage) = row.pointer("/message/usage") else {
                    continue;
                };
                let n = |k: &str| usage.get(k).and_then(Value::as_u64).unwrap_or(0);
                live.context = Some(
                    n("input_tokens")
                        .saturating_add(n("cache_read_input_tokens"))
                        .saturating_add(n("cache_creation_input_tokens")),
                );
                if let Some(id) = row.pointer("/message/id").and_then(Value::as_str) {
                    ids.insert(id.to_string());
                }
            }
            _ => {}
        }
    }
    live.turns_since_prompt = ids.len() as u64;
    live
}

/// Pure: a positive override, else the default.
pub fn threshold_from(value: Option<&str>, default: u64) -> u64 {
    value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

/// Which nudges this session has already had.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Said {
    pub context: bool,
    pub grind: bool,
}

/// Pure: the lines to say now and what will have been said after.
pub fn decide(live: &Live, said: Said, tokens: u64, turns: u64) -> (Vec<String>, Said) {
    let mut out = Vec::new();
    let mut after = said;
    if !said.context
        && let Some(context) = live.context.filter(|&c| c >= tokens)
    {
        out.push(format!(
            "Context is at {}k tokens. Before it auto-compacts, checkpoint now: \
             run /compact at a clean point, or write a handoff and start a fresh session.",
            context / 1000
        ));
        after.context = true;
    }
    if !said.grind && live.turns_since_prompt >= turns {
        out.push(format!(
            "The last prompt ran {} assistant turns (grind threshold {turns}). If that was \
             rework, a short plan or a fresh session is often cheaper than another long turn.",
            live.turns_since_prompt
        ));
        after.grind = true;
    }
    (out, after)
}

fn read_said(path: &Path) -> Said {
    let text = cadence_hooks_core::paths::read_capped(path, 64).unwrap_or_default();
    Said {
        context: text.contains("context"),
        grind: text.contains("grind"),
    }
}

fn write_said(path: &Path, said: Said) {
    let mut words = Vec::new();
    if said.context {
        words.push("context");
    }
    if said.grind {
        words.push("grind");
    }
    if let Some(dir) = path.parent()
        && std::fs::create_dir_all(dir).is_ok()
    {
        let _ = std::fs::write(path, words.join(" "));
    }
}

/// Live context and grind nudge on UserPromptSubmit.
pub struct NudgeContext;

impl Check for NudgeContext {
    fn name(&self) -> &str {
        "nudge-context"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        if std::env::var(OFF_VAR).is_ok_and(|v| !v.is_empty()) {
            return CheckResult::allow();
        }
        let Some(sid) = input
            .session_id()
            .filter(|s| identity::is_safe_session_id(s))
        else {
            return CheckResult::allow();
        };
        let marker =
            cadence_hooks_metrics::common::state_dir().join(format!("{sid}.context-nudge"));
        let said = read_said(&marker);
        if said.context && said.grind {
            return CheckResult::allow();
        }
        let Some(tail) = input.transcript_path().and_then(|p| {
            cadence_hooks_core::transcript::read_tail_bounded(Path::new(p), TAIL_BYTES)
        }) else {
            return CheckResult::allow();
        };
        let tokens = threshold_from(std::env::var(TOKENS_VAR).ok().as_deref(), DEFAULT_TOKENS);
        let turns = threshold_from(std::env::var(TURNS_VAR).ok().as_deref(), DEFAULT_TURNS);
        let (lines, after) = decide(&read_live(&tail), said, tokens, turns);
        if lines.is_empty() {
            return CheckResult::allow();
        }
        write_said(&marker, after);
        CheckResult::nudge(lines.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn turn(id: &str, context: u64, side: bool) -> String {
        json!({"type": "assistant", "isSidechain": side, "message": {"id": id,
            "usage": {"input_tokens": 1, "cache_read_input_tokens": context - 1}}})
        .to_string()
    }

    fn prompt() -> String {
        json!({"type": "user", "message": {"content": "go"}}).to_string()
    }

    #[test]
    fn read_live_counts_turns_since_the_last_prompt() {
        let tool_result =
            json!({"type": "user", "message": {"content": [{"type": "tool_result"}]}}).to_string();
        let meta = json!({"type": "user", "isMeta": true, "message": {"content": "x"}}).to_string();
        let tail = [
            turn("old", 10, false),
            prompt(),
            turn("a", 100, false),
            turn("a", 100, false),
            tool_result,
            meta,
            turn("b", 200, false),
            turn("side", 999_999, true),
            "not json \"assistant\"".to_string(),
        ]
        .join("\n");
        assert_eq!(
            read_live(&tail),
            Live {
                context: Some(200),
                turns_since_prompt: 2
            }
        );
        assert_eq!(read_live(""), Live::default());
    }

    #[test]
    fn decide_says_each_nudge_once() {
        let live = Live {
            context: Some(470_000),
            turns_since_prompt: 31,
        };
        let (lines, said) = decide(&live, Said::default(), DEFAULT_TOKENS, DEFAULT_TURNS);
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].starts_with("Context is at 470k tokens."),
            "{lines:?}"
        );
        assert!(lines[1].contains("ran 31 assistant turns"), "{lines:?}");
        assert_eq!(
            said,
            Said {
                context: true,
                grind: true
            }
        );
        assert!(
            decide(&live, said, DEFAULT_TOKENS, DEFAULT_TURNS)
                .0
                .is_empty()
        );

        let calm = Live {
            context: Some(449_999),
            turns_since_prompt: 29,
        };
        assert!(
            decide(&calm, Said::default(), DEFAULT_TOKENS, DEFAULT_TURNS)
                .0
                .is_empty()
        );
    }

    #[test]
    fn threshold_table() {
        for (value, want) in [
            (None, 9),
            (Some("0"), 9),
            (Some("x"), 9),
            (Some(" 12 "), 12),
        ] {
            assert_eq!(threshold_from(value, 9), want, "{value:?}");
        }
    }

    #[test]
    fn said_round_trips_through_the_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("s.context-nudge");
        assert_eq!(read_said(&path), Said::default());
        write_said(
            &path,
            Said {
                context: true,
                grind: false,
            },
        );
        assert_eq!(
            read_said(&path),
            Said {
                context: true,
                grind: false
            }
        );
    }
}
