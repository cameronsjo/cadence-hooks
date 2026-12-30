//! What did the session do right after a guard fired? (cameronsjo/cadence-hooks#1602)
//!
//! `denials.jsonl` records that a guard denied, asked or nudged. This module
//! follows each of those rows to the session's next tool call and appends one
//! row to `guard-outcomes.jsonl`:
//!
//! - `retried-same`: the same tool with the same command (or input).
//! - `changed`: the same tool with another command. That is not proof the
//!   guard was obeyed: after a nudge it can be the next step of the work.
//! - `different-tool`: another tool; the row's `nextTool` names it.
//! - `none`: no call within [`WINDOW_MS`], or the session ended first.
//!
//! [`crate::block_verdict`] answers a different question (did the *same hook*
//! later let the call through, and on a bypass?) and never sees a nudge.
//!
//! **How a fire is matched to the next call.** Many hook processes serve one
//! tool call, so any of them can settle a fire. Only the one that takes its
//! marker ([`common::take_state_marker`]) writes the row. Two calls are told
//! apart by `tool_use_id`. Calls sent in one assistant message are not
//! "next": the model wrote them before it saw the guard's message. The
//! transcript gives the message id, and is read only while a fire is pending.
//! When it does not hold the new call yet, the fired call's result decides: the
//! model has seen the guard's message only once that result is written.
//! A subagent shares its parent's session id, so each agent has its own lane.
//!
//! **Not followed:** a fire with no session id, `tool_use_id` or tool name
//! (SessionStart, UserPromptSubmit, Stop), and a session killed before its
//! SessionEnd. In a cloud session `log-session` turns itself off, so leftover
//! fires there get no `none` row. The "next call" is the next one that any cadence PreToolUse hook
//! is wired for.
//!
//! **Privacy:** the row holds tool names, never a command, path, content or a
//! digest of one. The digest lives in the local marker until the fire settles.
//! Every step fails open (ADR-0001).

use crate::common;
use cadence_hooks_core::{HookEvent, HookInput, transcript};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};

/// The state subdirectory that holds each session's pending fires.
pub const KIND: &str = "outcomes";

/// The ledger the outcome rows go to.
const LEDGER: &str = "guard-outcomes.jsonl";

/// A call that starts later than this after the fire is not a response to it.
pub const WINDOW_MS: u64 = 30 * 60 * 1000;

/// Bound on the markers of one lane that a tool call reads. A lane settles its
/// own at its next call, so it holds a handful.
const MAX_PENDING: usize = 256;

/// Bound on one marker's size: names, ids and a digest.
const MAX_MARKER_BYTES: u64 = 4096;

/// A `denials.jsonl` row that was written, as its follow-up needs it.
#[derive(Debug, Clone)]
pub struct Fire {
    /// The row's own `ts`.
    pub ts: String,
    pub decision: &'static str,
    pub rule: Option<&'static str>,
}

/// One fire waiting for the next call: the marker file's content.
#[derive(Debug, Serialize, Deserialize)]
struct Pending {
    hook: String,
    event: String,
    decision: String,
    rule: Option<String>,
    denial_ts: String,
    tool: String,
    call: String,
    agent: Option<String>,
    digest: String,
    at_ms: u64,
}

/// Pure: what the next call made of a fire.
fn outcome(pending: &Pending, tool: &str, digest: &str, now: u64) -> &'static str {
    if now.saturating_sub(pending.at_ms) > WINDOW_MS {
        "none"
    } else if pending.tool != tool {
        "different-tool"
    } else if pending.digest == digest {
        "retried-same"
    } else {
        "changed"
    }
}

/// Digest of what the call does. A command is compared alone, so a retry with a
/// reworded `description` or a new `timeout` is still the same command.
fn call_digest(input: &HookInput) -> String {
    match input.command() {
        Some(command) => format!("{:x}", Sha256::digest(command.as_bytes())),
        None => crate::block_verdict::input_digest(input),
    }
}

/// Follow one hook run: settle the fires this call answers, then remember this
/// hook's own `fire` if it wrote a denial row.
pub fn observe(hook: &str, event: HookEvent, input: &HookInput, fire: Option<&Fire>) {
    observe_at(
        &common::metrics_dir(),
        hook,
        event,
        input,
        fire,
        crate::block_verdict::now_ms(),
    );
}

fn observe_at(
    metrics: &Path,
    hook: &str,
    event: HookEvent,
    input: &HookInput,
    fire: Option<&Fire>,
    now: u64,
) {
    let state = metrics.join("state");
    if event == HookEvent::PreToolUse {
        settle_for_input(metrics, &state, input, now);
    }
    if let Some(fire) = fire {
        record_fire(&state, hook, event, input, fire, now);
    }
}

/// Settle any pending fires answered by `input` on `PreToolUse`. Called once
/// per `group` invocation by [`crate::BatchTelemetry`] instead of once per
/// member check.
pub(crate) fn settle_for_input(metrics: &Path, state: &Path, input: &HookInput, now: u64) {
    let (Some(session), Some(call), Some(tool)) =
        (input.session_id(), input.tool_use_id(), input.tool_name())
    else {
        return;
    };
    let Some(dir) = session_dir(state, session) else {
        return;
    };
    settle(metrics, &dir, session, input, call, tool, now);
}

/// Record a new pending fire marker when a hook denied, asked, or nudged.
pub(crate) fn record_fire(
    state: &Path,
    hook: &str,
    event: HookEvent,
    input: &HookInput,
    fire: &Fire,
    now: u64,
) {
    let (Some(session), Some(call), Some(tool)) =
        (input.session_id(), input.tool_use_id(), input.tool_name())
    else {
        return;
    };
    let Some(dir) = session_dir(state, session) else {
        return;
    };
    let pending = Pending {
        hook: hook.to_string(),
        event: event.name().to_string(),
        decision: fire.decision.to_string(),
        rule: fire.rule.map(str::to_string),
        denial_ts: fire.ts.clone(),
        tool: tool.to_string(),
        call: call.to_string(),
        agent: input.agent_id().map(str::to_string),
        digest: call_digest(input),
        at_ms: now,
    };
    write_marker(&dir, &pending);
}

/// Close every fire a session still has pending as `none`. Called at
/// SessionEnd, before the session's state is cleared.
pub fn settle_ended(metrics: &Path, session: &str) {
    let Some(dir) = session_dir(&metrics.join("state"), session) else {
        return;
    };
    // No cap: every subagent whose last call fired has left one here.
    for (path, pending) in read_pending(&dir, None) {
        if common::take_state_marker(&path).is_some() {
            write_row(metrics, session, &pending, "none", None, None);
        }
    }
}

fn session_dir(state: &Path, session: &str) -> Option<PathBuf> {
    common::is_safe_session_id(session).then(|| state.join(KIND).join(session))
}

fn settle(
    metrics: &Path,
    dir: &Path,
    session: &str,
    input: &HookInput,
    call: &str,
    tool: &str,
    now: u64,
) {
    let waiting: Vec<(PathBuf, Pending)> = read_pending(dir, Some(input.agent_id()))
        .into_iter()
        .filter(|(_, p)| p.call != call)
        .collect();
    // The common case: nothing pending, one directory read failed.
    if waiting.is_empty() {
        return;
    }
    let transcript = read_lane_transcript(input).unwrap_or_default();
    let digest = call_digest(input);
    for (path, pending) in waiting {
        if sent_together(&transcript, &pending.call, call) {
            continue;
        }
        // Not a bare delete: on Windows two siblings can both see it succeed.
        if common::take_state_marker(&path).is_none() {
            continue;
        }
        let found = outcome(&pending, tool, &digest, now);
        let next_tool = (found != "none").then_some(tool);
        let after = now.saturating_sub(pending.at_ms);
        write_row(metrics, session, &pending, found, next_tool, Some(after));
    }
}

/// The tail of the transcript this call is written to: the subagent's own when
/// the payload names an agent, else the session's.
fn read_lane_transcript(input: &HookInput) -> Option<String> {
    let main = Path::new(input.transcript_path()?);
    input
        .agent_id()
        .filter(|id| common::is_safe_session_id(id))
        .and_then(|id| transcript::agent_transcript_path(main, id))
        .and_then(|path| transcript::read_tail(&path))
        .or_else(|| transcript::read_tail(main))
}

/// Whether the model sent `next` without having seen what came of `fired`:
/// one assistant message holds both calls. Claude Code writes one row per
/// content block, all with the same `message.id`. With only `fired` on disk,
/// they count as sent together until the result of `fired` is written too. With
/// `fired` not in the tail, `false`, so the fire settles. Pure.
fn sent_together(transcript: &str, fired: &str, next: &str) -> bool {
    let (mut of_fired, mut of_next, mut has_result) = (None, None, false);
    // Newest first: both calls sit near the end.
    for line in transcript.lines().rev() {
        let (has_fired, has_next) = (line.contains(fired), line.contains(next));
        if !(has_fired || has_next) {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let message = row.pointer("/message/id").and_then(Value::as_str);
        let has_block = |kind: &str, key: &str, id: &str| {
            row.pointer("/message/content")
                .and_then(Value::as_array)
                .is_some_and(|blocks| {
                    blocks.iter().any(|block| {
                        block.get("type").and_then(Value::as_str) == Some(kind)
                            && block.get(key).and_then(Value::as_str) == Some(id)
                    })
                })
        };
        if has_fired && has_block("tool_use", "id", fired) {
            of_fired = message.map(str::to_string);
        }
        if has_fired && has_block("tool_result", "tool_use_id", fired) {
            has_result = true;
        }
        if has_next && has_block("tool_use", "id", next) {
            of_next = message.map(str::to_string);
        }
        // `next` can be the older block, when its hooks were the slower ones.
        if of_fired.is_some() && of_next.is_some() {
            break;
        }
    }
    match (of_fired, of_next) {
        (Some(fired), Some(next)) => fired == next,
        (Some(_), None) => !has_result,
        (None, _) => false,
    }
}

/// The marker-name prefix of one agent's fires (`None` is the main thread), so
/// a call finds its own without opening the others'.
fn lane_prefix(agent: Option<&str>) -> String {
    match agent {
        None => "main.".into(),
        Some(id) => format!("{:x}.", Sha256::digest(id.as_bytes())),
    }
}

/// The fires waiting in `dir`: one lane's, at most [`MAX_PENDING`], or with
/// `lane` `None` all of them.
fn read_pending(dir: &Path, lane: Option<Option<&str>>) -> Vec<(PathBuf, Pending)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let prefix = lane.map(lane_prefix).unwrap_or_default();
    let cap = lane.map_or(usize::MAX, |_| MAX_PENDING);
    entries
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .take(cap)
        .filter_map(|entry| {
            let path = entry.path();
            let text = cadence_hooks_core::paths::read_capped(&path, MAX_MARKER_BYTES)?;
            // A marker another process is still writing does not parse yet; it
            // belongs to this same call and is settled by the next one.
            Some((path, serde_json::from_str(&text).ok()?))
        })
        .collect()
}

fn write_marker(dir: &Path, pending: &Pending) {
    // Named for the fire, so a claim can never remove a newer one.
    let mut hasher = Sha256::new();
    for part in [&pending.hook, &pending.event, &pending.call] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    let lane = lane_prefix(pending.agent.as_deref());
    let name = format!("{lane}{:x}", hasher.finalize());
    let Ok(text) = serde_json::to_string(pending) else {
        return;
    };
    if common::create_private_dir(dir).is_ok()
        && let Ok(mut file) = common::open_state_marker(&dir.join(name), true)
    {
        let _ = file.write_all(text.as_bytes());
    }
}

fn write_row(
    metrics: &Path,
    session: &str,
    pending: &Pending,
    found: &str,
    next_tool: Option<&str>,
    after_ms: Option<u64>,
) {
    let row = json!({
        "ts": common::utc_timestamp(),
        // These five and `sessionId` name the `denials.jsonl` row followed.
        "denialTs": pending.denial_ts,
        "hook": pending.hook,
        "event": pending.event,
        "decision": pending.decision,
        "rule": pending.rule,
        "tool": pending.tool,
        "outcome": found,
        "nextTool": next_tool,
        "afterMs": after_ms,
        "sessionId": session,
        "agentId": pending.agent,
        "harness": common::harness(),
        "machineId": common::machine_id(),
    });
    common::append_row(metrics, LEDGER, &row);
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::ToolInput;

    const SID: &str = "00000000-0000-4000-8000-000000000001";

    fn call(tool: &str, id: &str, command: Option<&str>, path: Option<&str>) -> HookInput {
        HookInput {
            tool_name: Some(tool.into()),
            tool_use_id: Some(id.into()),
            session_id: Some(SID.into()),
            tool_input: Some(ToolInput {
                command: command.map(String::from),
                file_path: path.map(String::from),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn bash(id: &str, command: &str) -> HookInput {
        call("Bash", id, Some(command), None)
    }

    fn nudge() -> Fire {
        Fire {
            ts: "2026-12-24T00:00:00Z".into(),
            decision: "nudge",
            rule: Some("amend"),
        }
    }

    struct Bench(tempfile::TempDir);

    impl Bench {
        fn new() -> Self {
            Bench(tempfile::tempdir().unwrap())
        }
        fn fire(&self, input: &HookInput, at: u64) {
            let pre = HookEvent::PreToolUse;
            observe_at(self.0.path(), "git-safety", pre, input, Some(&nudge()), at);
        }
        /// A run of another hook that decided nothing.
        fn quiet(&self, event: HookEvent, input: &HookInput, at: u64) {
            observe_at(self.0.path(), "terminology", event, input, None, at);
        }
        fn next(&self, input: &HookInput, at: u64) {
            self.quiet(HookEvent::PreToolUse, input, at);
        }
        fn text(&self) -> String {
            std::fs::read_to_string(self.0.path().join(LEDGER)).unwrap_or_default()
        }
        fn rows(&self) -> Vec<Value> {
            let text = self.text();
            text.lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
        fn pending(&self) -> usize {
            read_pending(&self.0.path().join("state").join(KIND).join(SID), None).len()
        }
    }

    #[test]
    fn each_kind_of_next_call_gets_its_outcome() {
        let edit = |id, path| call("Edit", id, None, Some(path));
        let cases = [
            (bash("t1", "a"), bash("t2", "a"), 5, "retried-same"),
            (bash("t1", "a"), bash("t2", "b"), 5, "changed"),
            (bash("t1", "a"), edit("t2", "/x"), 5, "different-tool"),
            (edit("t1", "/x"), edit("t2", "/x"), 5, "retried-same"),
            (edit("t1", "/x"), edit("t2", "/y"), 5, "changed"),
            (bash("t1", "a"), bash("t2", "a"), WINDOW_MS, "retried-same"),
            (bash("t1", "a"), bash("t2", "a"), WINDOW_MS + 1, "none"),
        ];
        for (fired, next, after, want) in cases {
            let bench = Bench::new();
            bench.fire(&fired, 1_000);
            bench.next(&next, 1_000 + after);
            let rows = bench.rows();
            assert_eq!(rows.len(), 1, "{want}");
            assert_eq!(rows[0]["outcome"], want);
            assert_eq!(rows[0]["afterMs"], after);
            let next_tool = (want != "none").then(|| next.tool_name.clone().unwrap());
            assert_eq!(rows[0]["nextTool"], json!(next_tool));
            assert_eq!(bench.pending(), 0);
        }
    }

    #[test]
    fn the_row_names_its_denial_row_and_no_content() {
        let bench = Bench::new();
        bench.fire(&bash("t1", "secret-one"), 1);
        let digest = call_digest(&bash("t1", "secret-one"));
        bench.next(&bash("t2", "secret-two"), 2);
        let row = &bench.rows()[0];
        assert_eq!(row["denialTs"], "2026-12-24T00:00:00Z");
        assert_eq!(row["hook"], "git-safety");
        assert_eq!(row["event"], "PreToolUse");
        assert_eq!(row["decision"], "nudge");
        assert_eq!(row["rule"], "amend");
        assert_eq!(row["sessionId"], SID);
        for hidden in ["secret-one", "secret-two", digest.as_str(), "t1", "t2"] {
            assert!(!bench.text().contains(hidden), "{hidden}: {row}");
        }
    }

    #[test]
    fn a_reworded_description_is_the_same_command() {
        let bench = Bench::new();
        bench.fire(&bash("t1", "a"), 1);
        let mut again = bash("t2", "a");
        again.tool_input.as_mut().unwrap().description = Some("other words".into());
        bench.next(&again, 2);
        assert_eq!(bench.rows()[0]["outcome"], "retried-same");
    }

    /// Every hook of the fired call runs, before and after it: none of them is
    /// the next call, and nor is that call's PostToolUse.
    #[test]
    fn the_fired_calls_own_hooks_do_not_settle_it() {
        let bench = Bench::new();
        bench.fire(&bash("t1", "a"), 1);
        bench.next(&bash("t1", "a"), 2);
        bench.quiet(HookEvent::PostToolUse, &bash("t1", "a"), 3);
        bench.quiet(HookEvent::PostToolUse, &bash("t0", "z"), 3);
        assert!(bench.rows().is_empty());
        assert_eq!(bench.pending(), 1);
    }

    /// The hooks of the next call race to settle; one row lands.
    #[test]
    fn racing_hooks_of_the_next_call_write_one_row() {
        let bench = Bench::new();
        bench.fire(&bash("t1", "a"), 1);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(|| bench.next(&bash("t2", "b"), 2));
            }
        });
        assert_eq!(bench.rows().len(), 1);
    }

    /// The next call can itself be denied: its fire waits for the one after.
    #[test]
    fn a_retry_that_fires_again_settles_the_first_and_opens_the_second() {
        let bench = Bench::new();
        bench.fire(&bash("t1", "a"), 1);
        bench.fire(&bash("t2", "a"), 2);
        assert_eq!(bench.rows().len(), 1);
        assert_eq!(bench.pending(), 1);
        bench.next(&bash("t3", "b"), 3);
        let found: Vec<Value> = bench.rows().iter().map(|r| r["outcome"].clone()).collect();
        assert_eq!(found, ["retried-same", "changed"]);
    }

    /// On Windows two hooks can both delete one marker, and both deletes report
    /// success. A second name for the file lets that happen on any platform.
    #[test]
    fn a_marker_that_can_be_deleted_twice_is_settled_once() {
        type Settle = fn(&Bench);
        let by_next_call: Settle = |bench| bench.next(&bash("t2", "b"), 2);
        let by_session_end: Settle = |bench| settle_ended(bench.0.path(), SID);
        for settle in [by_next_call, by_session_end] {
            let bench = Bench::new();
            bench.fire(&bash("t1", "a"), 1);
            let dir = bench.0.path().join("state").join(KIND).join(SID);
            let (marker, _) = read_pending(&dir, None).remove(0);
            let kept = bench.0.path().join("kept");
            std::fs::hard_link(&marker, &kept).unwrap();
            settle(&bench);
            assert_eq!(bench.rows().len(), 1);
            std::fs::rename(&kept, &marker).unwrap();
            settle(&bench);
            assert_eq!(bench.rows().len(), 1);
        }
    }

    #[test]
    fn a_subagents_call_does_not_answer_its_parents_fire() {
        let bench = Bench::new();
        bench.fire(&bash("t1", "a"), 1);
        let mut other = bash("t2", "b");
        other.agent_id = Some("agent-7".into());
        bench.next(&other, 2);
        assert!(bench.rows().is_empty());
        bench.next(&bash("t3", "b"), 3);
        assert_eq!(bench.rows().len(), 1);
    }

    fn sent(message: &str, id: &str) -> String {
        json!({"type": "assistant", "message": {"id": message,
            "content": [{"type": "tool_use", "id": id, "name": "Bash", "input": {}}]}})
        .to_string()
    }

    #[test]
    fn a_call_from_the_same_message_is_not_the_next_call() {
        let bench = Bench::new();
        let path = bench.0.path().join("transcript.jsonl");
        // A result row and a later mention name `t1` too; neither sent it.
        let result = json!({"type": "user", "message": {"id": "m9",
            "content": [{"type": "tool_result", "tool_use_id": "toolu_1"}]}});
        let rows = [
            sent("m1", "toolu_1"),
            sent("m1", "toolu_2"),
            result.to_string(),
            sent("m2", "toolu_3"),
        ];
        std::fs::write(&path, rows.join("\n")).unwrap();
        let with_transcript = |id: &str| {
            let mut input = bash(id, id);
            input.transcript_path = Some(path.display().to_string());
            input
        };
        bench.fire(&with_transcript("toolu_1"), 1);
        bench.next(&with_transcript("toolu_2"), 2);
        assert!(bench.rows().is_empty());
        bench.next(&with_transcript("toolu_3"), 3);
        assert_eq!(bench.rows().len(), 1);
    }

    #[test]
    fn a_subagents_calls_are_read_from_its_own_transcript() {
        let bench = Bench::new();
        let main = bench.0.path().join("abc.jsonl");
        std::fs::write(&main, "").unwrap();
        let own = bench.0.path().join("abc/subagents/agent-7.jsonl");
        std::fs::create_dir_all(own.parent().unwrap()).unwrap();
        let rows = [sent("m1", "toolu_1"), sent("m1", "toolu_2")];
        std::fs::write(own, rows.join("\n")).unwrap();
        let input = |id: &str| {
            let mut input = bash(id, id);
            input.transcript_path = Some(main.display().to_string());
            input.agent_id = Some("7".into());
            input
        };
        bench.fire(&input("toolu_1"), 1);
        bench.next(&input("toolu_2"), 2);
        assert!(bench.rows().is_empty());
        assert_eq!(bench.pending(), 1);
    }

    /// A call whose own row is not on disk yet: the fired call's result says
    /// whether the model had seen the guard's message.
    #[test]
    fn without_the_new_call_on_disk_the_fired_calls_result_decides() {
        let mut text = sent("m1", "toolu_1");
        assert!(sent_together(&text, "toolu_1", "toolu_2"));
        let result = json!({"type": "user", "message": {"content":
            [{"type": "tool_result", "tool_use_id": "toolu_1", "is_error": true}]}});
        text = format!("{text}\n{result}");
        assert!(!sent_together(&text, "toolu_1", "toolu_2"));
        // Serial calls of one message: the result is there before the second runs.
        text = format!("{}\n{text}", sent("m1", "toolu_2"));
        assert!(sent_together(&text, "toolu_2", "toolu_1"));
        // The other way round: the later block fired, and its result is written.
        text = format!("{}\n{text}", sent("m1", "toolu_0"));
        assert!(sent_together(&text, "toolu_1", "toolu_0"));
        assert!(!sent_together("", "toolu_1", "toolu_2"));
    }

    /// Many subagents can each end on a fire; none is lost at SessionEnd, and
    /// they do not hide the main thread's own.
    #[test]
    fn more_fires_than_the_cap_are_all_closed() {
        let bench = Bench::new();
        let many = MAX_PENDING + 20;
        for n in 0..many {
            let mut input = bash("t1", "a");
            input.agent_id = Some(format!("a{n}"));
            bench.fire(&input, 1);
        }
        bench.fire(&bash("t1", "a"), 1);
        bench.next(&bash("t2", "b"), 2);
        assert_eq!(bench.rows().len(), 1);
        settle_ended(bench.0.path(), SID);
        assert_eq!(bench.rows().len(), many + 1);
    }

    #[test]
    fn a_session_that_ends_closes_its_fires_as_none() {
        let bench = Bench::new();
        bench.fire(&bash("t1", "a"), 1);
        settle_ended(bench.0.path(), SID);
        settle_ended(bench.0.path(), SID);
        let rows = bench.rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["outcome"], "none");
        assert!(rows[0]["afterMs"].is_null() && rows[0]["nextTool"].is_null());
    }

    #[test]
    fn a_fire_that_cannot_be_matched_is_not_followed() {
        let bench = Bench::new();
        let blank = |edit: fn(&mut HookInput)| {
            let mut input = bash("t1", "a");
            edit(&mut input);
            bench.fire(&input, 1);
        };
        blank(|i| i.tool_use_id = None);
        blank(|i| i.tool_name = None);
        blank(|i| i.session_id = None);
        blank(|i| i.session_id = Some("../up".into()));
        assert!(!bench.0.path().join("state").exists());
    }
}
