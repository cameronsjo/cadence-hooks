//! `SessionEnd` — scan the whole transcript for token usage, compute cost, and
//! append one line to `<metrics_dir>/sessions.jsonl`.
//!
//! Sibling of [`crate::log_commit`]: where `log-commit` scans the range since
//! the last commit marker, `log-session` scans the *whole* transcript once at
//! session end. `sum(commits) ≤ session` — the gap is uncommitted-work cost;
//! each `/clear` segment mints a new session id and so writes its own row.
//! The row also records `codeMode` and `outcomes`, read in the same pass.
//!
//! Fire-and-forget: silent no-op on any failure, never blocks.

use crate::common;
use crate::compute_cost::compute_cost_by_model;
use crate::prices::Prices;
use crate::session_grade;
use crate::session_outcomes::{LinkScanner, OutcomeScanner};
use crate::transcript::{TranscriptScan, UsageScan};
use cadence_hooks_core::transcript::{CappedLines, TRANSCRIPT_SCAN_MAX_BYTES, open_transcript};
use cadence_hooks_core::{Logger, MetricsInput};
use serde_json::{Value, json};
use std::io::{BufReader, Write};

/// Appends a per-session cost line to `sessions.jsonl` at `SessionEnd`. Holds
/// the optional price table override path supplied via `--prices`.
pub struct LogSession {
    pub prices_path: Option<String>,
}

impl Logger for LogSession {
    fn name(&self) -> &str {
        "log-session"
    }

    fn run(&self, input: &MetricsInput) {
        // Only SessionEnd: it writes the row and clears this session's
        // per-session state, so a misrouted event must do neither (mirrors
        // `crates/session/src/end.rs`).
        if input.hook_event_name.as_deref() != Some("SessionEnd") {
            return;
        }

        let Some(session_id) = input
            .session_id
            .as_deref()
            .filter(|s| common::is_safe_session_id(s))
        else {
            return;
        };
        let state = common::state_dir();
        let counted = crate::session_commits::count(&state, session_id);
        let hook_time = crate::hook_time::rollup(&state, session_id);
        clear_session_state(&state, session_id);
        let Some(transcript_path) = input.transcript_path.as_deref() else {
            return;
        };
        // Cheap early answer, before the start marker is consumed. The read
        // below re-checks on the open handle (`open_transcript`).
        if !std::path::Path::new(transcript_path).is_file() {
            return;
        }

        // The marker from the `log-session-start` SessionStart partner. Consume
        // it (mirrors `log_commit`'s `.before` handling) so a later session
        // can't reuse a stale timestamp.
        let start_marker = common::state_dir().join(format!("{session_id}.start"));
        let start_ts = std::fs::read_to_string(&start_marker)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let _ = std::fs::remove_file(&start_marker);

        let prices = Prices::load(self.prices_path.as_deref());
        let Some(SessionScan {
            scan,
            grade,
            code_mode,
            outcomes,
            pr_links,
            interrupts,
            partial,
        }) = scan_session_transcript(
            std::path::Path::new(transcript_path),
            &prices,
            TRANSCRIPT_SCAN_MAX_BYTES,
        )
        else {
            return;
        };
        let usage = match scan {
            TranscriptScan::Usage(usage) => usage,
            TranscriptScan::Diagnostic(diagnostic) => {
                common::append_transcript_diagnostic(
                    diagnostic.harness,
                    diagnostic.source_format,
                    diagnostic.code,
                    "sessions",
                );
                return;
            }
            TranscriptScan::Empty => return,
        };

        // Unconditional since the unpriced harness was retired (#1040). It was
        // `(usage.harness == "claude").then(...)`, which is now a tautology —
        // left in place it would read as live logic while its `unwrap_or(0.0)`
        // fallback silently rendered "unpriced" as "$0.00" in any aggregation.
        let cost = compute_cost_by_model(&usage.scan.by_model, &prices);

        let branch = common::branch(input.cwd.as_deref());
        let repo = common::repo_basename(input.cwd.as_deref());
        let ts = common::utc_timestamp();

        let dir = common::metrics_dir();
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        let commits =
            counted.unwrap_or_else(|| commits_in_ledger(&dir.join("commits.jsonl"), session_id));

        let (exec_ms, steering_ms) = (grade.assistant_exec_ms, grade.human_steering_ms);
        let startup = grade.startup_tokens;
        let grading = grade.to_json();

        let mut record = build_session_record(
            &ts,
            input,
            session_id,
            &branch,
            &repo,
            &usage,
            cost,
            &prices,
            start_ts.as_deref(),
            commits,
            grading,
            code_mode,
            outcomes,
        );
        // Additive: the PRs the transcript linked and how often the operator
        // stopped a turn, so they outlive transcript cleanup (#1738).
        record["prLinks"] = pr_links;
        record["interrupts"] = json!(interrupts);
        // Where the session's time went: the assistant working a turn, or
        // the operator reading and deciding before the next prompt (#1738).
        record["assistantExecMs"] = json!(exec_ms);
        record["humanSteeringMs"] = json!(steering_ms);
        // Every hook's wall-clock time this session, per hook (#1742).
        if let Some(hook_time) = hook_time {
            record["hookTime"] = hook_time;
        }
        // The fixed context turn 1 carried, so a hook, skill or MCP server
        // that grows it shows up (#1743). Absent with no assistant turn.
        if let Some(startup) = startup {
            record["startupTokens"] = startup.to_json();
        }

        // Additive, present only when the transcript ran past the read cap:
        // the row then covers the first 512 MiB of whole lines.
        common::mark_partial(&mut record, partial);

        let sessions_path = dir.join("sessions.jsonl");

        if let Ok(mut file) = common::open_ledger(&sessions_path) {
            // Build the whole line (record + newline) and hand it to one
            // `write_all`, so a concurrent append from another session is
            // unlikely to interleave. `record` is compact JSON, so this is one
            // line with no embedded newlines.
            //
            // `write_all` is a LOOP, not one syscall: it retries until the
            // buffer drains, and each retry is a separate append-offset write.
            // A short write therefore still admits interleaving. That was
            // effectively unreachable while every field was bounded; the
            // `grading` key makes record size input-dependent for the first
            // time (~110 bytes per idle gap, uncapped), so the guarantee is
            // now "regular-file writes do not return short except on signal or
            // a space limit" rather than anything this code enforces.
            let mut line = record.to_string();
            line.push('\n');
            let _ = file.write_all(line.as_bytes());
        }
    }
}

/// Everything `log-session` reads from the transcript, in one pass.
struct SessionScan {
    scan: TranscriptScan,
    grade: session_grade::SessionGrade,
    code_mode: Option<bool>,
    outcomes: Value,
    pr_links: Value,
    interrupts: u64,
    /// The transcript ran past `max_bytes`; everything above covers only the
    /// whole lines before the cap.
    partial: bool,
}

/// Single streaming pass over the transcript: computes both token usage and
/// session grading at the same price table (so `costUsd` and
/// `grading.coldRestartUsdTotal` can never be quoted at different rates)
/// without reading the whole file into memory or deserializing twice, and
/// feeds the Code Mode, outcome and link scanners the same lines.
///
/// `None` when the path is not a regular file (a FIFO, a device, a directory,
/// or a symlink to one: refused before any blocking open) or the read fails.
/// At most `max_bytes` of whole lines are read; past that the scan stops and
/// `partial` is set, so a runaway file costs a bounded read, never a hang.
fn scan_session_transcript(
    path: &std::path::Path,
    prices: &Prices,
    max_bytes: u64,
) -> Option<SessionScan> {
    let file = open_transcript(path)?;
    let mut reader = CappedLines::new(BufReader::new(file), max_bytes);
    let mut code_mode_scanner = CodeModeScanner::default();
    let mut outcome_scanner = OutcomeScanner::default();
    let mut link_scanner = LinkScanner::default();
    let (scan, grade) =
        session_grade::scan_and_grade_reader_with_line_hook(&mut reader, prices, |line| {
            code_mode_scanner.feed_line(line);
            outcome_scanner.feed_line(line);
            link_scanner.feed_line(line);
        })
        .ok()?;
    let (pr_links, interrupts) = link_scanner.finish();
    Some(SessionScan {
        scan,
        grade,
        code_mode: code_mode_scanner.finish(),
        outcomes: outcome_scanner.finish(),
        pr_links,
        interrupts,
        partial: reader.truncated(),
    })
}

/// Remove the per-session markers other loggers leave under `state/`: the
/// subagent Start times (`subagents/<session>/`), the once-per-session
/// bypass claims (`bypass/<session>/`), and the commit counter
/// (`commits/<session>/`, read before this runs). `session_id` has passed
/// `is_safe_session_id`, so the join stays inside `state_dir`. Fail-open.
// A session that never reaches SessionEnd (crash, kill) leaves its three
// dirs behind; `metrics rotate` sweeps them once untouched for 7 days (#1590).
fn clear_session_state(state_dir: &std::path::Path, session_id: &str) {
    for kind in [
        "subagents",
        "bypass",
        "commits",
        crate::hook_time::KIND,
        crate::block_verdict::KIND,
    ] {
        let _ = std::fs::remove_dir_all(state_dir.join(kind).join(session_id));
    }
    prune_stale_hook_times(state_dir, std::time::SystemTime::now());
}

/// A SessionEnd hook that finishes after `log-session` writes its time into
/// a directory this session already cleared, and a session that never ends
/// leaves its file behind. Remove hook-time directories untouched for
/// [`STALE_HOOK_TIME`].
fn prune_stale_hook_times(state_dir: &std::path::Path, now: std::time::SystemTime) {
    let Ok(entries) = std::fs::read_dir(state_dir.join(crate::hook_time::KIND)) else {
        return;
    };
    for entry in entries.flatten() {
        // Appends change the `times` file's mtime, not its directory's, so a
        // long session is judged by the file; an empty directory by itself.
        let times = entry.path().join("times");
        let stale = std::fs::metadata(&times)
            .or_else(|_| entry.metadata())
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age > STALE_HOOK_TIME);
        if stale {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

const STALE_HOOK_TIME: std::time::Duration = std::time::Duration::from_secs(3 * 24 * 3600);

/// Fallback for a session with no commit counter (it started before the
/// counter existed): commit rows for the session in the commits ledger, the newest rotated
/// segment included, so a session that straddles a rotation does not report
/// fewer commits. One segment back is enough: a session never writes a cap's
/// worth of commit rows (cameronsjo/cadence-hooks#1589 replaces this read).
fn commits_in_ledger(commits_path: &std::path::Path, session_id: &str) -> u64 {
    common::read_ledger_recent(commits_path)
        .map(|contents| count_commits(&contents, session_id))
        .unwrap_or(0)
}

/// Count `commits.jsonl` rows belonging to `session_id`. Pure — operates on
/// file contents, no I/O. Patterned on `log_commit::parse_last_message_id`.
fn count_commits(commits_jsonl: &str, session_id: &str) -> u64 {
    commits_jsonl
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| v.get("sessionId").and_then(Value::as_str) == Some(session_id))
        .count() as u64
}

/// Session wall-clock duration in milliseconds, from the `log-session-start`
/// marker (`start_ts`) to this record's own `ts`. Both are second-precision
/// ISO 8601 timestamps from the same [`common::utc_timestamp`] source, so this
/// is second-granular. It is the row's only duration: the `SessionEnd` payload
/// carries no timer of its own. `None` when there's no start marker (e.g. a
/// session that started before this feature shipped) or either timestamp fails
/// to parse.
fn session_duration_ms(start_ts: Option<&str>, ts: &str) -> Option<i64> {
    let start: jiff::Timestamp = start_ts?.parse().ok()?;
    let end: jiff::Timestamp = ts.parse().ok()?;
    let diff = end.duration_since(start);
    Some(diff.as_secs() * 1000 + i64::from(diff.subsec_millis()))
}

/// Whether the session ran in Claude Code's Code Mode, where the model calls one
/// `REPL` tool and its script makes the inner tool calls. Pure.
///
/// - `Some(true)`: the transcript has a `{"type":"repl-mode","replMode":true}`
///   row, which Claude Code writes for a Code Mode session.
/// - `None`: no such row, but a `REPL` tool call is present. The row has
///   moved or changed shape, so the answer is unknown rather than a wrong
///   `false`.
/// - `Some(false)`: neither.
///
/// Only lines that contain the marker text are parsed, so the cost on an
/// ordinary transcript is one substring scan of the string already in memory.
///
/// Both probes match Claude Code's compact JSON (no space after `:`), as
/// written by 2.1.331; spaced JSON would read `false` where `None` is meant.
///
/// The value describes this transcript only. A subagent's own transcript has
/// no `repl-mode` row, so it would read `false` or `None`. `log-session`
/// runs on `SessionEnd`, which fires only for main sessions, so its rows
/// describe main-session transcripts.
// debt: reads one compact transcript row shape (CC 2.1.331) because the payload has no Code Mode flag; read a payload field once one exists (cameronsjo/cadence-hooks#1682)
#[derive(Default)]
struct CodeModeScanner {
    flagged: bool,
    saw_repl: bool,
}

impl CodeModeScanner {
    fn feed_line(&mut self, line: &str) {
        if self.flagged {
            return;
        }
        if line.contains(r#""repl-mode""#)
            && let Ok(row) = serde_json::from_str::<Value>(line)
            && row.get("type").and_then(Value::as_str) == Some("repl-mode")
            && row.get("replMode").and_then(Value::as_bool) == Some(true)
        {
            self.flagged = true;
            return;
        }
        if !self.saw_repl && line.contains(r#""name":"REPL""#) {
            self.saw_repl = true;
        }
    }

    fn finish(self) -> Option<bool> {
        if self.flagged {
            Some(true)
        } else if self.saw_repl {
            None
        } else {
            Some(false)
        }
    }
}

#[cfg(test)]
fn code_mode(transcript: &str) -> Option<bool> {
    let mut scanner = CodeModeScanner::default();
    for line in transcript.lines() {
        scanner.feed_line(line);
    }
    scanner.finish()
}

/// Build the `sessions.jsonl` record. Pure — no I/O. The `byModel`/`unpricedModels`
/// shapes come from [`crate::model_breakdown`], shared verbatim with `log_commit`.
#[allow(clippy::too_many_arguments)]
fn build_session_record(
    ts: &str,
    input: &MetricsInput,
    session_id: &str,
    branch: &str,
    repo: &str,
    usage: &UsageScan,
    cost: f64,
    prices: &Prices,
    start_ts: Option<&str>,
    commits: u64,
    grading: Value,
    code_mode: Option<bool>,
    outcomes: Value,
) -> Value {
    let scan = &usage.scan;
    let (by_model, unpriced) = usage.priced_breakdown(prices);
    let duration_ms = session_duration_ms(start_ts, ts);

    let mut record = json!({
        "schemaVersion": common::TOKEN_RECORD_SCHEMA_VERSION,
        "ts": ts,
        "harness": usage.harness,
        "machineId": common::machine_id(),
        "sourceFormat": usage.source_format,
        "sessionId": session_id,
        "transcriptPath": input.transcript_path,
        "repo": repo,
        "branch": branch,
        "reason": input.reason,
        "startTs": start_ts,
        "endTs": ts,
        "durationMs": duration_ms,
        "commits": commits,
        "model": scan.model,
        "tokens": usage.tokens_json(),
        "byModel": by_model,
        "unpricedModels": unpriced,
        "messagesScanned": scan.messages_scanned,
        "lastMessageId": scan.last_message_id,
        // Additive: no existing key changes meaning, so
        // TOKEN_RECORD_SCHEMA_VERSION needs no bump per the policy in `common`.
        // Always an object, never null — grading is total over any transcript
        // that reaches here, so a consumer never has to branch on absence.
        "grading": grading,
        // Additive like `grading`. See [`code_mode`] for what null means.
        "codeMode": code_mode,
        // Additive like `grading`: counts of tool calls that tried each
        // outcome. See [`crate::session_outcomes`].
        "outcomes": outcomes,
    });
    record["costUsd"] = json!(cost);
    record
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_tokens::{ScanResult, Tokens, scan_tokens};

    /// The row shapes `code_mode` reads, pinned as Claude Code 2.1.331 writes
    /// them (2026-11-24).
    #[test]
    fn code_mode_reads_the_repl_mode_row() {
        let repl_row = r#"{"type":"repl-mode","replMode":true,"sessionId":"s1"}"#;
        let off_row = r#"{"type":"repl-mode","replMode":false,"sessionId":"s1"}"#;
        let turn = r#"{"type":"assistant","message":{"role":"assistant","model":"claude-opus-4-7","content":[{"type":"tool_use","name":"Bash"}]}}"#;
        let repl_call = r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"REPL","input":{"code":"1"}}]}}"#;
        let cases: &[(&str, &[&str], Option<bool>)] = &[
            ("flag row", &[turn, repl_row, repl_call], Some(true)),
            ("flag row off", &[off_row, turn], Some(false)),
            ("no row, no REPL call", &[turn, turn], Some(false)),
            ("REPL call but no row", &[turn, repl_call], None),
            (
                "text mentioning repl-mode",
                &[r#"{"type":"user","message":{"content":"\"repl-mode\" talk"}}"#],
                Some(false),
            ),
            ("empty", &[], Some(false)),
        ];
        for (name, lines, want) in cases {
            assert_eq!(code_mode(&lines.join("\n")), *want, "{name}");
        }
    }

    #[test]
    fn session_record_carries_code_mode() {
        let prices = Prices::embedded();
        let mut subagent = sample_input();
        subagent.parent_session_id = Some("parent".into());
        for (input, mode, want) in [
            (sample_input(), Some(true), json!(true)),
            (sample_input(), None, Value::Null),
            (subagent, Some(false), json!(false)),
        ] {
            let record = build_session_record(
                "ts",
                &input,
                "s1",
                "main",
                "r",
                &sample_usage(),
                0.0,
                &prices,
                None,
                0,
                Value::Null,
                mode,
                Value::Null,
            );
            assert_eq!(record["codeMode"], want);
            assert_eq!(record["schemaVersion"], common::TOKEN_RECORD_SCHEMA_VERSION);
        }
    }

    #[test]
    fn name_is_log_session() {
        assert_eq!(LogSession { prices_path: None }.name(), "log-session");
    }

    /// SessionEnd closes the per-session markers the subagent and bypass
    /// loggers open, and leaves another session's alone.
    #[test]
    fn clear_session_state_removes_only_this_sessions_markers() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        for (kind, session, file) in [
            ("subagents", "s1", "a1.start"),
            ("bypass", "s1", "enforce-worktree--CADENCE_ALLOW_MAIN"),
            ("subagents", "s2", "a2.start"),
        ] {
            let dir = state.join(kind).join(session);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(file), "x").unwrap();
        }
        clear_session_state(state, "s1");
        assert!(!state.join("subagents/s1").exists());
        assert!(state.join("subagents/s2").exists());
        // A hook-time dir survives inside the window and is pruned past it.
        let left = state.join("hooktime/never-ended");
        std::fs::create_dir_all(&left).unwrap();
        prune_stale_hook_times(state, std::time::SystemTime::now());
        assert!(left.exists(), "inside the window");
        prune_stale_hook_times(state, std::time::SystemTime::now() + STALE_HOOK_TIME * 2);
        assert!(!left.exists(), "past the window");
        assert!(!state.join("bypass/s1").exists());
        assert!(state.join("subagents/s2/a2.start").exists());
    }

    fn sample_scan() -> ScanResult {
        ScanResult {
            tokens: Tokens {
                input: 100,
                cache_create: 50,
                cache_create_1h: 20,
                cache_read: 200,
                output: 30,
            },
            last_message_id: "m9".into(),
            messages_scanned: 3,
            model: "claude-opus-4-7".into(),
            by_model: vec![(
                "claude-opus-4-7".into(),
                Tokens {
                    input: 100,
                    cache_create: 50,
                    cache_create_1h: 20,
                    cache_read: 200,
                    output: 30,
                },
            )],
        }
    }

    fn sample_usage() -> UsageScan {
        UsageScan::claude(sample_scan())
    }

    fn sample_input() -> MetricsInput {
        MetricsInput {
            session_id: Some("s1".into()),
            transcript_path: Some("/tmp/t.jsonl".into()),
            hook_event_name: Some("SessionEnd".into()),
            reason: Some("prompt_input_exit".into()),
            duration_ms: Some(4567),
            agent_id: Some("a1".into()),
            parent_session_id: Some("ps1".into()),
            ..Default::default()
        }
    }

    #[test]
    fn session_record_has_full_schema() {
        let prices = Prices::embedded();
        let record = build_session_record(
            "2026-07-02T00:00:00Z",
            &sample_input(),
            "s1",
            "feat/x",
            "myrepo",
            &sample_usage(),
            0.001234,
            &prices,
            None,
            2,
            Value::Null,
            Some(false),
            json!({"pushes": 1}),
        );
        assert_eq!(record["sessionId"], "s1");
        assert_eq!(record["transcriptPath"], "/tmp/t.jsonl");
        assert_eq!(record["repo"], "myrepo");
        assert_eq!(record["branch"], "feat/x");
        assert_eq!(record["reason"], "prompt_input_exit");
        assert!(record.get("durationApproxMs").is_none());
        assert_eq!(record["commits"], 2);
        assert_eq!(record["outcomes"], json!({"pushes": 1}));
        assert_eq!(record["model"], "claude-opus-4-7");
        assert_eq!(record["tokens"]["input"], 100);
        assert_eq!(record["tokens"]["cacheCreate"], 50);
        assert_eq!(record["tokens"]["cacheCreate1h"], 20);
        assert_eq!(record["tokens"]["cacheRead"], 200);
        assert_eq!(record["tokens"]["output"], 30);
        assert_eq!(record["costUsd"], 0.001234);
        assert_eq!(record["schemaVersion"], 3);
        assert_eq!(record["harness"], "claude");
        assert!(
            record.get("machineId").is_some(),
            "machineId key is always written"
        );
        assert_eq!(record["tokens"]["total"], 380);
        assert_eq!(record["messagesScanned"], 3);
        assert_eq!(record["lastMessageId"], "m9");
        assert!(record.get("agentId").is_none());
        assert!(record.get("parentSessionId").is_none());
        // byModel is always present and non-empty for a scanned range.
        assert!(record["byModel"].is_array());
        assert_eq!(record["byModel"].as_array().unwrap().len(), 1);
        assert_eq!(record["byModel"][0]["model"], "claude-opus-4-7");
        // Priced model → empty unpriced array.
        assert!(record["unpricedModels"].as_array().unwrap().is_empty());
    }

    #[test]
    fn session_record_absent_optional_fields_are_null() {
        let prices = Prices::embedded();
        let input = MetricsInput {
            session_id: Some("s1".into()),
            transcript_path: Some("/tmp/t.jsonl".into()),
            hook_event_name: Some("SessionEnd".into()),
            ..Default::default()
        };
        let record = build_session_record(
            "2026-07-02T00:00:00Z",
            &input,
            "s1",
            "",
            "myrepo",
            &sample_usage(),
            0.0,
            &prices,
            None,
            0,
            Value::Null,
            Some(false),
            Value::Null,
        );
        // Absent → null, not omitted.
        assert!(record["reason"].is_null());
        assert_eq!(record["branch"], "");
        // No start marker → startTs/durationMs null, endTs still stamped, commits 0.
        assert!(record["startTs"].is_null());
        assert!(record["durationMs"].is_null());
        assert_eq!(record["endTs"], "2026-07-02T00:00:00Z");
        assert_eq!(record["commits"], 0);
    }

    #[test]
    fn session_record_flags_unpriced_model_never_silently_zero() {
        // #95: an unpriced model id must land in unpricedModels rather than
        // silently costing $0 with no trace.
        let prices = Prices::embedded();
        let scan = ScanResult {
            tokens: Tokens {
                input: 100,
                ..Default::default()
            },
            last_message_id: "m9".into(),
            messages_scanned: 1,
            model: "gpt-9".into(),
            by_model: vec![(
                "gpt-9".into(),
                Tokens {
                    input: 100,
                    ..Default::default()
                },
            )],
        };
        let record = build_session_record(
            "ts",
            &sample_input(),
            "s1",
            "main",
            "r",
            &UsageScan::claude(scan),
            0.0,
            &prices,
            None,
            0,
            Value::Null,
            Some(false),
            Value::Null,
        );
        let unpriced = record["unpricedModels"].as_array().unwrap();
        assert_eq!(unpriced.len(), 1);
        assert_eq!(unpriced[0], "gpt-9");
    }

    #[test]
    fn session_record_start_ts_present_computes_duration() {
        let prices = Prices::embedded();
        let record = build_session_record(
            "2026-07-02T00:10:30Z",
            &sample_input(),
            "s1",
            "main",
            "r",
            &sample_usage(),
            0.0,
            &prices,
            Some("2026-07-02T00:10:00Z"),
            5,
            Value::Null,
            Some(false),
            Value::Null,
        );
        assert_eq!(record["startTs"], "2026-07-02T00:10:00Z");
        assert_eq!(record["endTs"], "2026-07-02T00:10:30Z");
        assert_eq!(record["durationMs"], 30_000);
        assert_eq!(record["commits"], 5);
    }

    #[test]
    fn session_duration_ms_unparseable_start_is_none() {
        assert_eq!(
            session_duration_ms(Some("not-a-timestamp"), "2026-07-02T00:00:00Z"),
            None
        );
        assert_eq!(session_duration_ms(None, "2026-07-02T00:00:00Z"), None);
    }

    #[test]
    fn count_commits_counts_matching_session_rows() {
        let jsonl = [
            r#"{"sessionId":"s1"}"#,
            r#"{"sessionId":"s2"}"#,
            r#"{"sessionId":"s1"}"#,
            r#"{"sessionId":"s1"}"#,
        ]
        .join("\n");
        assert_eq!(count_commits(&jsonl, "s1"), 3);
        assert_eq!(count_commits(&jsonl, "s2"), 1);
        assert_eq!(count_commits(&jsonl, "other"), 0);
        assert_eq!(count_commits("", "s1"), 0);
    }

    #[test]
    fn commits_in_ledger_counts_across_the_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("commits.jsonl");
        assert_eq!(commits_in_ledger(&path, "s1"), 0, "no ledger");
        std::fs::write(
            common::ledger_segment_path(&path, "20260101T000000Z", 0),
            "{\"sessionId\":\"s1\"}\n{\"sessionId\":\"s2\"}\n",
        )
        .unwrap();
        std::fs::write(&path, "{\"sessionId\":\"s1\"}\n").unwrap();
        assert_eq!(commits_in_ledger(&path, "s1"), 2);
        assert_eq!(commits_in_ledger(&path, "s2"), 1);
    }

    /// Whole ≥ parts: a session scan of the full transcript costs at least as
    /// much as any commit scanning a proper sub-range of the same transcript.
    #[test]
    fn session_cost_ge_subrange_commit_cost() {
        let transcript = [
            r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":100,"output_tokens":10}}}"#,
            r#"{"message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":200,"output_tokens":20}}}"#,
            r#"{"message":{"id":"m3","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":300,"output_tokens":30}}}"#,
        ]
        .join("\n");
        let prices = Prices::embedded();

        // Whole transcript (what log-session records).
        let whole = scan_tokens(&transcript, None).unwrap();
        let whole_cost = compute_cost_by_model(&whole.by_model, &prices);

        // A commit scanning only the range after m1 (sums m2 + m3) — a proper
        // subrange of the same transcript.
        let part = scan_tokens(&transcript, Some("m1")).unwrap();
        let part_cost = compute_cost_by_model(&part.by_model, &prices);

        assert!(part_cost > 0.0, "subrange must have a positive cost");
        assert!(
            whole_cost >= part_cost,
            "whole session cost {whole_cost} must be >= subrange commit cost {part_cost}"
        );
        // And the session's recorded tokens equal the whole-transcript sum.
        assert_eq!(whole.tokens.input, 600);
        assert_eq!(whole.tokens.output, 60);
    }

    /// Every session record carries a real `costUsd`.
    ///
    /// Inherited from `codex_session_cost_is_an_unverified_nullable_estimate`;
    /// see the sibling in `log_commit` for why the assertions inverted.
    #[test]
    fn session_record_carries_a_real_cost() {
        let usage = sample_usage();
        let record = build_session_record(
            "ts",
            &sample_input(),
            "s1",
            "main",
            "r",
            &usage,
            0.004_2,
            &Prices::embedded(),
            None,
            0,
            Value::Null,
            Some(false),
            Value::Null,
        );
        assert_eq!(record["costUsd"], 0.004_2);
        assert!(record.get("estimatedCostUsd").is_none());
        assert!(record.get("pricingSource").is_none());
        assert!(record.get("pricingVerifiedAt").is_none());
    }

    /// cameronsjo/cadence-hooks#1591: `SessionEnd` fires only for main sessions
    /// and its payload carries no timer, so these keys were null on every row.
    /// `sample_input` sets `duration_ms`, `agent_id` and `parent_session_id`,
    /// so a key that came back would carry a value and fail here.
    #[test]
    fn session_record_omits_payload_fields_session_end_never_carries() {
        let record = build_session_record(
            "2026-07-02T00:00:00Z",
            &sample_input(),
            "s1",
            "main",
            "r",
            &sample_usage(),
            0.0,
            &Prices::embedded(),
            None,
            0,
            Value::Null,
            Some(false),
            Value::Null,
        );
        for key in [
            "durationApproxMs",
            "agentId",
            "parentSessionId",
            "estimatedCostUsd",
            "pricingSource",
            "pricingVerifiedAt",
        ] {
            assert!(record.get(key).is_none(), "{key} must not be written");
        }
    }

    // --- bounded transcript read (CAM-2973) ---

    const SESSION_LINES: [&str; 3] = [
        r#"{"type":"user","timestamp":"2026-05-19T00:00:00Z","message":{"role":"user","content":"hi"}}"#,
        r#"{"type":"assistant","timestamp":"2026-05-19T00:00:05Z","message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":10,"output_tokens":3}}}"#,
        r#"{"type":"assistant","timestamp":"2026-05-19T00:00:09Z","message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","content":[{"type":"tool_use","name":"REPL"}],"usage":{"input_tokens":20,"output_tokens":4}}}"#,
    ];

    fn session_file() -> (tempfile::TempDir, std::path::PathBuf, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.jsonl");
        let text = SESSION_LINES.join("\n") + "\n";
        std::fs::write(&path, &text).unwrap();
        (dir, path, text)
    }

    fn usage_of(scan: &SessionScan) -> &UsageScan {
        match &scan.scan {
            TranscriptScan::Usage(usage) => usage,
            _ => panic!("expected usage"),
        }
    }

    #[test]
    fn session_scan_refuses_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let prices = Prices::embedded();
        assert!(scan_session_transcript(dir.path(), &prices, TRANSCRIPT_SCAN_MAX_BYTES).is_none());
    }

    /// A FIFO with no writer would block a plain `File::open` forever.
    #[cfg(unix)]
    #[test]
    fn session_scan_refuses_a_fifo_promptly() {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("s.jsonl");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: c is a valid NUL-terminated path; mkfifo only creates a node.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let prices = Prices::embedded();
            let _ = tx
                .send(scan_session_transcript(&fifo, &prices, TRANSCRIPT_SCAN_MAX_BYTES).is_none());
        });
        let refused = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("scanning a FIFO must not block");
        assert!(refused);
    }

    #[test]
    fn session_scan_past_the_cap_is_partial() {
        let (_dir, path, text) = session_file();
        let prices = Prices::embedded();
        // One byte short of the file: the m2 line is dropped whole.
        let scan = scan_session_transcript(&path, &prices, text.len() as u64 - 1).unwrap();
        assert!(scan.partial);
        let usage = usage_of(&scan);
        assert_eq!(usage.scan.tokens.input, 10);
        assert_eq!(usage.scan.last_message_id, "m1");
        // The REPL call sat on the dropped line.
        assert_eq!(scan.code_mode, Some(false));
    }

    #[test]
    fn session_scan_of_a_normal_file_is_whole() {
        let (_dir, path, text) = session_file();
        let prices = Prices::embedded();
        let scan = scan_session_transcript(&path, &prices, TRANSCRIPT_SCAN_MAX_BYTES).unwrap();
        assert!(!scan.partial);
        let usage = usage_of(&scan);
        assert_eq!(usage.scan.tokens.input, 30);
        assert_eq!(usage.scan.last_message_id, "m2");
        assert_eq!(scan.code_mode, None);
        // Identical to the uncapped streaming pass it replaced.
        let (plain, grade) =
            session_grade::scan_and_grade_reader(std::io::Cursor::new(text.as_bytes()), &prices)
                .unwrap();
        let TranscriptScan::Usage(plain) = plain else {
            panic!("expected usage")
        };
        assert_eq!(plain.scan.tokens.input, usage.scan.tokens.input);
        assert_eq!(grade.to_json(), scan.grade.to_json());

        let mut record = json!({});
        common::mark_partial(&mut record, scan.partial);
        assert_eq!(record, json!({}), "a whole read adds no key");
    }
}
