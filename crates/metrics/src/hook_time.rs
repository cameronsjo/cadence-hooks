//! Every hook's wall-clock time, rolled up per session (cameronsjo/cadence-hooks#1742).
//!
//! `hooks.jsonl` keeps only slow hooks, so routine drag (a 300 ms hook firing
//! 200 times) never shows. The dispatch seam appends one short line per hook
//! run to `<state>/hooktime/<session>/times`; `log-session` folds that file
//! into a `hookTime` block on the `sessions.jsonl` row at `SessionEnd`, and
//! the state is removed with the session's other state.
//!
//! A line is `hook<TAB>event<TAB>ms`: registry names only, never a command or
//! path. `CADENCE_HOOK_TIMING_ROLLUP=0` turns off both the per-run write and
//! the fold. The state is private (`0700` directory, `0600` file), like the
//! other per-session state. Every step fails open (ADR-0001): an I/O error is
//! a no-op.

use crate::common;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Default 7-day p95 latency budget for tool and other non-SessionStart hooks (ms).
pub const DEFAULT_TOOL_BUDGET_MS: u64 = 500;

/// Default 7-day p95 latency budget for `SessionStart` hooks (ms).
pub const DEFAULT_SESSION_START_BUDGET_MS: u64 = 1500;

/// Env var overriding [`DEFAULT_TOOL_BUDGET_MS`].
pub const TOOL_BUDGET_ENV: &str = "CADENCE_HOOK_P95_BUDGET_MS";

/// Env var overriding [`DEFAULT_SESSION_START_BUDGET_MS`].
pub const SESSION_START_BUDGET_ENV: &str = "CADENCE_SESSION_START_P95_BUDGET_MS";

/// Per-event 7-day p95 latency budgets used by `cadence-hooks doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencyBudgets {
    pub tool_ms: u64,
    pub session_start_ms: u64,
}

impl Default for LatencyBudgets {
    fn default() -> Self {
        Self {
            tool_ms: DEFAULT_TOOL_BUDGET_MS,
            session_start_ms: DEFAULT_SESSION_START_BUDGET_MS,
        }
    }
}

impl LatencyBudgets {
    /// Read budgets from environment variables, falling back to defaults on
    /// unset, unparseable, or zero values (fail-open, ADR-0001).
    pub fn from_env() -> Self {
        let parse_pos = |key: &str, default: u64| {
            std::env::var(key)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&ms| ms > 0)
                .unwrap_or(default)
        };
        Self {
            tool_ms: parse_pos(TOOL_BUDGET_ENV, DEFAULT_TOOL_BUDGET_MS),
            session_start_ms: parse_pos(SESSION_START_BUDGET_ENV, DEFAULT_SESSION_START_BUDGET_MS),
        }
    }

    /// Budget in milliseconds for the given hook event name.
    pub fn budget_for(self, event: &str) -> u64 {
        if event == "SessionStart" {
            self.session_start_ms
        } else {
            self.tool_ms
        }
    }
}

/// Aggregated 7-day latency summary for a hook whose p95 exceeded its budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookBudgetBreach {
    pub hook: String,
    pub event: String,
    pub sessions: u64,
    pub calls: u64,
    pub total_ms: u64,
    pub p95_ms: u64,
    pub max_ms: u64,
    pub budget_ms: u64,
}

/// The state subdirectory that holds each session's times file.
pub const KIND: &str = "hooktime";

/// A session's times file is read up to this size; past it the rollup is
/// skipped rather than holding `SessionEnd` open. At ~40 bytes a line that is
/// over 200k hook runs.
const MAX_TIMES_BYTES: u64 = 8 * 1024 * 1024;

fn times_path(state_dir: &Path, session_id: &str) -> Option<PathBuf> {
    common::is_safe_session_id(session_id)
        .then(|| state_dir.join(KIND).join(session_id).join("times"))
}

pub(crate) fn enabled() -> bool {
    std::env::var("CADENCE_HOOK_TIMING_ROLLUP").as_deref() != Ok("0")
}

/// The logger that folds the file in. Its own run ends after the fold, so
/// its time could only recreate the directory it just removed.
const ROLLUP_HOOK: &str = "log-session";

/// Format one hook timing line when valid and eligible, or `None` when skipped.
pub(crate) fn format_line(hook: &str, event: &str, elapsed_ms: u128) -> Option<String> {
    if hook == ROLLUP_HOOK || [hook, event].iter().any(|s| s.contains(['\t', '\n'])) {
        return None;
    }
    Some(format!("{hook}\t{event}\t{elapsed_ms}\n"))
}

/// Write pre-formatted timing lines to `<state_dir>/hooktime/<session_id>/times`
/// in one open + `write_all` (`0600`, `O_NOFOLLOW`).
pub(crate) fn append_lines(state_dir: &Path, session_id: &str, lines: &str) {
    if lines.is_empty() {
        return;
    }
    let Some(path) = times_path(state_dir, session_id) else {
        return;
    };
    if let Some(dir) = path.parent()
        && common::create_private_dir(dir).is_err()
    {
        return;
    }
    if let Ok(mut file) =
        cadence_hooks_core::paths::open_append_private_nofollow(&path, true, false)
    {
        let _ = file.write_all(lines.as_bytes());
    }
}

/// Append one hook run. A name with a tab or newline is skipped, so a line
/// always splits into three fields.
pub fn record(state_dir: &Path, session_id: &str, hook: &str, event: &str, elapsed_ms: u128) {
    if !enabled() {
        return;
    }
    if let Some(line) = format_line(hook, event, elapsed_ms) {
        append_lines(state_dir, session_id, &line);
    }
}

/// The session's `hookTime` block, or `None` when nothing was recorded or
/// the rollup is off. Checking here too means a switch turned off mid-session
/// still leaves the row without `hookTime`.
pub fn rollup(state_dir: &Path, session_id: &str) -> Option<Value> {
    if !enabled() {
        return None;
    }
    let path = times_path(state_dir, session_id)?;
    let text = cadence_hooks_core::paths::read_capped(&path, MAX_TIMES_BYTES)?;
    rollup_text(&text)
}

/// Pure half of [`rollup`]: per hook, its event, run count, total, p50, p95
/// and max in milliseconds, plus the session totals. Bad lines are skipped.
pub fn rollup_text(text: &str) -> Option<Value> {
    let mut by_hook: BTreeMap<&str, (&str, Vec<u64>)> = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split('\t');
        let (Some(hook), Some(event), Some(ms), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(ms) = ms.parse::<u64>() else {
            continue;
        };
        if hook.is_empty() {
            continue;
        }
        by_hook
            .entry(hook)
            .or_insert((event, Vec::new()))
            .1
            .push(ms);
    }
    if by_hook.is_empty() {
        return None;
    }
    let (mut calls, mut total) = (0u64, 0u64);
    let mut hooks = Map::new();
    for (hook, (event, mut times)) in by_hook {
        times.sort_unstable();
        let sum = times.iter().fold(0u64, |a, t| a.saturating_add(*t));
        calls += times.len() as u64;
        total = total.saturating_add(sum);
        hooks.insert(
            hook.to_string(),
            json!({
                "event": event,
                "calls": times.len(),
                "totalMs": sum,
                "p50Ms": percentile(&times, 50),
                "p95Ms": percentile(&times, 95),
                "maxMs": times.last().copied().unwrap_or(0),
            }),
        );
    }
    Some(json!({"calls": calls, "totalMs": total, "byHook": hooks}))
}

/// Nearest-rank percentile of sorted, non-empty `times`.
fn percentile(times: &[u64], pct: usize) -> u64 {
    let rank = (pct * times.len()).div_ceil(100).max(1);
    times[rank.min(times.len()) - 1]
}

/// Scan `<metrics_dir>/sessions.jsonl` (and rotated segments) over `window`
/// ending at `now`, returning hooks whose 7-day p95 exceeds `budgets`.
///
/// Strictly fail-open (ADR-0001): missing/unreadable files or malformed rows
/// return an empty list.
pub fn recent_budget_breaches(
    metrics_dir: &Path,
    window: Duration,
    now: SystemTime,
    budgets: LatencyBudgets,
) -> Vec<HookBudgetBreach> {
    let cutoff =
        jiff::Timestamp::try_from(now.checked_sub(window).unwrap_or(SystemTime::UNIX_EPOCH))
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    let cutoff_str = cutoff.to_string();
    let Some(contents) =
        common::read_ledger_since(&metrics_dir.join("sessions.jsonl"), &cutoff_str)
    else {
        return Vec::new();
    };
    budget_breaches_from_jsonl(&contents, cutoff, budgets)
}

/// Pure half of [`recent_budget_breaches`]: folds `sessions.jsonl` rows at or
/// after `cutoff` and returns hooks whose 95th-percentile session `p95Ms`
/// exceeds their event budget, ordered worst-first by `p95_ms / budget_ms`.
pub fn budget_breaches_from_jsonl(
    jsonl: &str,
    cutoff: jiff::Timestamp,
    budgets: LatencyBudgets,
) -> Vec<HookBudgetBreach> {
    struct Acc {
        sessions: u64,
        calls: u64,
        total_ms: u64,
        max_ms: u64,
        p95s: Vec<u64>,
    }

    let mut by_key: BTreeMap<(String, String), Acc> = BTreeMap::new();

    for line in jsonl.lines() {
        if !line.contains("\"hookTime\"") {
            continue;
        }
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(ts) = row
            .get("ts")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        else {
            continue;
        };
        if ts < cutoff {
            continue;
        }
        let Some(by_hook) = row
            .get("hookTime")
            .and_then(|ht| ht.get("byHook"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        for (hook, stats) in by_hook {
            if hook.is_empty() {
                continue;
            }
            let Some(p95_ms) = stats.get("p95Ms").and_then(Value::as_u64) else {
                continue;
            };
            let calls = stats.get("calls").and_then(Value::as_u64).unwrap_or(0);
            if calls == 0 {
                continue;
            }
            let event = stats
                .get("event")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            let total_ms = stats.get("totalMs").and_then(Value::as_u64).unwrap_or(0);
            let max_ms = stats.get("maxMs").and_then(Value::as_u64).unwrap_or(p95_ms);
            let acc = by_key
                .entry((hook.clone(), event.to_string()))
                .or_insert_with(|| Acc {
                    sessions: 0,
                    calls: 0,
                    total_ms: 0,
                    max_ms: 0,
                    p95s: Vec::new(),
                });
            acc.sessions = acc.sessions.saturating_add(1);
            acc.calls = acc.calls.saturating_add(calls);
            acc.total_ms = acc.total_ms.saturating_add(total_ms);
            acc.max_ms = acc.max_ms.max(max_ms);
            acc.p95s.push(p95_ms);
        }
    }

    let mut breaches = Vec::new();
    for ((hook, event), mut acc) in by_key {
        if acc.p95s.is_empty() {
            continue;
        }
        acc.p95s.sort_unstable();
        let p95_ms = percentile(&acc.p95s, 95);
        let budget_ms = budgets.budget_for(&event);
        if p95_ms > budget_ms {
            breaches.push(HookBudgetBreach {
                hook,
                event,
                sessions: acc.sessions,
                calls: acc.calls,
                total_ms: acc.total_ms,
                p95_ms,
                max_ms: acc.max_ms,
                budget_ms,
            });
        }
    }

    // Worst-first by p95/budget ratio (cross-multiplied to avoid floats),
    // then higher p95, higher total drag, then deterministic hook name.
    breaches.sort_by(|a, b| {
        (u128::from(b.p95_ms) * u128::from(a.budget_ms))
            .cmp(&(u128::from(a.p95_ms) * u128::from(b.budget_ms)))
            .then(b.p95_ms.cmp(&a.p95_ms))
            .then(b.total_ms.cmp(&a.total_ms))
            .then(a.hook.cmp(&b.hook))
    });
    breaches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolls_up_per_hook_with_percentiles() {
        let mut text = String::new();
        for ms in 1..=20 {
            text.push_str(&format!("terminology\tPreToolUse\t{ms}\n"));
        }
        text.push_str("log-skill\tlogger\t7\n");
        text.push_str("bad line\n");
        text.push_str("a\tb\tnot-a-number\n");
        text.push_str("a\tb\t3\textra\n");
        let got = rollup_text(&text).expect("rows");
        assert_eq!(got["calls"], 21);
        assert_eq!(got["totalMs"], 210 + 7);
        let t = &got["byHook"]["terminology"];
        assert_eq!(t["event"], "PreToolUse");
        assert_eq!(t["calls"], 20);
        assert_eq!(
            (t["p50Ms"].clone(), t["p95Ms"].clone()),
            (json!(10), json!(19))
        );
        assert_eq!(t["maxMs"], 20);
        assert_eq!(got["byHook"]["log-skill"]["p95Ms"], 7);
        assert_eq!(rollup_text("junk\n"), None);
    }

    #[test]
    fn records_and_rolls_up_from_state() {
        let tmp = tempfile::tempdir().unwrap();
        let _guard = common::ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // SAFETY: serialized by ENV_LOCK.
        unsafe { std::env::remove_var("CADENCE_HOOK_TIMING_ROLLUP") };
        record(tmp.path(), "s1", "git-safety", "PreToolUse", 12);
        record(tmp.path(), "s1", "git-safety", "PreToolUse", 30);
        record(tmp.path(), "../x", "git-safety", "PreToolUse", 99);
        record(tmp.path(), "s1", "bad\thook", "PreToolUse", 99);
        let got = rollup(tmp.path(), "s1").expect("rolled up");
        assert_eq!(got["byHook"]["git-safety"]["totalMs"], 42);
        assert_eq!(got["calls"], 2);
        assert!(!tmp.path().join("x").exists());

        // SAFETY: serialized by ENV_LOCK.
        unsafe { std::env::set_var("CADENCE_HOOK_TIMING_ROLLUP", "0") };
        record(tmp.path(), "s2", "git-safety", "PreToolUse", 5);
        // SAFETY: serialized by ENV_LOCK.
        unsafe { std::env::remove_var("CADENCE_HOOK_TIMING_ROLLUP") };
        assert_eq!(rollup(tmp.path(), "s2"), None, "opted out");

        // Turned off after runs were recorded: the fold still reports nothing.
        // SAFETY: serialized by ENV_LOCK.
        unsafe { std::env::set_var("CADENCE_HOOK_TIMING_ROLLUP", "0") };
        let folded = rollup(tmp.path(), "s1");
        // SAFETY: serialized by ENV_LOCK.
        unsafe { std::env::remove_var("CADENCE_HOOK_TIMING_ROLLUP") };
        assert_eq!(folded, None, "opted out at the fold");
    }

    #[cfg(unix)]
    #[test]
    fn state_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let _guard = common::ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // SAFETY: serialized by ENV_LOCK.
        unsafe { std::env::remove_var("CADENCE_HOOK_TIMING_ROLLUP") };
        record(tmp.path(), "s1", "git-safety", "PreToolUse", 12);
        let file = times_path(tmp.path(), "s1").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(file.parent().unwrap()), 0o700);
    }

    #[test]
    fn budget_breaches_flags_hooks_over_event_budget_and_skips_old_rows() {
        let cutoff: jiff::Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
        let jsonl = [
            // Older than cutoff: ignored even though p95 is huge.
            r#"{"ts":"2026-11-20T00:00:00Z","hookTime":{"calls":5,"totalMs":9000,"byHook":{"old-hook":{"event":"PreToolUse","calls":5,"totalMs":9000,"p50Ms":1800,"p95Ms":2000,"maxMs":2000}}}}"#,
            // Tool hook over 500ms budget, SessionStart under 1500ms budget, fast tool hook.
            r#"{"ts":"2026-12-02T12:00:00Z","hookTime":{"calls":25,"totalMs":14500,"byHook":{"slow-tool":{"event":"PreToolUse","calls":20,"totalMs":12000,"p50Ms":500,"p95Ms":750,"maxMs":900},"start":{"event":"SessionStart","calls":1,"totalMs":1100,"p50Ms":1100,"p95Ms":1100,"maxMs":1100},"fast-tool":{"event":"PostToolUse","calls":4,"totalMs":40,"p50Ms":10,"p95Ms":15,"maxMs":15}}}}"#,
            // SessionStart over 1500ms budget.
            r#"{"ts":"2026-12-03T12:00:00Z","hookTime":{"calls":1,"totalMs":2200,"byHook":{"heavy-start":{"event":"SessionStart","calls":1,"totalMs":2200,"p50Ms":2200,"p95Ms":2200,"maxMs":2200}}}}"#,
            // Malformed line and row without hookTime: skipped fail-open.
            "{not valid json",
            r#"{"ts":"2026-12-03T13:00:00Z","sessionId":"s-no-hooktime"}"#,
        ]
        .join("\n");

        let got = budget_breaches_from_jsonl(&jsonl, cutoff, LatencyBudgets::default());
        assert_eq!(got.len(), 2, "expected 2 breaches: {got:?}");
        // slow-tool: 750/500 = 1.50x; heavy-start: 2200/1500 = 1.466x -> slow-tool first.
        assert_eq!(got[0].hook, "slow-tool");
        assert_eq!(got[0].event, "PreToolUse");
        assert_eq!(got[0].p95_ms, 750);
        assert_eq!(got[0].budget_ms, 500);
        assert_eq!(got[0].calls, 20);
        assert_eq!(got[0].total_ms, 12000);
        assert_eq!(got[1].hook, "heavy-start");
        assert_eq!(got[1].event, "SessionStart");
        assert_eq!(got[1].p95_ms, 2200);
        assert_eq!(got[1].budget_ms, 1500);
    }

    #[test]
    fn recent_budget_breaches_fails_open_when_metrics_dir_missing() {
        let missing = Path::new("/nonexistent/cadence-metrics-dir-1742");
        let got = recent_budget_breaches(
            missing,
            Duration::from_secs(7 * 86_400),
            SystemTime::now(),
            LatencyBudgets::default(),
        );
        assert!(got.is_empty());
    }
}
