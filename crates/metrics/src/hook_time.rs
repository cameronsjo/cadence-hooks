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

fn enabled() -> bool {
    std::env::var("CADENCE_HOOK_TIMING_ROLLUP").as_deref() != Ok("0")
}

/// The logger that folds the file in. Its own run ends after the fold, so
/// its time could only recreate the directory it just removed.
const ROLLUP_HOOK: &str = "log-session";

/// Append one hook run. A name with a tab or newline is skipped, so a line
/// always splits into three fields.
pub fn record(state_dir: &Path, session_id: &str, hook: &str, event: &str, elapsed_ms: u128) {
    if !enabled() || hook == ROLLUP_HOOK || [hook, event].iter().any(|s| s.contains(['\t', '\n'])) {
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
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(&path) {
        let _ = file.write_all(format!("{hook}\t{event}\t{elapsed_ms}\n").as_bytes());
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
}
