//! Per-hook, per-day allow counters as the denominator for deny and nudge rates
//! (cameronsjo/cadence-hooks#1603).
//!
//! Recording every `Allow` as a JSONL row would multiply ledger volume by
//! orders of magnitude. Instead, the dispatch seam increments a one-byte-per-allow
//! counter at `<metrics_dir>/state/allow-counts/<YYYY-MM-DD>/<hook>` via
//! `O_APPEND | O_NOFOLLOW` (mode `0600` inside a `0700` directory). Two
//! concurrent hooks each append one byte atomically, so no increment is lost and
//! the hot path never reads or locks.
//!
//! When `metrics rotate` runs, every completed UTC day (`< today`) is folded
//! into `<metrics_dir>/rollups/hook-calls-daily.jsonl` (one compact JSON line
//! per `(day, hook)`: `{"schemaVersion":1,"day":"...","hook":"...","allows":N}`)
//! and the completed day's state directory is removed only after `sync_all()`.
//! Today's live directory stays in place for concurrent appenders.
//!
//! Every step fails open (ADR-0001) and carries only the UTC day and canonical
//! registry hook name — never a command, path, repo, or session id.

use crate::common;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

/// State subdirectory under `<metrics_dir>/state/` holding per-day counter dirs.
pub const KIND: &str = "allow-counts";
/// Daily rollup ledger under `<metrics_dir>/rollups/`.
pub const HOOK_CALLS_ROLLUP: &str = "hook-calls-daily.jsonl";
/// Maximum bytes read from `rollups/hook-calls-daily.jsonl`.
const MAX_ROLLUP_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum hook name length accepted as a counter filename.
const MAX_HOOK_NAME_LEN: usize = 128;

/// True when `day` is a valid `YYYY-MM-DD` ASCII calendar date.
pub fn is_safe_day(day: &str) -> bool {
    let b = day.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
        && day.parse::<jiff::civil::Date>().is_ok()
}

/// True when `hook` is a safe canonical hook name (`[A-Za-z0-9_-]`, 1..=128).
fn is_safe_hook(hook: &str) -> bool {
    !hook.is_empty()
        && hook.len() <= MAX_HOOK_NAME_LEN
        && hook
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Format a Unix epoch second as a UTC `YYYY-MM-DD` date string.
pub fn utc_day_from_unix(unix_secs: i64) -> String {
    jiff::Timestamp::from_second(unix_secs)
        .unwrap_or_else(|_| jiff::Timestamp::now())
        .to_zoned(jiff::tz::TimeZone::UTC)
        .date()
        .to_string()
}

/// Current UTC date as `YYYY-MM-DD`.
pub fn utc_today() -> String {
    jiff::Timestamp::now()
        .to_zoned(jiff::tz::TimeZone::UTC)
        .date()
        .to_string()
}

fn day_dir(state_dir: &Path, day: &str) -> Option<PathBuf> {
    is_safe_day(day).then(|| state_dir.join(KIND).join(day))
}

/// Append-only, `0600`, never through a symlink.
fn open_counter(path: &Path) -> std::io::Result<std::fs::File> {
    cadence_hooks_core::paths::open_append_private_nofollow(path, true, false)
}

/// Increment today's allow counter for `hook` under the resolved metrics dir.
/// Fail-open: any I/O error is a no-op.
pub fn record(hook: &str) {
    let dir = common::metrics_dir();
    record_in(&dir.join("state"), &utc_today(), hook);
}

/// Increment the allow counter for `(day, hook)` under `state_dir`.
/// Fail-open: unsafe names, symlinks, and I/O errors are ignored.
pub fn record_in(state_dir: &Path, day: &str, hook: &str) {
    record_many_in(state_dir, day, &[(hook, 1)]);
}

/// Flush multiple `(hook, count)` allow increments for `day` under `state_dir`,
/// creating the day directory once and issuing one `write_all` per hook.
pub(crate) fn record_many_in(state_dir: &Path, day: &str, counts: &[(&str, usize)]) {
    if counts.is_empty() {
        return;
    }
    let Some(dir) = day_dir(state_dir, day) else {
        return;
    };
    let mut created = false;
    for &(hook, count) in counts {
        if count == 0 || !is_safe_hook(hook) {
            continue;
        }
        if !created {
            if common::create_private_dir(&dir).is_err() {
                return;
            }
            created = true;
        }
        if let Ok(mut file) = open_counter(&dir.join(hook)) {
            let dots = vec![b'.'; count];
            let _ = file.write_all(&dots);
        }
    }
}

/// Read per-hook allow counts for one UTC day from live state. Symlinks and
/// zero-byte files are skipped.
pub fn read_day(state_dir: &Path, day: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let Some(dir) = day_dir(state_dir, day) else {
        return out;
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let hook = name.to_string_lossy();
        if !is_safe_hook(&hook) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.is_file() && meta.len() > 0 {
            out.insert(hook.into_owned(), meta.len());
        }
    }
    out
}

/// Sorted `YYYY-MM-DD` directories currently present under `<state_dir>/allow-counts/`.
pub fn list_days(state_dir: &Path) -> Vec<String> {
    let root = state_dir.join(KIND);
    let Ok(entries) = std::fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut days: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            (is_safe_day(&name) && e.file_type().is_ok_and(|t| t.is_dir())).then_some(name)
        })
        .collect();
    days.sort();
    days
}

/// Existing `(day, hook)` keys already written to `rollups/hook-calls-daily.jsonl`,
/// so a crash/retry never duplicates a rollup row.
fn existing_rollup_keys(rollup_path: &Path) -> BTreeSet<(String, String)> {
    let mut seen = BTreeSet::new();
    let Some(text) = cadence_hooks_core::paths::read_capped(rollup_path, MAX_ROLLUP_BYTES) else {
        return seen;
    };
    for line in text.lines() {
        let Ok(row) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let (Some(day), Some(hook)) = (
            row.get("day").and_then(Value::as_str),
            row.get("hook").and_then(Value::as_str),
        ) else {
            continue;
        };
        seen.insert((day.to_string(), hook.to_string()));
    }
    seen
}

/// Roll up every completed UTC day (`< today`) under `<metrics_dir>/state/allow-counts/`
/// into `<metrics_dir>/rollups/hook-calls-daily.jsonl`, then remove each rolled-up
/// day's state directory. Returns the number of completed day directories rolled up.
pub fn rollup_completed_days(metrics_dir: &Path, today: &str) -> std::io::Result<usize> {
    if !is_safe_day(today) {
        return Ok(0);
    }
    let state_dir = metrics_dir.join("state");
    let completed: Vec<String> = list_days(&state_dir)
        .into_iter()
        .filter(|d| d.as_str() < today)
        .collect();
    if completed.is_empty() {
        return Ok(0);
    }

    let rollups_dir = metrics_dir.join("rollups");
    common::create_private_dir(&rollups_dir)?;
    let rollup_path = rollups_dir.join(HOOK_CALLS_ROLLUP);
    let mut seen = existing_rollup_keys(&rollup_path);
    let mut rolled_days = 0usize;

    for day in completed {
        let counts = read_day(&state_dir, &day);
        let mut out = String::new();
        let mut new_keys = Vec::new();
        for (hook, allows) in counts {
            let key = (day.clone(), hook.clone());
            if seen.contains(&key) {
                continue;
            }
            let row = json!({
                "schemaVersion": 1,
                "day": day,
                "hook": hook,
                "allows": allows,
            });
            out.push_str(&row.to_string());
            out.push('\n');
            new_keys.push(key);
        }
        if !out.is_empty() {
            let mut file = common::open_ledger(&rollup_path)?;
            if ends_mid_line(&rollup_path, file.metadata()?.len())? {
                out.insert(0, '\n');
            }
            file.write_all(out.as_bytes())?;
            file.sync_all()?;
            for key in new_keys {
                seen.insert(key);
            }
        }
        if let Some(dir) = day_dir(&state_dir, &day) {
            let _ = std::fs::remove_dir_all(dir);
        }
        rolled_days += 1;
    }

    Ok(rolled_days)
}

fn ends_mid_line(path: &Path, len: u64) -> std::io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};
    if len == 0 {
        return Ok(false);
    }
    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] != b'\n')
}

/// Combined per-`(day, hook)` allow counts from `rollups/hook-calls-daily.jsonl`
/// plus live `state/allow-counts/<day>/<hook>` (deduplicated by `(day, hook)` so
/// an interrupted delete never double-counts). When `since_day` is `Some(d)`,
/// only days `>= d` are returned.
pub fn daily_allows(
    metrics_dir: &Path,
    since_day: Option<&str>,
) -> BTreeMap<(String, String), u64> {
    let mut out = BTreeMap::new();
    let in_window = |day: &str| since_day.is_none_or(|s| day >= s);

    let rollup_path = metrics_dir.join("rollups").join(HOOK_CALLS_ROLLUP);
    if let Some(text) = cadence_hooks_core::paths::read_capped(&rollup_path, MAX_ROLLUP_BYTES) {
        for line in text.lines() {
            let Ok(row) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let (Some(day), Some(hook), Some(allows)) = (
                row.get("day").and_then(Value::as_str),
                row.get("hook").and_then(Value::as_str),
                row.get("allows").and_then(Value::as_u64),
            ) else {
                continue;
            };
            if is_safe_day(day) && is_safe_hook(hook) && in_window(day) {
                out.insert((day.to_string(), hook.to_string()), allows);
            }
        }
    }

    let state_dir = metrics_dir.join("state");
    for day in list_days(&state_dir) {
        if !in_window(&day) {
            continue;
        }
        for (hook, allows) in read_day(&state_dir, &day) {
            out.entry((day.clone(), hook)).or_insert(allows);
        }
    }

    out
}

/// Compute a hook's fire rate (`fires / (fires + allows)`), or `None` when
/// total calls is zero.
pub fn fire_rate(fires: u64, allows: u64) -> Option<f64> {
    let total = fires.saturating_add(allows);
    (total > 0).then_some(fires as f64 / total as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_reads_per_hook_per_day_counts() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        record_in(&state, "2026-11-20", "git-safety");
        record_in(&state, "2026-11-20", "git-safety");
        record_in(&state, "2026-11-20", "terminology");
        record_in(&state, "2026-11-21", "git-safety");

        let day1 = read_day(&state, "2026-11-20");
        assert_eq!(day1.get("git-safety"), Some(&2));
        assert_eq!(day1.get("terminology"), Some(&1));

        let day2 = read_day(&state, "2026-11-21");
        assert_eq!(day2.get("git-safety"), Some(&1));
        assert_eq!(list_days(&state), vec!["2026-11-20", "2026-11-21"]);
    }

    #[test]
    fn concurrent_allows_lose_no_increment() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let state = state.clone();
                std::thread::spawn(move || {
                    for _ in 0..4 {
                        record_in(&state, "2026-11-20", "git-safety");
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(read_day(&state, "2026-11-20").get("git-safety"), Some(&64));
    }

    #[test]
    fn unsafe_day_and_hook_names_write_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        record_in(&state, "../escape", "git-safety");
        record_in(&state, "2026-99-99", "git-safety");
        record_in(&state, "2026-11-20", "../escape");
        record_in(&state, "2026-11-20", "");
        record_in(&state, "2026-11-20", "a/b");
        assert!(!state.join(KIND).exists());
    }

    #[cfg(unix)]
    #[test]
    fn counter_dir_and_file_are_private_and_refuse_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        record_in(&state, "2026-11-20", "git-safety");

        let dir = state.join(KIND).join("2026-11-20");
        let file = dir.join("git-safety");
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Symlink target must not be written through or counted.
        let target = tmp.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("sym-hook")).unwrap();
        record_in(&state, "2026-11-20", "sym-hook");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert!(!read_day(&state, "2026-11-20").contains_key("sym-hook"));
    }

    #[test]
    fn rollup_folds_completed_days_keeps_today_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        record_in(&state, "2026-11-18", "git-safety");
        record_in(&state, "2026-11-18", "git-safety");
        record_in(&state, "2026-11-18", "terminology");
        record_in(&state, "2026-11-19", "git-safety");
        record_in(&state, "2026-11-20", "git-safety"); // today — must stay live

        let rolled = rollup_completed_days(tmp.path(), "2026-11-20").unwrap();
        assert_eq!(rolled, 2);

        // Completed days removed from state; today preserved.
        assert_eq!(list_days(&state), vec!["2026-11-20"]);

        // Rollup file has 3 rows.
        let rollup_path = tmp.path().join("rollups").join(HOOK_CALLS_ROLLUP);
        let text = std::fs::read_to_string(&rollup_path).unwrap();
        assert_eq!(text.lines().count(), 3, "{text}");

        // Second run on the same day is a no-op; re-creating an already-rolled
        // day does not duplicate rows.
        assert_eq!(rollup_completed_days(tmp.path(), "2026-11-20").unwrap(), 0);
        record_in(&state, "2026-11-18", "git-safety");
        assert_eq!(rollup_completed_days(tmp.path(), "2026-11-20").unwrap(), 1);
        let text2 = std::fs::read_to_string(&rollup_path).unwrap();
        assert_eq!(text2.lines().count(), 3, "{text2}");

        // Combined query returns both rolled-up days and live today, and
        // computes nudge rate (nudges / (nudges + allows)) for the 30-day window.
        let all = daily_allows(tmp.path(), Some("2026-10-22"));
        assert_eq!(
            all.get(&("2026-11-18".into(), "git-safety".into())),
            Some(&2)
        );
        assert_eq!(
            all.get(&("2026-11-18".into(), "terminology".into())),
            Some(&1)
        );
        assert_eq!(
            all.get(&("2026-11-19".into(), "git-safety".into())),
            Some(&1)
        );
        assert_eq!(
            all.get(&("2026-11-20".into(), "git-safety".into())),
            Some(&1)
        );

        // 2 nudges + 2 allows = 4 calls -> 0.50 nudge rate.
        let rate = fire_rate(
            2,
            *all.get(&("2026-11-18".into(), "git-safety".into()))
                .unwrap(),
        )
        .expect("non-zero denominator");
        assert!((rate - 0.5).abs() < 1e-9);
        assert_eq!(fire_rate(0, 0), None);
    }
}
