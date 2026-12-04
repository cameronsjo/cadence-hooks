//! Ledger-health canary for `cadence-hooks doctor` (cameronsjo/cadence-hooks#1740).
//!
//! Surfaces silent telemetry degradations within a rolling window:
//! 1. Core active ledgers (`sessions.jsonl`, `commits.jsonl`, `skills.jsonl`,
//!    `subagents.jsonl`) with zero rows in the window while other core ledgers
//!    received writes.
//! 2. Recent `*.jsonl` writes landing in the legacy `<config_dir>/metrics`
//!    directory while the current `<config_dir>/cadence/metrics` directory is
//!    active (excluding the migration compatibility symlink).
//! 3. Non-empty `unpricedModels` entries in recent `sessions.jsonl` or
//!    `subagents.jsonl` rows.
//!
//! Every check is read-only and fails open on missing or unreadable paths
//! (ADR-0001).

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, SystemTime};

use serde_json::Value;

use crate::common;

/// Core ledgers watched for zero-row flatlines during an active window.
pub const CORE_LEDGERS: &[&str] = &[
    "sessions.jsonl",
    "commits.jsonl",
    "skills.jsonl",
    "subagents.jsonl",
];

/// Ledgers carrying `unpricedModels` arrays checked by the pricing canary.
const PRICED_LEDGERS: &[&str] = &["sessions.jsonl", "subagents.jsonl"];

/// Cap on distinct unpriced model names reported in one finding.
pub const MAX_UNPRICED_MODELS: usize = 10;

/// Structured result of [`scan`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LedgerCanaryReport {
    /// Core ledgers present in `metrics_dir` that had zero rows in the window
    /// while at least one sibling core ledger received writes.
    pub zero_row_ledgers: Vec<String>,
    /// `*.jsonl` filenames in `legacy_dir` modified within the window while
    /// `metrics_dir` is active (and `legacy_dir` is not a symlink to it).
    pub legacy_recent_files: Vec<String>,
    /// Distinct model ids (sorted, sanitized, capped at [`MAX_UNPRICED_MODELS`])
    /// seen in non-empty `unpricedModels` arrays in the window.
    pub unpriced_models: Vec<String>,
    /// Total recent rows in `sessions.jsonl` / `subagents.jsonl` with a
    /// non-empty `unpricedModels` array.
    pub unpriced_rows: u64,
}

impl LedgerCanaryReport {
    /// True when no canary signal fired.
    pub fn is_clean(&self) -> bool {
        self.zero_row_ledgers.is_empty()
            && self.legacy_recent_files.is_empty()
            && self.unpriced_models.is_empty()
    }
}

/// Format the lexicographically-comparable ISO 8601 UTC cutoff for `window`
/// before `now`.
fn window_cutoff(now: SystemTime, window: Duration) -> String {
    let cutoff_ts =
        jiff::Timestamp::try_from(now.checked_sub(window).unwrap_or(SystemTime::UNIX_EPOCH))
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    cutoff_ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Scan `metrics_dir` (and optionally `legacy_dir`) for silent ledger-health
/// degradations within `window` ending at `now`.
pub fn scan(
    metrics_dir: &Path,
    legacy_dir: Option<&Path>,
    window: Duration,
    now: SystemTime,
) -> LedgerCanaryReport {
    let cutoff = window_cutoff(now, window);
    let mut report = LedgerCanaryReport::default();

    // 1. Core ledgers with zero rows in the window while another core ledger
    //    is actively receiving writes.
    let mut active_count = 0usize;
    let mut zero_candidates: Vec<String> = Vec::new();
    for &name in CORE_LEDGERS {
        let path = metrics_dir.join(name);
        let exists = path.exists() || !common::ledger_segments(&path).is_empty();
        if !exists {
            continue;
        }
        let rows = common::read_ledger_since(&path, &cutoff)
            .map(|contents| count_rows_since(&contents, &cutoff))
            .unwrap_or(0);
        if rows > 0 {
            active_count += 1;
        } else {
            zero_candidates.push(name.to_string());
        }
    }
    if active_count > 0 {
        report.zero_row_ledgers = zero_candidates;
    }

    // 2. Recent writes appearing in the legacy metrics dir while the current
    //    metrics dir is active (ignoring a symlink pointing at `metrics_dir`).
    if let Some(legacy) = legacy_dir {
        report.legacy_recent_files = scan_legacy_recent_writes(metrics_dir, legacy, window, now);
    }

    // 3. Non-empty `unpricedModels` in recent `sessions.jsonl` / `subagents.jsonl`.
    let mut models = BTreeSet::new();
    let mut unpriced_rows = 0u64;
    for &name in PRICED_LEDGERS {
        let path = metrics_dir.join(name);
        let Some(contents) = common::read_ledger_since(&path, &cutoff) else {
            continue;
        };
        collect_unpriced(&contents, &cutoff, &mut models, &mut unpriced_rows);
    }
    report.unpriced_models = models.into_iter().take(MAX_UNPRICED_MODELS).collect();
    report.unpriced_rows = unpriced_rows;

    report
}

fn count_rows_since(contents: &str, cutoff: &str) -> u64 {
    contents
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| {
            v.get("ts")
                .and_then(Value::as_str)
                .is_some_and(|ts| ts >= cutoff)
        })
        .count() as u64
}

fn collect_unpriced(
    contents: &str,
    cutoff: &str,
    models: &mut BTreeSet<String>,
    row_count: &mut u64,
) {
    for line in contents.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if !v
            .get("ts")
            .and_then(Value::as_str)
            .is_some_and(|ts| ts >= cutoff)
        {
            continue;
        }
        let Some(arr) = v.get("unpricedModels").and_then(Value::as_array) else {
            continue;
        };
        let mut found_in_row = false;
        for item in arr {
            if let Some(model) = item.as_str()
                && !model.is_empty()
            {
                let safe = common::display_safe_bounded(model, 80);
                if !safe.is_empty() {
                    models.insert(safe);
                    found_in_row = true;
                }
            }
        }
        if found_in_row {
            *row_count += 1;
        }
    }
}

fn scan_legacy_recent_writes(
    metrics_dir: &Path,
    legacy_dir: &Path,
    window: Duration,
    now: SystemTime,
) -> Vec<String> {
    if !metrics_dir.is_dir() || !legacy_dir.is_dir() {
        return Vec::new();
    }
    // Same directory (or a migration symlink pointing at `metrics_dir`) is not
    // a split.
    if let (Ok(a), Ok(b)) = (
        std::fs::canonicalize(metrics_dir),
        std::fs::canonicalize(legacy_dir),
    ) && a == b
    {
        return Vec::new();
    }

    let cutoff_time = now.checked_sub(window).unwrap_or(SystemTime::UNIX_EPOCH);
    let Ok(entries) = std::fs::read_dir(legacy_dir) else {
        return Vec::new();
    };
    let mut recent = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".jsonl") {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if modified >= cutoff_time && modified <= now + Duration::from_secs(60) {
            recent.push(name.to_string());
        }
    }
    recent.sort();
    recent
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);

    fn write_file(dir: &Path, name: &str, body: &str) {
        std::fs::write(dir.join(name), body).unwrap();
    }

    #[test]
    fn missing_dir_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        let report = scan(&dir.path().join("absent"), None, WEEK, SystemTime::now());
        assert!(report.is_clean());
    }

    #[test]
    fn zero_row_ledger_flagged_when_sibling_is_active() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let recent_ts = common::utc_timestamp();
        write_file(
            dir.path(),
            "sessions.jsonl",
            &format!("{{\"ts\":\"{recent_ts}\",\"unpricedModels\":[]}}\n"),
        );
        // Existing core ledger with zero rows in the window (only an old row).
        write_file(
            dir.path(),
            "commits.jsonl",
            "{\"ts\":\"2020-01-01T00:00:00Z\"}\n",
        );
        // Empty core ledger file.
        write_file(dir.path(), "skills.jsonl", "");

        let report = scan(dir.path(), None, WEEK, now);
        assert_eq!(
            report.zero_row_ledgers,
            vec!["commits.jsonl", "skills.jsonl"]
        );
        assert!(report.unpriced_models.is_empty());
        assert!(report.legacy_recent_files.is_empty());
    }

    #[test]
    fn all_quiet_ledgers_do_not_flag_zero_row_split() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "sessions.jsonl",
            "{\"ts\":\"2020-01-01T00:00:00Z\"}\n",
        );
        write_file(dir.path(), "commits.jsonl", "");

        let report = scan(dir.path(), None, WEEK, SystemTime::now());
        assert!(report.zero_row_ledgers.is_empty());
    }

    #[test]
    fn unpriced_models_collected_from_recent_sessions_and_subagents() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let recent_ts = common::utc_timestamp();
        write_file(
            dir.path(),
            "sessions.jsonl",
            &format!(
                "{{\"ts\":\"{recent_ts}\",\"unpricedModels\":[\"claude-new-1\"]}}\n\
                 {{\"ts\":\"2020-01-01T00:00:00Z\",\"unpricedModels\":[\"ancient-model\"]}}\n"
            ),
        );
        write_file(
            dir.path(),
            "subagents.jsonl",
            &format!(
                "{{\"ts\":\"{recent_ts}\",\"unpricedModels\":[\"claude-new-2\",\"claude-new-1\"]}}\n"
            ),
        );

        let report = scan(dir.path(), None, WEEK, now);
        assert_eq!(report.unpriced_models, vec!["claude-new-1", "claude-new-2"]);
        assert_eq!(report.unpriced_rows, 2);
    }

    #[test]
    fn legacy_dir_recent_writes_flagged_unless_symlinked_to_active() {
        let root = tempfile::tempdir().unwrap();
        let active = root.path().join("cadence/metrics");
        let legacy = root.path().join("metrics");
        std::fs::create_dir_all(&active).unwrap();
        std::fs::create_dir_all(&legacy).unwrap();
        write_file(
            &legacy,
            "sessions.jsonl",
            "{\"ts\":\"2026-12-03T00:00:00Z\"}\n",
        );
        write_file(&legacy, "empty.jsonl", "");

        let report = scan(&active, Some(&legacy), WEEK, SystemTime::now());
        assert_eq!(report.legacy_recent_files, vec!["sessions.jsonl"]);

        // Same directory is never a split.
        let same = scan(&active, Some(&active), WEEK, SystemTime::now());
        assert!(same.legacy_recent_files.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_legacy_dir_to_active_is_not_a_split() {
        let root = tempfile::tempdir().unwrap();
        let active = root.path().join("cadence/metrics");
        let legacy = root.path().join("metrics");
        std::fs::create_dir_all(&active).unwrap();
        std::os::unix::fs::symlink(&active, &legacy).unwrap();
        write_file(
            &active,
            "sessions.jsonl",
            "{\"ts\":\"2026-12-03T00:00:00Z\"}\n",
        );

        let report = scan(&active, Some(&legacy), WEEK, SystemTime::now());
        assert!(report.legacy_recent_files.is_empty());
    }
}
