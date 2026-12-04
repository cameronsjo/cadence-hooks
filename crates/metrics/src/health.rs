//! Version/schema skew detection and daily `health.jsonl` telemetry snapshot
//! (cameronsjo/cadence-hooks#1741).
//!
//! Checks three silent-drift signals over the trailing 7-day window:
//! 1. Dominant `schemaVersion` written to `sessions.jsonl`, `commits.jsonl`,
//!    and `subagents.jsonl` vs. `common::TOKEN_RECORD_SCHEMA_VERSION`.
//! 2. `version_mismatch` and `schema_drift` rows in `failopen.jsonl` for the
//!    currently installed `binaryVersion`.
//! 3. Distinct `unpricedModels` seen across `sessions.jsonl`, `commits.jsonl`,
//!    and `subagents.jsonl`.
//!
//! Emits at most one snapshot per 24h to `<metrics_dir>/health.jsonl` (strictly
//! fail-open, `0600`, no symlink) and produces a single actionable SessionStart
//! notice only when `status == "warn"` (completely silent when healthy).

use crate::common;
use cadence_hooks_core::CheckResult;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

/// Daily health snapshot ledger under `<metrics_dir>/`.
pub const HEALTH_LEDGER: &str = "health.jsonl";
/// Schema version of `health.jsonl` rows.
pub const HEALTH_SCHEMA_VERSION: u32 = 1;
/// State marker gating `health.jsonl` snapshot writes to at most once per 24h.
pub const HEALTH_STATE_MARKER: &str = "health.last";
/// State marker gating the SessionStart health warning to at most once per 24h.
pub const HEALTH_WARN_MARKER: &str = "health_warn.last";
/// Rolling inspection window: 7 days.
pub const WINDOW_SECS: i64 = 7 * 86_400;
/// Minimum interval between daily health snapshots / SessionStart notices: 24h.
pub const SNAPSHOT_INTERVAL_SECS: i64 = 86_400;
/// Default upgrade command named in the single-line SessionStart notice.
pub const DEFAULT_UPGRADE_CMD: &str = "brew update && brew upgrade cadence-hooks";
/// Cap bytes read per ledger tail when evaluating health.
const MAX_READ_BYTES: usize = 8 * 1024 * 1024;
/// Future timestamp slack (5 minutes) for benign clock jitter.
const FUTURE_SLACK_SECS: i64 = 300;

/// Ledgers checked for dominant `schemaVersion` and `unpricedModels`.
const TOKEN_LEDGERS: [(&str, &str); 3] = [
    ("sessions", "sessions.jsonl"),
    ("commits", "commits.jsonl"),
    ("subagents", "subagents.jsonl"),
];

/// Overall health verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    Ok,
    Warn,
}

/// One daily telemetry health snapshot (`health.jsonl` row & `doctor --json` payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthSnapshot {
    pub schema_version: u32,
    pub ts: String,
    pub binary_version: String,
    pub schema_versions_seen: BTreeMap<String, u32>,
    pub unpriced_model_count: u64,
    pub failopen_counts: BTreeMap<String, u64>,
    pub status: HealthStatus,
}

impl HealthSnapshot {
    /// Ledgers whose dominant 7-day `schemaVersion` is strictly below the
    /// binary's current `TOKEN_RECORD_SCHEMA_VERSION`.
    pub fn stale_schema_ledgers(&self) -> Vec<(&str, u32)> {
        self.schema_versions_seen
            .iter()
            .filter(|&(_, &v)| v < common::TOKEN_RECORD_SCHEMA_VERSION)
            .map(|(k, &v)| (k.as_str(), v))
            .collect()
    }
}

/// Evaluate version/schema skew and telemetry health under `metrics_dir` for
/// the trailing 7-day window ending at `now_unix`. Pure read-only inspection.
pub fn evaluate(metrics_dir: &Path, binary_version: &str, now_unix: i64) -> HealthSnapshot {
    let cutoff = now_unix.saturating_sub(WINDOW_SECS);
    let upper = now_unix.saturating_add(FUTURE_SLACK_SECS);

    let mut schema_versions_seen: BTreeMap<String, u32> = BTreeMap::new();
    let mut unpriced_models: BTreeSet<String> = BTreeSet::new();

    for (name, file) in TOKEN_LEDGERS {
        let Some(text) = read_tail(&metrics_dir.join(file)) else {
            continue;
        };
        let mut version_counts: BTreeMap<u32, u64> = BTreeMap::new();
        for line in text.lines() {
            let Ok(row) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if !row_in_window(&row, cutoff, upper) {
                continue;
            }
            if let Some(v) = row
                .get("schemaVersion")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
            {
                *version_counts.entry(v).or_default() += 1;
            }
            if let Some(models) = row.get("unpricedModels").and_then(Value::as_array) {
                for m in models.iter().filter_map(Value::as_str) {
                    if !m.is_empty() {
                        unpriced_models.insert(m.to_string());
                    }
                }
            }
        }
        // Dominant schemaVersion: highest count; ties break toward the lowest
        // version so stale rows are never hidden by a tie.
        if let Some((&dominant, _)) = version_counts
            .iter()
            .max_by(|(v1, c1), (v2, c2)| c1.cmp(c2).then_with(|| v2.cmp(v1)))
        {
            schema_versions_seen.insert(name.to_string(), dominant);
        }
    }

    let mut failopen_counts: BTreeMap<String, u64> = BTreeMap::new();
    failopen_counts.insert("version_mismatch".to_string(), 0);
    failopen_counts.insert("schema_drift".to_string(), 0);

    if let Some(text) = read_tail(&metrics_dir.join("failopen.jsonl")) {
        for line in text.lines() {
            let Ok(row) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if !row_in_window(&row, cutoff, upper) {
                continue;
            }
            let row_ver = row
                .get("binaryVersion")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if row_ver != binary_version {
                continue;
            }
            if let Some(reason) = row.get("reason").and_then(Value::as_str)
                && let Some(slot) = failopen_counts.get_mut(reason)
            {
                *slot = slot.saturating_add(1);
            }
        }
    }

    let has_stale_schema = schema_versions_seen
        .values()
        .any(|&v| v < common::TOKEN_RECORD_SCHEMA_VERSION);
    let has_failopen = failopen_counts.values().any(|&c| c > 0);
    let unpriced_model_count = unpriced_models.len() as u64;
    let status = if has_stale_schema || has_failopen || unpriced_model_count > 0 {
        HealthStatus::Warn
    } else {
        HealthStatus::Ok
    };

    let ts = jiff::Timestamp::from_second(now_unix)
        .unwrap_or_else(|_| jiff::Timestamp::now())
        .to_string();

    HealthSnapshot {
        schema_version: HEALTH_SCHEMA_VERSION,
        ts,
        binary_version: binary_version.to_string(),
        schema_versions_seen,
        unpriced_model_count,
        failopen_counts,
        status,
    }
}

/// Emit `snapshot` to `<metrics_dir>/health.jsonl` at most once per 24h.
/// Skips silently when `metrics_dir` holds no watched ledgers yet or on any
/// I/O error (strictly fail-open). Returns `true` when a row was written.
pub fn emit_daily_snapshot(metrics_dir: &Path, snapshot: &HealthSnapshot, now_unix: i64) -> bool {
    let any_ledger = TOKEN_LEDGERS
        .iter()
        .any(|(_, file)| metrics_dir.join(file).is_file())
        || metrics_dir.join("failopen.jsonl").is_file();
    if !any_ledger {
        return false;
    }
    let state_dir = metrics_dir.join("state");
    let marker = state_dir.join(HEALTH_STATE_MARKER);
    if marker_is_fresh(&marker, now_unix) {
        return false;
    }
    let Ok(mut line) = serde_json::to_string(snapshot) else {
        return false;
    };
    line.push('\n');
    let Ok(mut file) = common::open_ledger(metrics_dir.join(HEALTH_LEDGER)) else {
        return false;
    };
    if file.write_all(line.as_bytes()).is_err() {
        return false;
    }
    let _ = write_marker(&state_dir, &marker, now_unix);
    true
}

/// Build the single-line SessionStart notice for `snapshot`, or `None` when
/// healthy (`HealthStatus::Ok`).
pub fn session_start_notice(snapshot: &HealthSnapshot, upgrade_cmd: &str) -> Option<String> {
    if snapshot.status == HealthStatus::Ok {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    let stale = snapshot.stale_schema_ledgers();
    if !stale.is_empty() {
        let desc: Vec<String> = stale
            .into_iter()
            .map(|(ledger, v)| format!("{ledger}=v{v}"))
            .collect();
        parts.push(format!(
            "stale schema ({}; expected v{})",
            desc.join(", "),
            common::TOKEN_RECORD_SCHEMA_VERSION
        ));
    }
    let vm = snapshot
        .failopen_counts
        .get("version_mismatch")
        .copied()
        .unwrap_or(0);
    let sd = snapshot
        .failopen_counts
        .get("schema_drift")
        .copied()
        .unwrap_or(0);
    if vm > 0 {
        parts.push(format!("{vm} version_mismatch"));
    }
    if sd > 0 {
        parts.push(format!("{sd} schema_drift"));
    }
    if snapshot.unpriced_model_count > 0 {
        parts.push(format!(
            "{} unpriced model(s)",
            snapshot.unpriced_model_count
        ));
    }
    Some(format!(
        "Telemetry health warning: {}. Run: `{upgrade_cmd}`",
        parts.join("; ")
    ))
}

/// SessionStart entrypoint: evaluates health, emits the daily `health.jsonl`
/// snapshot (at most once per 24h), and returns a single-line nudge ONLY when
/// `status == Warn` (gated once per 24h). Completely silent when healthy.
pub fn run_session_start_health(
    metrics_dir: &Path,
    binary_version: &str,
    now_unix: i64,
) -> CheckResult {
    let snapshot = evaluate(metrics_dir, binary_version, now_unix);
    emit_daily_snapshot(metrics_dir, &snapshot, now_unix);
    let Some(notice) = session_start_notice(&snapshot, DEFAULT_UPGRADE_CMD) else {
        return CheckResult::allow();
    };
    let state_dir = metrics_dir.join("state");
    let warn_marker = state_dir.join(HEALTH_WARN_MARKER);
    if marker_is_fresh(&warn_marker, now_unix) {
        return CheckResult::allow();
    }
    let _ = write_marker(&state_dir, &warn_marker, now_unix);
    CheckResult::nudge(notice)
}

fn row_in_window(row: &Value, cutoff: i64, upper: i64) -> bool {
    let ts_str = row
        .get("ts")
        .and_then(Value::as_str)
        .or_else(|| row.get("endTs").and_then(Value::as_str));
    let Some(ts_str) = ts_str else {
        return false;
    };
    let Ok(ts) = ts_str.parse::<jiff::Timestamp>() else {
        return false;
    };
    let sec = ts.as_second();
    sec >= cutoff && sec <= upper
}

fn read_tail(path: &Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let max = MAX_READ_BYTES as u64;
    if len > max {
        file.seek(SeekFrom::End(-(max as i64))).ok()?;
    }
    let mut buf = Vec::new();
    file.take(max).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn marker_is_fresh(marker: &Path, now_unix: i64) -> bool {
    let Ok(text) = std::fs::read_to_string(marker) else {
        return false;
    };
    let Ok(last) = text.trim().parse::<i64>() else {
        return false;
    };
    now_unix >= last && now_unix.saturating_sub(last) < SNAPSHOT_INTERVAL_SECS
}

fn write_marker(state_dir: &Path, marker: &Path, now_unix: i64) -> std::io::Result<()> {
    common::create_private_dir(state_dir)?;
    let mut file = common::open_state_marker(marker, false)?;
    file.write_all(now_unix.to_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::Outcome;

    const NOW: i64 = 1_796_256_000; // 2026-12-03T00:00:00Z
    const RECENT_TS: &str = "2026-12-02T12:00:00Z";
    const OLD_TS: &str = "2026-11-01T00:00:00Z";

    #[test]
    fn healthy_ledgers_produce_ok_and_silent_session_start() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("sessions.jsonl"),
            format!(r#"{{"schemaVersion":3,"ts":"{RECENT_TS}","unpricedModels":[]}}"#),
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("commits.jsonl"),
            format!(r#"{{"schemaVersion":3,"ts":"{RECENT_TS}","unpricedModels":[]}}"#),
        )
        .unwrap();

        let snap = evaluate(tmp.path(), "0.139.0", NOW);
        assert_eq!(snap.status, HealthStatus::Ok);
        assert_eq!(snap.schema_versions_seen.get("sessions"), Some(&3));
        assert_eq!(snap.schema_versions_seen.get("commits"), Some(&3));
        assert_eq!(snap.unpriced_model_count, 0);
        assert_eq!(snap.failopen_counts.get("version_mismatch"), Some(&0));
        assert_eq!(snap.failopen_counts.get("schema_drift"), Some(&0));

        let res = run_session_start_health(tmp.path(), "0.139.0", NOW);
        assert_eq!(res.outcome, Outcome::Allow);
        assert!(res.message.is_none());

        // Daily snapshot written once, second call within 24h is a no-op.
        let health_path = tmp.path().join(HEALTH_LEDGER);
        assert_eq!(
            std::fs::read_to_string(&health_path)
                .unwrap()
                .lines()
                .count(),
            1
        );
        assert!(!emit_daily_snapshot(tmp.path(), &snap, NOW + 3600));
        assert_eq!(
            std::fs::read_to_string(&health_path)
                .unwrap()
                .lines()
                .count(),
            1
        );
        // After 24h, writes again.
        assert!(emit_daily_snapshot(
            tmp.path(),
            &snap,
            NOW + SNAPSHOT_INTERVAL_SECS
        ));
        assert_eq!(
            std::fs::read_to_string(&health_path)
                .unwrap()
                .lines()
                .count(),
            2
        );
    }

    #[test]
    fn stale_schema_failopen_and_unpriced_models_trigger_warn_and_single_line_notice() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("sessions.jsonl"),
            format!(
                "{}\n{}\n",
                format_args!(
                    r#"{{"schemaVersion":2,"ts":"{RECENT_TS}","unpricedModels":["claude-future-9"]}}"#
                ),
                format_args!(
                    r#"{{"schemaVersion":2,"ts":"{RECENT_TS}","unpricedModels":["claude-future-9"]}}"#
                ),
            ),
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("failopen.jsonl"),
            format!(
                "{}\n{}\n{}\n",
                format_args!(
                    r#"{{"schemaVersion":2,"reason":"version_mismatch","binaryVersion":"0.139.0","ts":"{RECENT_TS}"}}"#
                ),
                format_args!(
                    r#"{{"schemaVersion":2,"reason":"schema_drift","binaryVersion":"0.139.0","ts":"{RECENT_TS}"}}"#
                ),
                // Different binary version and old row must be ignored.
                format_args!(
                    r#"{{"schemaVersion":2,"reason":"version_mismatch","binaryVersion":"0.138.0","ts":"{RECENT_TS}"}}"#
                ),
            ),
        )
        .unwrap();
        // Old v1 row outside 7-day window must not taint commits.
        std::fs::write(
            tmp.path().join("commits.jsonl"),
            format!(r#"{{"schemaVersion":1,"ts":"{OLD_TS}"}}"#),
        )
        .unwrap();

        let snap = evaluate(tmp.path(), "0.139.0", NOW);
        assert_eq!(snap.status, HealthStatus::Warn);
        assert_eq!(snap.schema_versions_seen.get("sessions"), Some(&2));
        assert!(!snap.schema_versions_seen.contains_key("commits"));
        assert_eq!(snap.unpriced_model_count, 1);
        assert_eq!(snap.failopen_counts.get("version_mismatch"), Some(&1));
        assert_eq!(snap.failopen_counts.get("schema_drift"), Some(&1));

        let res = run_session_start_health(tmp.path(), "0.139.0", NOW);
        assert_eq!(res.outcome, Outcome::Nudge);
        let msg = res.message.unwrap();
        assert_eq!(msg.lines().count(), 1, "must be a single line: {msg}");
        assert!(msg.contains("sessions=v2"), "{msg}");
        assert!(msg.contains("1 version_mismatch"), "{msg}");
        assert!(msg.contains("1 schema_drift"), "{msg}");
        assert!(msg.contains("1 unpriced model(s)"), "{msg}");
        assert!(msg.contains(DEFAULT_UPGRADE_CMD), "{msg}");

        // Second SessionStart within 24h stays silent.
        let second = run_session_start_health(tmp.path(), "0.139.0", NOW + 3600);
        assert_eq!(second.outcome, Outcome::Allow);
    }

    #[test]
    fn empty_metrics_dir_stays_clean_and_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let res = run_session_start_health(tmp.path(), "0.139.0", NOW);
        assert_eq!(res.outcome, Outcome::Allow);
        assert!(!tmp.path().join(HEALTH_LEDGER).exists());
    }
}
