//! Version/schema skew detection and daily `health.jsonl` telemetry snapshot
//! (cameronsjo/cadence-hooks#1741).
//!
//! Checks three silent-drift signals over the trailing 7-day window:
//! 1. A writer still on old code: a `sessions.jsonl`, `commits.jsonl` or
//!    `subagents.jsonl` row whose `schemaVersion` is below
//!    `common::TOKEN_RECORD_SCHEMA_VERSION` and whose `ts` is later than the
//!    newest row at the expected version in the same ledger. Older rows written
//!    before an upgrade never count, so a finished upgrade is silent.
//! 2. `schema_drift` rows in `failopen.jsonl` for the installed
//!    `binaryVersion`. `version_mismatch` rows are counted in the snapshot but
//!    never raise its status: telling a wired skew from a hand-typed subcommand
//!    needs the hooks.json wiring only `doctor` collects, so its existing
//!    `version_mismatch` finding owns that signal.
//! 3. Models listed in a row's `unpricedModels` that the current price table
//!    still cannot price. Each name is re-checked, so an upgrade that ships the
//!    price clears the warning at once.
//!
//! Emits at most one snapshot per 24h to `<metrics_dir>/health.jsonl` (strictly
//! fail-open, `0600`, no symlink) and produces a single SessionStart notice
//! naming `cadence-hooks doctor` only when `status == "warn"` (silent when
//! healthy).

use crate::common;
use crate::prices::Prices;
use cadence_hooks_core::CheckResult;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

/// Daily health snapshot ledger under `<metrics_dir>/`. `warn_stale` leaves it
/// out of its liveness set: the snapshot is written by the alarm itself.
pub const HEALTH_LEDGER: &str = "health.jsonl";
/// Schema version of `health.jsonl` rows.
pub const HEALTH_SCHEMA_VERSION: u32 = 1;
/// State marker gating `health.jsonl` snapshot writes to at most once per 24h.
pub const HEALTH_STATE_MARKER: &str = "health.last";
/// State marker gating the SessionStart health judgment (and so its warning)
/// to at most once per 24h.
pub const HEALTH_WARN_MARKER: &str = "health_warn.last";
/// Rolling inspection window: 7 days.
pub const WINDOW_SECS: i64 = 7 * 86_400;
/// Minimum interval between daily health snapshots / SessionStart notices: 24h.
pub const SNAPSHOT_INTERVAL_SECS: i64 = 86_400;
/// Cap bytes read per ledger tail when evaluating health. A tail, not
/// `common::read_ledger_since`: that reads the whole live file uncapped, and
/// this runs on SessionStart. A window that starts in a rotated segment is
/// judged on its live rows only (fail-open).
const MAX_READ_BYTES: usize = 8 * 1024 * 1024;
/// Future timestamp slack (5 minutes) for benign clock jitter.
const FUTURE_SLACK_SECS: i64 = 300;

/// Ledgers checked for stale-writer `schemaVersion` and `unpricedModels`.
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
    /// Ledger name to the lowest `schemaVersion` written after that ledger's
    /// newest expected-version row: a writer still running old code. Empty when
    /// every writer is current.
    pub stale_writer_schemas: BTreeMap<String, u32>,
    pub unpriced_model_count: u64,
    pub failopen_counts: BTreeMap<String, u64>,
    pub status: HealthStatus,
}

impl HealthSnapshot {
    /// `schema_drift` rows on this binary's version in the window.
    pub fn schema_drift_count(&self) -> u64 {
        self.failopen_counts
            .get("schema_drift")
            .copied()
            .unwrap_or(0)
    }
}

/// Lowest `schemaVersion` below `expected` among `rows` (`(ts, version)`)
/// written strictly after the newest row at `expected` or later. `None` when
/// no row is at the expected version yet (nothing has written since the
/// upgrade) or no older row follows it. Pure.
fn stale_writer_version(rows: &[(i64, u32)], expected: u32) -> Option<u32> {
    let newest_current = rows
        .iter()
        .filter(|&&(_, v)| v >= expected)
        .map(|&(ts, _)| ts)
        .max()?;
    rows.iter()
        .filter(|&&(ts, v)| v < expected && ts > newest_current)
        .map(|&(_, v)| v)
        .min()
}

/// Evaluate version/schema skew and telemetry health under `metrics_dir` for
/// the trailing 7-day window ending at `now_unix`, pricing models against
/// `prices`. Pure read-only inspection.
pub fn evaluate(
    metrics_dir: &Path,
    binary_version: &str,
    now_unix: i64,
    prices: &Prices,
) -> HealthSnapshot {
    let cutoff = now_unix.saturating_sub(WINDOW_SECS);
    let upper = now_unix.saturating_add(FUTURE_SLACK_SECS);

    let mut stale_writer_schemas: BTreeMap<String, u32> = BTreeMap::new();
    let mut unpriced_models: BTreeSet<String> = BTreeSet::new();

    for (name, file) in TOKEN_LEDGERS {
        let Some(text) = read_tail(&metrics_dir.join(file)) else {
            continue;
        };
        let mut versioned: Vec<(i64, u32)> = Vec::new();
        for line in text.lines() {
            let Ok(row) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let Some(ts) = row_ts_in_window(&row, cutoff, upper) else {
                continue;
            };
            if let Some(v) = row
                .get("schemaVersion")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
            {
                versioned.push((ts, v));
            }
            if let Some(models) = row.get("unpricedModels").and_then(Value::as_array) {
                for m in models.iter().filter_map(Value::as_str) {
                    if !m.is_empty() && prices.get(m).is_none() {
                        unpriced_models.insert(m.to_string());
                    }
                }
            }
        }
        if let Some(v) = stale_writer_version(&versioned, common::TOKEN_RECORD_SCHEMA_VERSION) {
            stale_writer_schemas.insert(name.to_string(), v);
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
            if row_ts_in_window(&row, cutoff, upper).is_none() {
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

    let unpriced_model_count = unpriced_models.len() as u64;
    let schema_drift = failopen_counts.get("schema_drift").copied().unwrap_or(0);
    // `version_mismatch` is deliberately not here: see the module doc.
    let status = if !stale_writer_schemas.is_empty() || schema_drift > 0 || unpriced_model_count > 0
    {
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
        stale_writer_schemas,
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
    if !snapshot_due(metrics_dir, now_unix) {
        return false;
    }
    let state_dir = metrics_dir.join("state");
    let marker = state_dir.join(HEALTH_STATE_MARKER);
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

/// Whether [`emit_daily_snapshot`] would write a row now: no snapshot marker
/// newer than 24h. A `false` here means emitting is a no-op, so a caller with
/// no other use for the snapshot (`doctor --quiet`) can skip [`evaluate`],
/// which reads up to four ledger tails.
pub fn snapshot_due(metrics_dir: &Path, now_unix: i64) -> bool {
    !marker_is_fresh(
        &metrics_dir.join("state").join(HEALTH_STATE_MARKER),
        now_unix,
    )
}

/// Build the single-line SessionStart notice for `snapshot`, or `None` when
/// healthy (`HealthStatus::Ok`). Names `cadence-hooks doctor` rather than an
/// upgrade command: doctor resolves the install channel and prints the command
/// that works for it.
pub fn session_start_notice(snapshot: &HealthSnapshot) -> Option<String> {
    if snapshot.status == HealthStatus::Ok {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    if !snapshot.stale_writer_schemas.is_empty() {
        let desc: Vec<String> = snapshot
            .stale_writer_schemas
            .iter()
            .map(|(ledger, v)| format!("{ledger}=v{v}"))
            .collect();
        parts.push(format!(
            "a writer still on old code ({}; expected v{})",
            desc.join(", "),
            common::TOKEN_RECORD_SCHEMA_VERSION
        ));
    }
    let sd = snapshot.schema_drift_count();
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
        "Telemetry health warning: {}. Claude: run `cadence-hooks doctor` and surface its \
         metrics findings to the user in one line; doctor names the upgrade command for this \
         install.",
        parts.join("; ")
    ))
}

/// SessionStart entrypoint: emits the daily `health.jsonl` snapshot (at most
/// once per 24h) and judges health at most once per 24h, returning a
/// single-line nudge ONLY when `status == Warn`. `HEALTH_WARN_MARKER` records
/// the last judgment whatever its result, so a healthy machine also reads its
/// ledgers once a day. Both markers are checked before any ledger is read, so
/// a session with both gates closed costs two small reads.
pub fn run_session_start_health(
    metrics_dir: &Path,
    binary_version: &str,
    now_unix: i64,
) -> CheckResult {
    let state_dir = metrics_dir.join("state");
    let warn_marker = state_dir.join(HEALTH_WARN_MARKER);
    let snapshot_due = !marker_is_fresh(&state_dir.join(HEALTH_STATE_MARKER), now_unix);
    let warn_due = !marker_is_fresh(&warn_marker, now_unix);
    if !snapshot_due && !warn_due {
        return CheckResult::allow();
    }
    let snapshot = evaluate(metrics_dir, binary_version, now_unix, &Prices::load(None));
    if snapshot_due {
        emit_daily_snapshot(metrics_dir, &snapshot, now_unix);
    }
    if !warn_due {
        return CheckResult::allow();
    }
    let _ = write_marker(&state_dir, &warn_marker, now_unix);
    match session_start_notice(&snapshot) {
        Some(notice) => CheckResult::nudge(notice),
        None => CheckResult::allow(),
    }
}

/// The row's `ts` (or `endTs`) in Unix seconds when it falls in
/// `[cutoff, upper]`.
fn row_ts_in_window(row: &Value, cutoff: i64, upper: i64) -> Option<i64> {
    let ts_str = row
        .get("ts")
        .and_then(Value::as_str)
        .or_else(|| row.get("endTs").and_then(Value::as_str))?;
    let sec = ts_str.parse::<jiff::Timestamp>().ok()?.as_second();
    (sec >= cutoff && sec <= upper).then_some(sec)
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
    const TWO_DAYS_AGO: &str = "2026-12-01T00:00:00Z";
    const TODAY: &str = "2026-12-02T20:00:00Z";
    const V: &str = "0.139.0";

    fn row(schema: u32, ts: &str) -> String {
        format!(r#"{{"schemaVersion":{schema},"ts":"{ts}","unpricedModels":[]}}"#)
    }

    fn write_rows(dir: &Path, file: &str, rows: &[String]) {
        let mut text = rows.join("\n");
        text.push('\n');
        std::fs::write(dir.join(file), text).unwrap();
    }

    fn eval(dir: &Path) -> HealthSnapshot {
        evaluate(dir, V, NOW, &Prices::embedded())
    }

    fn cur() -> u32 {
        common::TOKEN_RECORD_SCHEMA_VERSION
    }

    #[test]
    fn healthy_ledgers_produce_ok_and_silent_session_start() {
        let tmp = tempfile::tempdir().unwrap();
        write_rows(tmp.path(), "sessions.jsonl", &[row(cur(), RECENT_TS)]);
        write_rows(tmp.path(), "commits.jsonl", &[row(cur(), RECENT_TS)]);

        let snap = eval(tmp.path());
        assert_eq!(snap.status, HealthStatus::Ok);
        assert!(snap.stale_writer_schemas.is_empty());
        assert_eq!(snap.unpriced_model_count, 0);
        assert_eq!(snap.failopen_counts.get("version_mismatch"), Some(&0));
        assert_eq!(snap.failopen_counts.get("schema_drift"), Some(&0));

        let res = run_session_start_health(tmp.path(), V, NOW);
        assert_eq!(res.outcome, Outcome::Allow);
        assert!(res.message.is_none());

        // Daily snapshot written once, second call within 24h is a no-op.
        let health_path = tmp.path().join(HEALTH_LEDGER);
        let count = || {
            std::fs::read_to_string(&health_path)
                .unwrap()
                .lines()
                .count()
        };
        assert_eq!(count(), 1);
        assert!(!emit_daily_snapshot(tmp.path(), &snap, NOW + 3600));
        assert_eq!(count(), 1);
        // After 24h, writes again.
        assert!(emit_daily_snapshot(
            tmp.path(),
            &snap,
            NOW + SNAPSHOT_INTERVAL_SECS
        ));
        assert_eq!(count(), 2);
    }

    /// A finished upgrade never warns: older rows written before the bump are
    /// outnumbering, but none follows the newest current-version row.
    #[test]
    fn finished_upgrade_with_older_rows_outnumbering_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let old = cur() - 1;
        let mut rows: Vec<String> = (0..5).map(|_| row(old, TWO_DAYS_AGO)).collect();
        rows.extend((0..2).map(|_| row(cur(), TODAY)));
        write_rows(tmp.path(), "sessions.jsonl", &rows);

        let snap = eval(tmp.path());
        assert!(snap.stale_writer_schemas.is_empty(), "{snap:?}");
        assert_eq!(snap.status, HealthStatus::Ok);
        let res = run_session_start_health(tmp.path(), V, NOW);
        assert_eq!(res.outcome, Outcome::Allow);
    }

    /// An older-schema row written after a current-version row is a writer
    /// still running old code.
    #[test]
    fn older_schema_row_after_current_row_is_a_stale_writer() {
        let tmp = tempfile::tempdir().unwrap();
        let old = cur() - 1;
        write_rows(
            tmp.path(),
            "sessions.jsonl",
            &[
                row(cur(), TWO_DAYS_AGO),
                row(cur(), RECENT_TS),
                row(old, TODAY),
            ],
        );
        // Commits only ever wrote the old version: nothing to compare against.
        write_rows(tmp.path(), "commits.jsonl", &[row(old, TODAY)]);

        let snap = eval(tmp.path());
        assert_eq!(snap.stale_writer_schemas.get("sessions"), Some(&old));
        assert!(!snap.stale_writer_schemas.contains_key("commits"));
        assert_eq!(snap.status, HealthStatus::Warn);
        let msg = session_start_notice(&snap).unwrap();
        assert!(msg.contains(&format!("sessions=v{old}")), "{msg}");
    }

    #[test]
    fn stale_writer_version_is_pure_over_order() {
        assert_eq!(stale_writer_version(&[], 3), None);
        assert_eq!(stale_writer_version(&[(1, 2), (2, 2)], 3), None);
        assert_eq!(stale_writer_version(&[(1, 2), (2, 3)], 3), None);
        assert_eq!(stale_writer_version(&[(2, 3), (2, 2)], 3), None);
        assert_eq!(stale_writer_version(&[(2, 3), (3, 2), (4, 1)], 3), Some(1));
        assert_eq!(stale_writer_version(&[(2, 4), (3, 3)], 3), None);
    }

    /// `version_mismatch` rows are counted but never raise the status: an
    /// ad-hoc subcommand typo is doctor's Note, not an upgrade nudge.
    #[test]
    fn version_mismatch_rows_alone_stay_ok_and_silent() {
        let tmp = tempfile::tempdir().unwrap();
        write_rows(tmp.path(), "sessions.jsonl", &[row(cur(), RECENT_TS)]);
        write_rows(
            tmp.path(),
            "failopen.jsonl",
            &[format!(
                r#"{{"schemaVersion":2,"reason":"version_mismatch","namespace":"lab","subcommand":"nosuch","binaryVersion":"{V}","ts":"{RECENT_TS}"}}"#
            )],
        );
        let snap = eval(tmp.path());
        assert_eq!(snap.failopen_counts.get("version_mismatch"), Some(&1));
        assert_eq!(snap.status, HealthStatus::Ok);
        assert!(session_start_notice(&snap).is_none());
    }

    /// A model the current table prices no longer counts, whatever the row
    /// recorded when it was written.
    #[test]
    fn unpriced_models_are_rechecked_against_current_prices() {
        let tmp = tempfile::tempdir().unwrap();
        let priced = "claude-opus-4-7";
        assert!(Prices::embedded().get(priced).is_some());
        write_rows(
            tmp.path(),
            "sessions.jsonl",
            &[format!(
                r#"{{"schemaVersion":{},"ts":"{RECENT_TS}","unpricedModels":["{priced}"]}}"#,
                cur()
            )],
        );
        let snap = eval(tmp.path());
        assert_eq!(snap.unpriced_model_count, 0);
        assert_eq!(snap.status, HealthStatus::Ok);

        write_rows(
            tmp.path(),
            "sessions.jsonl",
            &[format!(
                r#"{{"schemaVersion":{},"ts":"{RECENT_TS}","unpricedModels":["{priced}","claude-future-9"]}}"#,
                cur()
            )],
        );
        let snap = eval(tmp.path());
        assert_eq!(snap.unpriced_model_count, 1);
        assert_eq!(snap.status, HealthStatus::Warn);
    }

    #[test]
    fn schema_drift_and_unpriced_models_trigger_single_line_notice_naming_doctor() {
        let tmp = tempfile::tempdir().unwrap();
        write_rows(
            tmp.path(),
            "sessions.jsonl",
            &[format!(
                r#"{{"schemaVersion":{},"ts":"{RECENT_TS}","unpricedModels":["claude-future-9"]}}"#,
                cur()
            )],
        );
        write_rows(
            tmp.path(),
            "failopen.jsonl",
            &[
                format!(
                    r#"{{"schemaVersion":2,"reason":"schema_drift","binaryVersion":"{V}","ts":"{RECENT_TS}"}}"#
                ),
                // Different binary version must be ignored.
                format!(
                    r#"{{"schemaVersion":2,"reason":"schema_drift","binaryVersion":"0.138.0","ts":"{RECENT_TS}"}}"#
                ),
            ],
        );
        // Old v1 row outside the 7-day window must not taint commits.
        write_rows(tmp.path(), "commits.jsonl", &[row(1, OLD_TS)]);

        let snap = eval(tmp.path());
        assert_eq!(snap.status, HealthStatus::Warn);
        assert!(snap.stale_writer_schemas.is_empty());
        assert_eq!(snap.unpriced_model_count, 1);
        assert_eq!(snap.schema_drift_count(), 1);

        let res = run_session_start_health(tmp.path(), V, NOW);
        assert_eq!(res.outcome, Outcome::Nudge);
        let msg = res.message.unwrap();
        assert_eq!(msg.lines().count(), 1, "must be a single line: {msg}");
        assert!(msg.contains("1 schema_drift"), "{msg}");
        assert!(msg.contains("1 unpriced model(s)"), "{msg}");
        assert!(msg.contains("`cadence-hooks doctor`"), "{msg}");
        assert!(!msg.contains("brew"), "no channel-blind command: {msg}");

        // Second SessionStart within 24h stays silent.
        let second = run_session_start_health(tmp.path(), V, NOW + 3600);
        assert_eq!(second.outcome, Outcome::Allow);
    }

    /// A healthy judgment closes the daily gate too, so later sessions that
    /// day read no ledger: a problem appearing within the 24h waits for the
    /// next judgment.
    #[test]
    fn healthy_judgment_closes_the_daily_gate() {
        let tmp = tempfile::tempdir().unwrap();
        write_rows(tmp.path(), "sessions.jsonl", &[row(cur(), RECENT_TS)]);
        let first = run_session_start_health(tmp.path(), V, NOW);
        assert_eq!(first.outcome, Outcome::Allow);
        assert!(tmp.path().join("state").join(HEALTH_WARN_MARKER).is_file());

        write_rows(
            tmp.path(),
            "failopen.jsonl",
            &[format!(
                r#"{{"schemaVersion":2,"reason":"schema_drift","binaryVersion":"{V}","ts":"{RECENT_TS}"}}"#
            )],
        );
        let later = run_session_start_health(tmp.path(), V, NOW + 3600);
        assert_eq!(later.outcome, Outcome::Allow);
        let next_day = run_session_start_health(tmp.path(), V, NOW + SNAPSHOT_INTERVAL_SECS);
        assert_eq!(next_day.outcome, Outcome::Nudge);
    }

    /// The warn gate being closed does not skip the daily snapshot.
    #[test]
    fn closed_warn_gate_still_writes_due_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        write_rows(tmp.path(), "sessions.jsonl", &[row(cur(), RECENT_TS)]);
        let state = tmp.path().join("state");
        write_marker(&state, &state.join(HEALTH_WARN_MARKER), NOW).unwrap();
        let res = run_session_start_health(tmp.path(), V, NOW + 60);
        assert_eq!(res.outcome, Outcome::Allow);
        assert!(tmp.path().join(HEALTH_LEDGER).is_file());
    }

    #[test]
    fn empty_metrics_dir_stays_clean_and_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let res = run_session_start_health(tmp.path(), V, NOW);
        assert_eq!(res.outcome, Outcome::Allow);
        assert!(!tmp.path().join(HEALTH_LEDGER).exists());
    }
}
