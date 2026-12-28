//! Ledger-health canary for `cadence-hooks doctor` (cameronsjo/cadence-hooks#1740).
//!
//! Surfaces silent telemetry degradations within a rolling window:
//! 1. Core active ledgers (`sessions.jsonl`, `commits.jsonl`, `skills.jsonl`,
//!    `subagents.jsonl`) with zero rows in the window while other core ledgers
//!    received writes.
//! 2. Recent `*.jsonl` writes landing in the legacy `<config_dir>/metrics`
//!    directory while the current `<config_dir>/cadence/metrics` directory is
//!    active (excluding the migration compatibility symlink).
//!
//! 3. A metrics directory, or its `failopen.jsonl`, that cannot be written, so
//!    a lost row leaves no record either ([`write_blocker`],
//!    cameronsjo/cadence-hooks#1697).
//!
//! Unpriced models are judged by [`crate::health`], which re-checks each
//! listed model against the current price table (#1741).
//!
//! Every check is read-only and fails open on missing or unreadable paths
//! (ADR-0001).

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

/// Structured result of [`scan`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LedgerCanaryReport {
    /// Core ledgers present in `metrics_dir` that had zero rows in the window
    /// while at least one sibling core ledger received writes.
    pub zero_row_ledgers: Vec<String>,
    /// `*.jsonl` filenames in `legacy_dir` modified within the window while
    /// `metrics_dir` is active (and `legacy_dir` is not a symlink to it).
    pub legacy_recent_files: Vec<String>,
}

impl LedgerCanaryReport {
    /// True when no canary signal fired.
    pub fn is_clean(&self) -> bool {
        self.zero_row_ledgers.is_empty() && self.legacy_recent_files.is_empty()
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

    report
}

/// Why hooks cannot write ledgers under `metrics_dir`, or `None` when nothing
/// stands in the way. Covers the case the hooks cannot record themselves: with
/// `failopen.jsonl` unwritable, a failed append leaves no row anywhere.
///
/// Read-only: it checks permissions and file types and creates nothing. A
/// directory that does not exist yet is judged by its nearest existing parent,
/// since the first write creates it. A full disk is not detected.
pub fn write_blocker(metrics_dir: &Path) -> Option<String> {
    use std::io::ErrorKind;

    let existing = metrics_dir.ancestors().find_map(|path| {
        // A bare relative path ends in the empty path, which is the cwd.
        let path = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_dir() => Some(Ok(path)),
            Ok(_) => Some(Err(format!("{} is not a directory", path.display()))),
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                // `metadata` follows links, so a link that is there but leads
                // nowhere also reads as not found, and `mkdir` fails on it.
                std::fs::symlink_metadata(path)
                    .is_ok()
                    .then(|| Err(format!("{} is a broken symlink", path.display())))
            }
            Err(err) => Some(Err(format!("{}: {err}", path.display()))),
        }
    })?;
    let existing = match existing {
        Ok(path) => path,
        Err(why) => return Some(why),
    };
    if let Err(err) = check_access(existing, true) {
        return Some(format!("{}: {err}", existing.display()));
    }

    let failopen = metrics_dir.join("failopen.jsonl");
    match std::fs::symlink_metadata(&failopen) {
        // Writers open a ledger with `O_NOFOLLOW`, so a symlink fails too.
        Ok(meta) if !meta.is_file() => {
            Some(format!("{} is not a regular file", failopen.display()))
        }
        Ok(_) => check_access(&failopen, false)
            .err()
            .map(|err| format!("{}: {err}", failopen.display())),
        Err(_) => None,
    }
}

/// Whether this user may write `path` (and enter it, for a directory).
#[cfg(unix)]
fn check_access(path: &Path, is_dir: bool) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mode = if is_dir {
        libc::W_OK | libc::X_OK
    } else {
        libc::W_OK
    };
    // SAFETY: `path` is a valid NUL-terminated string for the whole call.
    if unsafe { libc::access(path.as_ptr(), mode) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Windows has no `access`, and a directory's read-only attribute there does
/// not stop writes, so only the file-type checks apply.
#[cfg(not(unix))]
fn check_access(_path: &Path, _is_dir: bool) -> std::io::Result<()> {
    Ok(())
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

    #[test]
    fn write_blocker_is_silent_for_a_usable_or_absent_directory() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(write_blocker(tmp.path()), None);
        assert_eq!(write_blocker(&tmp.path().join("not/yet/there")), None);
        assert!(!tmp.path().join("not").exists(), "it creates nothing");
        std::fs::write(tmp.path().join("failopen.jsonl"), "").unwrap();
        assert_eq!(write_blocker(tmp.path()), None);
    }

    #[test]
    fn write_blocker_names_a_file_in_the_way() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("file");
        std::fs::write(&file, "").unwrap();
        for dir in [file.clone(), file.join("metrics")] {
            let why = write_blocker(&dir).expect("blocked");
            assert!(why.contains("file is not a directory"), "{why}");
        }
        std::fs::create_dir(tmp.path().join("failopen.jsonl")).unwrap();
        let why = write_blocker(tmp.path()).expect("blocked");
        assert!(
            why.contains("failopen.jsonl is not a regular file"),
            "{why}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_blocker_names_a_broken_link_and_a_read_only_directory() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(tmp.path().join("gone"), &link).unwrap();
        let why = write_blocker(&link).expect("blocked");
        assert!(why.contains("broken symlink"), "{why}");

        let locked = tmp.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        // Root passes every permission check, so ask the filesystem first.
        let root = std::fs::write(locked.join("probe"), "").is_ok();
        assert_eq!(write_blocker(&locked).is_none(), root);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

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
