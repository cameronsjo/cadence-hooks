//! Per-session commit state under `<state>/commits/<session>/`, so neither
//! `log-commit` nor `log-session` has to read the commits ledger to learn what
//! this session already committed (cameronsjo/cadence-hooks#1589).
//!
//! - `count`: one byte appended per commit. The count is the file length, so
//!   two commits landing at once each add their byte (`O_APPEND`) and neither
//!   increment is lost.
//! - `last`: the newest commit row's `lastMessageId`, overwritten per commit.
//! - `billed`: the ids of the messages the session's commit rows counted
//!   tokens for, one per line, appended per commit. A message with lines on
//!   both sides of a commit is then billed once (cameronsjo/cadence-hooks#1786).
//! - `offset`: where `last`'s newest line starts in the transcript, with its id.
//!
//! `billed` and `offset` need no `count` and outlive `SessionEnd`, because a
//! resumed session has neither.
//!
//! `log-session-start` creates an empty `count` when a session starts fresh
//! (`source` `startup` or `clear`), so a session that never commits reads as
//! zero without a ledger read. Any other session (started before this state
//! existed, a resume after its SessionEnd, a `compact`, no `source`) has no
//! `count`; `record` never creates one, and its readers fall back to the
//! bounded ledger read. `log-session` clears the directory at `SessionEnd`, after
//! reading it, and leaves only `billed` and `offset`, which are swept once
//! untouched for 7 days. Every step is fail-open (ADR-0001): a write that fails
//! leaves the fallback in charge.

use crate::common;
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

const COUNT_FILE: &str = "count";
const LAST_FILE: &str = "last";
const OFFSET_FILE: &str = "offset";
const BILLED_FILE: &str = "billed";

/// The most of `billed` a commit reads, from its end: over 30,000 message ids.
/// The lines of one message sit close together, so only recent ids can repeat.
const BILLED_READ_BYTES: u64 = 1024 * 1024;

/// `<state>/commits/<session>`. `None` for a session id unsafe in a path. Pure.
fn session_dir(state_dir: &Path, session_id: &str) -> Option<PathBuf> {
    common::is_safe_session_id(session_id).then(|| state_dir.join("commits").join(session_id))
}

/// Start the session's counter at zero (`SessionStart`). An existing counter is
/// left alone: a resumed session keeps its count.
pub fn start(state_dir: &Path, session_id: &str) {
    let Some(dir) = session_dir(state_dir, session_id) else {
        return;
    };
    if common::create_private_dir(&dir).is_ok() {
        let _ = open_count(&dir.join(COUNT_FILE), true);
    }
}

/// Record one commit and its `lastMessageId`, only for a session whose counter
/// [`start`] created. A session without one (started before this state
/// existed, or resumed after its SessionEnd) has earlier commits only in the
/// ledger, so creating a counter here would hide them; it stays on the ledger.
pub fn record(state_dir: &Path, session_id: &str, last_message_id: Option<&str>) {
    record_with_offset(state_dir, session_id, last_message_id, None);
}

/// Record one commit, its `lastMessageId`, and optionally the byte offset of
/// that message's line in the transcript so subsequent commits can seek
/// directly to the tail instead of re-scanning from byte 0.
///
/// The offset is kept for a session with no counter too. `billed` may not know
/// what its earlier rows billed (they predate that file, or it was swept), and
/// a scan resuming at the offset never reads those lines again.
///
/// The offset is stored in a sibling `offset` file (`"<offset>\n<id>"`) so
/// `last` stays a plain message id (100% backward-compatible with existing
/// state files and tests).
pub fn record_with_offset(
    state_dir: &Path,
    session_id: &str,
    last_message_id: Option<&str>,
    byte_offset: Option<u64>,
) {
    let Some(dir) = session_dir(state_dir, session_id) else {
        return;
    };
    write_offset(&dir, last_message_id, byte_offset);
    let Ok(mut file) = open_count(&dir.join(COUNT_FILE), false) else {
        return;
    };
    if file.write_all(b".").is_err() {
        return;
    }
    let last = dir.join(LAST_FILE);
    match last_message_id {
        Some(id) => {
            // Write a temp file and rename it over `last`, so a concurrent
            // reader sees the old id or the new one, never an empty or partial
            // file (an empty one would re-price from session start).
            let tmp = dir.join(format!("{LAST_FILE}.{}.tmp", std::process::id()));
            let written = common::open_state_marker(&tmp, false)
                .and_then(|mut file| file.write_all(id.as_bytes()));
            if written.is_err() || std::fs::rename(&tmp, &last).is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
        None => {
            let _ = std::fs::remove_file(&last);
        }
    }
}

/// Replace `offset`, or remove it when there is no offset to keep.
fn write_offset(dir: &Path, last_message_id: Option<&str>, byte_offset: Option<u64>) {
    let path = dir.join(OFFSET_FILE);
    let (Some(id), Some(offset)) = (last_message_id, byte_offset) else {
        let _ = std::fs::remove_file(&path);
        return;
    };
    if common::create_private_dir(dir).is_err() {
        return;
    }
    let tmp = dir.join(format!("{OFFSET_FILE}.{}.tmp", std::process::id()));
    let written = common::open_state_marker(&tmp, false)
        .and_then(|mut file| file.write_all(format!("{offset}\n{id}").as_bytes()));
    if written.is_err() || std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Remember the messages a commit row counted tokens for. Unlike [`record`],
/// also for a session with no counter: a resumed one bills commits too, and
/// `billed` alone creates no counter, so the ledger fallback still applies.
pub fn record_billed(state_dir: &Path, session_id: &str, ids: &[String]) {
    let Some(dir) = session_dir(state_dir, session_id) else {
        return;
    };
    // An id that cannot ride a one-per-line file is left out.
    let lines: String = ids
        .iter()
        .filter(|id| !id.is_empty() && !id.contains(['\n', '\r']))
        .map(|id| format!("{id}\n"))
        .collect();
    if lines.is_empty() || common::create_private_dir(&dir).is_err() {
        return;
    }
    if let Ok(mut file) = open_count(&dir.join(BILLED_FILE), true) {
        let _ = file.write_all(lines.as_bytes());
    }
}

/// The message ids [`record_billed`] kept for this session; empty when there
/// are none or the file cannot be read.
pub fn billed_ids(state_dir: &Path, session_id: &str) -> HashSet<String> {
    session_dir(state_dir, session_id)
        .and_then(|dir| read_tail_nofollow(&dir.join(BILLED_FILE), BILLED_READ_BYTES).ok())
        .map(|text| text.lines().map(String::from).collect())
        .unwrap_or_default()
}

/// Clear the session's commit state at `SessionEnd`, all but `billed` and
/// `offset`: a resume of the session must not bill those messages again. With
/// neither file the whole directory goes.
pub fn end(state_dir: &Path, session_id: &str) {
    let Some(dir) = session_dir(state_dir, session_id) else {
        return;
    };
    // `symlink_metadata`, so a symlink is removed and never cleared through.
    let is_dir = std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir());
    let kept = [BILLED_FILE, OFFSET_FILE];
    let any_kept = kept
        .iter()
        .any(|file| std::fs::symlink_metadata(dir.join(file)).is_ok_and(|m| m.is_file()));
    if !(is_dir && any_kept) {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !kept.iter().any(|file| entry.file_name() == *file) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Read the cached transcript byte offset for `expected_message_id`, if one
/// was recorded for this session and matches `expected_message_id`.
///
/// Returns `None` when absent, unreadable, malformed, or recorded for a
/// different message id (e.g. an older state dir or a concurrent update),
/// causing the caller to fall back to a full streaming scan from byte 0.
pub fn last_offset(state_dir: &Path, session_id: &str, expected_message_id: &str) -> Option<u64> {
    let dir = session_dir(state_dir, session_id)?;
    let text = read_nofollow(&dir.join(OFFSET_FILE)).ok()?;
    let (offset_str, recorded_id) = text.split_once('\n')?;
    if recorded_id.trim() != expected_message_id {
        return None;
    }
    offset_str.trim().parse::<u64>().ok()
}

/// Commits recorded this session, or `None` when the session has no counter
/// (started before this state existed, or its write failed) and the caller
/// should fall back to the ledger.
pub fn count(state_dir: &Path, session_id: &str) -> Option<u64> {
    let path = session_dir(state_dir, session_id)?.join(COUNT_FILE);
    std::fs::symlink_metadata(path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .map(|m| m.len())
}

/// What the state knows about the previous commit's `lastMessageId`:
/// `Known(Some)` after a commit, `Known(None)` for a counted session with no
/// commit yet, `Unknown` when there is no counter and the caller should fall
/// back to the ledger.
#[derive(Debug, PartialEq, Eq)]
pub enum LastMessage {
    Known(Option<String>),
    Unknown,
}

pub fn last_message_id(state_dir: &Path, session_id: &str) -> LastMessage {
    let Some(dir) = session_dir(state_dir, session_id) else {
        return LastMessage::Unknown;
    };
    if count(state_dir, session_id).is_none() {
        return LastMessage::Unknown;
    }
    match read_nofollow(&dir.join(LAST_FILE)) {
        Ok(id) if !id.trim().is_empty() => LastMessage::Known(Some(id.trim().to_string())),
        Ok(_) => LastMessage::Known(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => LastMessage::Known(None),
        Err(_) => LastMessage::Unknown,
    }
}

/// Read a small state file in one open that refuses a symlink, so there is no
/// check-then-read gap.
fn read_nofollow(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut text = String::new();
    open_nofollow(path)?.take(4096).read_to_string(&mut text)?;
    Ok(text)
}

/// The whole lines in the last `max_bytes` of a state file.
fn read_tail_nofollow(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = open_nofollow(path)?;
    let start = file.metadata()?.len().saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(max_bytes).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(match text.split_once('\n') {
        // The first line may be cut, so it is dropped.
        Some((_, rest)) if start > 0 => rest.to_string(),
        _ => text.into_owned(),
    })
}

/// Open a state file for reading, never through a symlink.
fn open_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// Append-only, `0600`, never through a symlink. [`COUNT_FILE`] is created only
/// from [`start`].
fn open_count(path: &Path, create: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(create).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_started_session_counts_zero_and_knows_it_has_no_last_message() {
        let tmp = tempfile::tempdir().unwrap();
        start(tmp.path(), "s1");
        assert_eq!(count(tmp.path(), "s1"), Some(0));
        assert_eq!(last_message_id(tmp.path(), "s1"), LastMessage::Known(None));
    }

    #[test]
    fn an_unstarted_session_is_unknown() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(count(tmp.path(), "s1"), None);
        assert_eq!(last_message_id(tmp.path(), "s1"), LastMessage::Unknown);
    }

    #[test]
    fn commits_count_up_and_keep_the_newest_message_id() {
        let tmp = tempfile::tempdir().unwrap();
        start(tmp.path(), "s1");
        start(tmp.path(), "s2");
        record(tmp.path(), "s1", Some("m1"));
        record(tmp.path(), "s1", Some("m2"));
        record(tmp.path(), "s2", Some("x"));
        assert_eq!(count(tmp.path(), "s1"), Some(2));
        assert_eq!(count(tmp.path(), "s2"), Some(1));
        assert_eq!(
            last_message_id(tmp.path(), "s1"),
            LastMessage::Known(Some("m2".into()))
        );
    }

    /// A session with no counter stays on the ledger: a commit does not create
    /// one (that would hide its earlier ledger commits).
    #[test]
    fn a_commit_without_a_counter_creates_none() {
        let tmp = tempfile::tempdir().unwrap();
        record(tmp.path(), "s1", Some("m1"));
        assert_eq!(count(tmp.path(), "s1"), None);
        assert_eq!(last_message_id(tmp.path(), "s1"), LastMessage::Unknown);
    }

    #[test]
    fn billed_ids_accumulate_and_create_no_counter() {
        let tmp = tempfile::tempdir().unwrap();
        let ids = |ids: &[&str]| ids.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        record_billed(tmp.path(), "s1", &[]);
        assert!(!tmp.path().join("commits").exists(), "no ids, no state");
        assert!(billed_ids(tmp.path(), "s1").is_empty());

        record_billed(tmp.path(), "s1", &ids(&["m1", "", "bad\nid"]));
        record_billed(tmp.path(), "s1", &ids(&["m2"]));
        assert_eq!(count(tmp.path(), "s1"), None);
        assert_eq!(last_message_id(tmp.path(), "s1"), LastMessage::Unknown);
        let want: HashSet<String> = ids(&["m1", "m2"]).into_iter().collect();
        assert_eq!(billed_ids(tmp.path(), "s1"), want);
        assert!(billed_ids(tmp.path(), "../s1").is_empty());
    }

    #[test]
    fn the_end_keeps_only_the_billed_ids_and_the_offset() {
        let tmp = tempfile::tempdir().unwrap();
        let billed = ["m1".to_string()];
        for session in ["s1", "s2"] {
            start(tmp.path(), session);
            record_with_offset(tmp.path(), session, Some("m1"), Some(9));
            record_billed(tmp.path(), session, &billed);
        }
        end(tmp.path(), "s1");
        let mut left: Vec<_> = std::fs::read_dir(tmp.path().join("commits/s1"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, [BILLED_FILE, OFFSET_FILE]);
        assert_eq!(last_offset(tmp.path(), "s1", "m1"), Some(9));
        assert_eq!(billed_ids(tmp.path(), "s1"), HashSet::from(billed));
        assert_eq!(last_message_id(tmp.path(), "s1"), LastMessage::Unknown);
        assert_eq!(count(tmp.path(), "s2"), Some(1), "another session is left");

        start(tmp.path(), "s3");
        end(tmp.path(), "s3");
        assert!(!tmp.path().join("commits/s3").exists(), "nothing billed");
    }

    #[cfg(unix)]
    #[test]
    fn the_end_does_not_clear_through_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        for file in [BILLED_FILE, "keep"] {
            std::fs::write(other.path().join(file), "x").unwrap();
        }
        std::fs::create_dir_all(tmp.path().join("commits")).unwrap();
        std::os::unix::fs::symlink(other.path(), tmp.path().join("commits/s1")).unwrap();
        end(tmp.path(), "s1");
        assert!(other.path().join("keep").exists());
    }

    #[test]
    fn a_long_billed_file_reads_only_whole_recent_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("billed");
        std::fs::write(&path, "m1\nm2\nm3\n").unwrap();
        assert_eq!(read_tail_nofollow(&path, 100).unwrap(), "m1\nm2\nm3\n");
        assert_eq!(read_tail_nofollow(&path, 5).unwrap(), "m3\n");
    }

    #[test]
    fn a_resumed_session_keeps_its_count() {
        let tmp = tempfile::tempdir().unwrap();
        start(tmp.path(), "s1");
        record(tmp.path(), "s1", Some("m1"));
        start(tmp.path(), "s1");
        assert_eq!(count(tmp.path(), "s1"), Some(1));
    }

    #[test]
    fn concurrent_commits_lose_no_increment() {
        let tmp = tempfile::tempdir().unwrap();
        start(tmp.path(), "s1");
        let state = tmp.path().to_path_buf();
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let state = state.clone();
                std::thread::spawn(move || record(&state, "s1", Some(&format!("m{i}"))))
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(count(tmp.path(), "s1"), Some(16));
    }

    #[test]
    fn unsafe_session_ids_write_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        start(tmp.path(), "../x");
        record(tmp.path(), "../x", Some("m"));
        assert!(!tmp.path().join("commits").exists());
        assert_eq!(count(tmp.path(), "../x"), None);
        assert!(!tmp.path().join("x").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_counter_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("commits/s1");
        std::fs::create_dir_all(&dir).unwrap();
        let target = tmp.path().join("target");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, dir.join(COUNT_FILE)).unwrap();
        record(tmp.path(), "s1", Some("m"));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert_eq!(count(tmp.path(), "s1"), None, "a symlink is not a counter");
    }

    #[test]
    fn record_with_offset_persists_offset_and_keeps_last_plain() {
        let tmp = tempfile::tempdir().unwrap();
        start(tmp.path(), "s1");
        record_with_offset(tmp.path(), "s1", Some("m1"), Some(4096));
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("commits/s1/last")).unwrap(),
            "m1",
            "last file must remain a plain message id for backward compatibility"
        );
        assert_eq!(last_offset(tmp.path(), "s1", "m1"), Some(4096));
        assert_eq!(
            last_offset(tmp.path(), "s1", "m2"),
            None,
            "offset for a different message id must not be returned"
        );

        // Recording without an offset clears any stale offset file.
        record(tmp.path(), "s1", Some("m2"));
        assert_eq!(last_offset(tmp.path(), "s1", "m2"), None);
    }
}
