//! Which file a ledger row goes to: the ledger itself, or its test-row side
//! file (cameronsjo/cadence-hooks#1751).
//!
//! A payload piped into the binary by hand usually carries a made-up session
//! id (`s`, `probe-1`), and its rows skewed every count taken from the live
//! ledgers. Such a row goes to `<ledger>.testrows.jsonl` instead. Nothing is
//! dropped: a harness whose real ids are not UUIDs lands there too, and
//! `metrics cat <ledger> --include-test-rows` prints the file.
//!
//! The side file is an ordinary ledger to the cap rotation and the archive, so
//! its segments and monthly archives are named after `<ledger>.testrows`.

use crate::common;
use regex::Regex;
use serde_json::Value;
use std::borrow::Cow;
use std::path::Path;
use std::sync::OnceLock;

/// What the side file's stem adds to its ledger's: `denials` →
/// `denials.testrows`. A ledger name holds no `.`, so the two never collide.
const SIDE_SUFFIX: &str = ".testrows";

/// Whether `id` is a UUID of any version, in either case. Pure.
pub(crate) fn is_uuid(id: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
            .expect("uuid regex must compile")
    })
    .is_match(id)
}

/// The stem of the side file for the ledger `stem`. Pure.
pub(crate) fn side_stem(stem: &str) -> String {
    format!("{stem}{SIDE_SUFFIX}")
}

/// The file `row` is appended to when its writer names the ledger `file`: the
/// side file when `sessionId` is present and not a UUID, else `file`.
///
/// A null or absent id stays in the ledger. It can mean a payload that never
/// had an id, or a row that is not about a session at all. Pure.
pub(crate) fn file_for<'a>(file: &'a str, row: &Value) -> Cow<'a, str> {
    let is_test = match row.get("sessionId") {
        None | Some(Value::Null) => false,
        Some(id) => !id.as_str().is_some_and(is_uuid),
    };
    match file.strip_suffix(".jsonl") {
        Some(stem) if is_test => Cow::Owned(format!("{}.jsonl", side_stem(stem))),
        _ => Cow::Borrowed(file),
    }
}

/// [`common::read_ledger_recent`] of the ledger at `path`, for a lookup of
/// `session_id`'s own rows. A session whose id is not a UUID has them in the
/// side file, so that is read too, after the live file: the live file can hold
/// only rows from before the side file existed.
pub(crate) fn read_recent_for(path: &Path, session_id: &str) -> Option<String> {
    let live = common::read_ledger_recent(path);
    let side = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|_| !is_uuid(session_id))
        .map(|stem| path.with_file_name(format!("{}.jsonl", side_stem(stem))))
        .and_then(|side| common::read_ledger_recent(&side));
    match (live, side) {
        (Some(live), Some(side)) => Some(format!("{live}\n{side}")),
        (live, side) => live.or(side),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const UUID: &str = "0b9f2c1e-7a34-4d1b-9c58-2f6e8a1d3b47";

    #[test]
    fn only_a_present_non_uuid_id_goes_to_the_side_file() {
        for (row, want) in [
            (json!({"sessionId": UUID}), "denials.jsonl"),
            (json!({"sessionId": UUID.to_uppercase()}), "denials.jsonl"),
            (json!({"sessionId": null}), "denials.jsonl"),
            (json!({"hook": "h"}), "denials.jsonl"),
            (json!({"sessionId": "s"}), "denials.testrows.jsonl"),
            (json!({"sessionId": ""}), "denials.testrows.jsonl"),
            (json!({"sessionId": 7}), "denials.testrows.jsonl"),
            (
                json!({"sessionId": format!("{UUID}\n")}),
                "denials.testrows.jsonl",
            ),
        ] {
            assert_eq!(file_for("denials.jsonl", &row), want, "{row}");
        }
    }

    #[test]
    fn append_row_splits_a_ledger_and_loses_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let rows = [
            json!({"n": 1, "sessionId": UUID}),
            json!({"n": 2, "sessionId": "probe-1"}),
            json!({"n": 3, "sessionId": null}),
        ];
        for row in &rows {
            assert!(common::append_row(tmp.path(), "hooks.jsonl", row));
        }
        let read = |name: &str| std::fs::read_to_string(tmp.path().join(name)).unwrap();
        assert_eq!(read("hooks.jsonl"), format!("{}\n{}\n", rows[0], rows[2]));
        assert_eq!(read("hooks.testrows.jsonl"), format!("{}\n", rows[1]));
    }

    #[test]
    fn a_session_lookup_reads_the_side_file_only_for_a_non_uuid_id() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("commits.jsonl");
        assert_eq!(read_recent_for(&path, "s"), None);
        std::fs::write(tmp.path().join("commits.testrows.jsonl"), "new").unwrap();
        assert_eq!(read_recent_for(&path, "s").as_deref(), Some("new"));
        assert_eq!(read_recent_for(&path, UUID), None);
        std::fs::write(&path, "old").unwrap();
        assert_eq!(read_recent_for(&path, "s").as_deref(), Some("old\nnew"));
        assert_eq!(read_recent_for(&path, UUID).as_deref(), Some("old"));
    }

    /// The live ledger's own readers must not pick up the side file or its
    /// segments, and the archive must name them apart.
    #[test]
    fn side_file_names_never_read_as_the_ledgers_own() {
        let tmp = tempfile::tempdir().unwrap();
        let segment = "denials.testrows.20261031T031402Z-000.jsonl";
        std::fs::write(tmp.path().join(segment), "{}\n").unwrap();
        assert!(common::ledger_segments(&tmp.path().join("denials.jsonl")).is_empty());
        assert_eq!(
            common::ledger_segments(&tmp.path().join("denials.testrows.jsonl")).len(),
            1
        );
        let archive = crate::rotate::archive_name("denials.testrows", "20261031T031402Z");
        assert_eq!(archive, "denials.testrows.2026-10.jsonl.gz");
        assert_eq!(crate::rotate::archive_month("denials", &archive), None);
        assert_ne!(archive, crate::rotate::TESTROWS_ARCHIVE);
    }
}
