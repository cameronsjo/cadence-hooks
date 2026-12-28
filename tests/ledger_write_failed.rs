//! A ledger row that could not be written leaves a `ledger_write_failed` row in
//! `failopen.jsonl` and changes nothing the hook returns
//! (cameronsjo/cadence-hooks#1697).

mod support;

use std::io::Write;
use std::path::Path;
use std::process::{Output, Stdio};

const SKILL: &str = r#"{"session_id":"00000000-0000-4000-8000-000000000001","hook_event_name":"PostToolUse","tool_name":"Skill","tool_input":{"skill":"cadence:attune"}}"#;
#[cfg(unix)]
const RESET: &str = r#"{"session_id":"00000000-0000-4000-8000-000000000001","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git reset --hard HEAD~1"}}"#;

fn run(metrics: &Path, args: &[&str], payload: &str) -> Output {
    let mut child = support::cadence_hooks()
        .args(args)
        .env("CADENCE_METRICS_DIR", metrics)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    child.wait_with_output().expect("wait on binary")
}

fn failopen(metrics: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(metrics.join("failopen.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON row"))
        .collect()
}

#[test]
fn a_logger_records_its_lost_row_once_and_stays_silent() {
    let tmp = tempfile::tempdir().unwrap();
    // A directory where the ledger should be: the open fails for every user,
    // root included.
    std::fs::create_dir(tmp.path().join("skills.jsonl")).unwrap();
    for _ in 0..3 {
        let out = run(tmp.path(), &["metrics", "log-skill"], SKILL);
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    }
    let rows = failopen(tmp.path());
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["reason"], "ledger_write_failed");
    assert_eq!(rows[0]["namespace"], "metrics");
    assert_eq!(rows[0]["subcommand"], "skills.jsonl");
    assert_eq!(rows[0]["sessionId"], "00000000-0000-4000-8000-000000000001");
    let error = rows[0]["error"].as_str().unwrap();
    assert!(error.starts_with("append to skills.jsonl: "), "{error}");
}

#[cfg(unix)]
#[test]
fn a_block_is_unchanged_when_its_denial_row_is_lost() {
    let healthy = tempfile::tempdir().unwrap();
    let broken = tempfile::tempdir().unwrap();
    // Writers refuse to follow a ledger that is a symlink.
    let target = broken.path().join("elsewhere");
    std::fs::write(&target, "").unwrap();
    std::os::unix::fs::symlink(&target, broken.path().join("denials.jsonl")).unwrap();

    let want = run(healthy.path(), &["cadence", "git-safety"], RESET);
    let got = run(broken.path(), &["cadence", "git-safety"], RESET);
    assert_eq!(want.status.code(), Some(2));
    assert_eq!(got.status.code(), Some(2));
    assert_eq!(got.stderr, want.stderr);
    assert_eq!(got.stdout, want.stdout);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "");

    assert!(failopen(healthy.path()).is_empty());
    let rows = failopen(broken.path());
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["subcommand"], "denials.jsonl");
    let raw = rows[0].to_string();
    assert!(!raw.contains("reset"), "no command text: {raw}");
}

/// A `Skill` call whose `tool_input` is not an object still writes its row with
/// a null `skill`, and now says why. Other tools' shapes stay quiet.
#[test]
fn a_non_object_skill_input_is_recorded_as_drift() {
    for value in [r#""cadence:attune""#, r#"["cadence:attune"]"#] {
        let tmp = tempfile::tempdir().unwrap();
        let payload = SKILL.replace(r#"{"skill":"cadence:attune"}"#, value);
        let out = run(tmp.path(), &["metrics", "log-skill"], &payload);
        assert_eq!(out.status.code(), Some(0));
        let ledger = std::fs::read_to_string(tmp.path().join("skills.jsonl")).unwrap();
        assert!(ledger.contains(r#""skill":null"#), "{ledger}");
        let rows = failopen(tmp.path());
        assert_eq!(rows.len(), 1, "{value}: {rows:?}");
        assert_eq!(rows[0]["reason"], "schema_drift");
        assert_eq!(rows[0]["toolName"], "Skill");
        assert_eq!(rows[0]["field"], "tool_input");
        assert!(!rows[0].to_string().contains("attune"), "no payload text");
    }

    let tmp = tempfile::tempdir().unwrap();
    let ask =
        r#"{"hook_event_name":"PreToolUse","tool_name":"AskUserQuestion","tool_input":"Which?"}"#;
    let args = ["metrics", "log-ask-user-question"];
    assert_eq!(run(tmp.path(), &args, ask).status.code(), Some(0));
    let rows = failopen(tmp.path());
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["toolName"], "AskUserQuestion");

    let tmp = tempfile::tempdir().unwrap();
    let read = SKILL
        .replace("Skill", "Read")
        .replace(r#"{"skill":"cadence:attune"}"#, r#""/a/b""#);
    run(tmp.path(), &["metrics", "log-skill"], &read);
    assert!(failopen(tmp.path()).is_empty());
}
