//! A payload with a made-up session id leaves its rows in the ledger's
//! test-row side file (cameronsjo/cadence-hooks#1751).

mod support;

use std::io::Write;
use std::path::Path;
use std::process::{Output, Stdio};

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

/// The `sessionId` of each row `metrics cat denials` prints.
fn cat_sessions(metrics: &Path, flags: &[&str]) -> Vec<serde_json::Value> {
    let args = [&["metrics", "cat", "denials"], flags].concat();
    let out = run(metrics, &args, "");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["sessionId"].clone())
        .collect()
}

#[test]
fn a_probe_blocks_as_before_and_its_row_leaves_the_live_ledger() {
    const REAL: &str = "0b9f2c1e-7a34-4d1b-9c58-2f6e8a1d3b47";
    let metrics = tempfile::tempdir().unwrap();
    let mut outputs = Vec::new();
    for session in [
        serde_json::json!("probe-1"),
        serde_json::json!(REAL),
        serde_json::Value::Null,
    ] {
        let payload = serde_json::json!({
            "session_id": session,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git reset --hard HEAD~1"},
        });
        let out = run(
            metrics.path(),
            &["cadence", "git-safety"],
            &payload.to_string(),
        );
        assert_eq!(out.status.code(), Some(2), "{session}");
        outputs.push((out.stdout, out.stderr));
    }
    assert!(outputs.iter().all(|o| *o == outputs[0]), "same message");

    let real = serde_json::json!(REAL);
    let null = serde_json::Value::Null;
    assert_eq!(
        cat_sessions(metrics.path(), &[]),
        [real.clone(), null.clone()]
    );
    assert_eq!(
        cat_sessions(metrics.path(), &["--include-test-rows"]),
        [serde_json::json!("probe-1"), real, null]
    );
    assert!(metrics.path().join("denials.testrows.jsonl").is_file());
    assert!(!metrics.path().join("failopen.jsonl").exists());
}
