//! Integration tests for `metrics log-session` — the `sessions.jsonl` writer
//! that fires at `SessionEnd` (O3).
//!
//! The binary is spawned as a child process with `CADENCE_METRICS_DIR` pointed
//! at a per-test tempdir, so the write lands nowhere real and the env override
//! is isolated (never touches the test runner's process-global env).

mod support;

use std::io::Write;
use std::process::Command;

fn cadence_hooks() -> Command {
    let mut cmd = support::cadence_hooks();
    // Don't inherit env that would re-price the logger.
    cmd.env_remove("CLAUDECODE");
    cmd.env_remove("CADENCE_METRICS_PRICES");
    cmd
}

/// Spawn the binary with JSON on stdin and return the completed output.
fn run_with_stdin(mut cmd: Command, input: &str) -> std::process::Output {
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("failed to execute binary");
    if let Some(ref mut stdin) = child.stdin {
        match stdin.write_all(input.as_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("failed to write to child stdin: {e}"),
        }
    }
    child.wait_with_output().expect("failed to wait on binary")
}

/// Build a SessionEnd payload with **structural** JSON escaping.
///
/// The transcript path is a tempdir path — on Windows that's `C:\Users\...`,
/// whose backslashes are invalid JSON escapes. Interpolating it into a raw
/// string template with `format!` would produce unparseable JSON, `MetricsInput`
/// would fail to deserialize, and the logger would silently fail open (no row).
/// Building the payload with `serde_json::json!` escapes the path correctly on
/// every platform (#170).
fn session_payload(
    session_id: &str,
    event: &str,
    transcript: &std::path::Path,
    reason: Option<&str>,
) -> String {
    let mut obj = serde_json::json!({
        "session_id": session_id,
        "hook_event_name": event,
        "transcript_path": transcript.to_string_lossy(),
        "cwd": "/tmp",
    });
    if let Some(r) = reason {
        obj["reason"] = serde_json::Value::String(r.to_string());
    }
    obj.to_string()
}

/// A transcript with two priced assistant messages. Written to `path`.
fn write_transcript(path: &std::path::Path) {
    let transcript = [
        r#"{"type":"user","message":{"role":"user","content":"hi"}}"#,
        r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":1000,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":100}}}"#,
        r#"{"message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":2000,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":200}}}"#,
    ]
    .join("\n");
    std::fs::write(path, transcript).expect("write transcript");
}

// ── RED-first: no row without a SessionEnd event ─────────────────────────

#[test]
fn non_session_end_event_writes_no_row() {
    // The gate: a PostToolUse payload (wrong event) must not write a session
    // row. This is the RED assertion — the absence the writer must respect.
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);

    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", dir.path());
    cmd.args(["metrics", "log-session"]);
    let payload = session_payload(
        "00000000-0000-4000-8000-000000000001",
        "PostToolUse",
        &transcript,
        None,
    );
    let output = run_with_stdin(cmd, &payload);

    assert_eq!(output.status.code(), Some(0), "loggers always exit 0");
    assert!(
        !dir.path().join("sessions.jsonl").exists(),
        "no row for a non-SessionEnd event"
    );
}

// ── GREEN: one row at SessionEnd, with the full schema ───────────────────

#[test]
fn session_end_writes_one_priced_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);

    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", dir.path());
    cmd.args(["metrics", "log-session"]);
    let payload = session_payload(
        "00000000-0000-4000-8000-000000000001",
        "SessionEnd",
        &transcript,
        Some("prompt_input_exit"),
    );
    let output = run_with_stdin(cmd, &payload);
    assert_eq!(output.status.code(), Some(0), "loggers always exit 0");

    let contents = std::fs::read_to_string(dir.path().join("sessions.jsonl"))
        .expect("sessions.jsonl must exist after SessionEnd");
    let lines: Vec<&str> = contents.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 1, "exactly one row, got: {contents}");

    let row: serde_json::Value = serde_json::from_str(lines[0]).expect("row parses as JSON");
    assert_eq!(row["sessionId"], "00000000-0000-4000-8000-000000000001");
    assert_eq!(row["reason"], "prompt_input_exit");
    assert_eq!(row["model"], "claude-opus-4-7");
    // tokens == whole-transcript sum (m1 + m2).
    assert_eq!(row["tokens"]["input"], 3000);
    assert_eq!(row["tokens"]["output"], 300);
    assert_eq!(row["messagesScanned"], 2);
    // A priced model → positive cost, non-empty byModel, empty unpricedModels.
    assert!(
        row["costUsd"].as_f64().unwrap() > 0.0,
        "priced model costs > 0"
    );
    assert!(!row["byModel"].as_array().unwrap().is_empty());
    assert!(row["unpricedModels"].as_array().unwrap().is_empty());
}

#[test]
fn unpriced_model_lands_in_unpriced_never_silently_zero() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    // `gpt-9` is absent from the embedded price table (#95).
    std::fs::write(
        &transcript,
        r#"{"message":{"id":"m1","role":"assistant","model":"gpt-9","usage":{"input_tokens":100,"output_tokens":10}}}"#,
    )
    .expect("write transcript");

    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", dir.path());
    cmd.args(["metrics", "log-session"]);
    let payload = session_payload(
        "00000000-0000-4000-8000-000000000002",
        "SessionEnd",
        &transcript,
        None,
    );
    let output = run_with_stdin(cmd, &payload);
    assert_eq!(output.status.code(), Some(0));

    let contents = std::fs::read_to_string(dir.path().join("sessions.jsonl")).expect("row written");
    let row: serde_json::Value =
        serde_json::from_str(contents.lines().next().unwrap()).expect("parse");
    let unpriced = row["unpricedModels"].as_array().unwrap();
    assert_eq!(unpriced.len(), 1);
    assert_eq!(unpriced[0], "gpt-9");
    assert!(row["reason"].is_null(), "absent reason → null");
}

// ── Session bounds: log-session-start / log-session round trip (#182) ────

/// Build a SessionStart payload for `metrics log-session-start`.
fn session_start_payload(session_id: &str) -> String {
    serde_json::json!({
        "session_id": session_id,
        "hook_event_name": "SessionStart",
        "cwd": "/tmp",
    })
    .to_string()
}

#[test]
fn session_start_then_end_round_trip_computes_duration() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);

    let mut start_cmd = cadence_hooks();
    start_cmd.env("CADENCE_METRICS_DIR", dir.path());
    start_cmd.args(["metrics", "log-session-start"]);
    let start_output = run_with_stdin(
        start_cmd,
        &session_start_payload("00000000-0000-4000-8000-000000000004"),
    );
    assert_eq!(start_output.status.code(), Some(0), "loggers always exit 0");

    let mut end_cmd = cadence_hooks();
    end_cmd.env("CADENCE_METRICS_DIR", dir.path());
    end_cmd.args(["metrics", "log-session"]);
    let payload = session_payload(
        "00000000-0000-4000-8000-000000000004",
        "SessionEnd",
        &transcript,
        None,
    );
    let end_output = run_with_stdin(end_cmd, &payload);
    assert_eq!(end_output.status.code(), Some(0), "loggers always exit 0");

    let contents = std::fs::read_to_string(dir.path().join("sessions.jsonl"))
        .expect("sessions.jsonl must exist after SessionEnd");
    let row: serde_json::Value =
        serde_json::from_str(contents.lines().next().unwrap()).expect("row parses as JSON");
    assert!(row["startTs"].is_string(), "startTs should be stamped");
    assert!(row["endTs"].is_string(), "endTs should be stamped");
    assert!(
        row["durationMs"].as_i64().unwrap() >= 0,
        "durationMs should be a non-negative number: {row}"
    );

    // The `.start` marker is consumed — a second SessionEnd for the same
    // session must not see a stale duration.
    assert!(
        !dir.path()
            .join("state")
            .join("00000000-0000-4000-8000-000000000004.start")
            .exists(),
        "start marker must be consumed"
    );
}

#[test]
fn session_end_without_start_marker_has_null_bounds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);

    // No log-session-start ran for this session — SessionEnd fires on its own.
    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", dir.path());
    cmd.args(["metrics", "log-session"]);
    let payload = session_payload(
        "00000000-0000-4000-8000-000000000005",
        "SessionEnd",
        &transcript,
        None,
    );
    let output = run_with_stdin(cmd, &payload);
    assert_eq!(output.status.code(), Some(0));

    let contents = std::fs::read_to_string(dir.path().join("sessions.jsonl")).expect("row written");
    let row: serde_json::Value =
        serde_json::from_str(contents.lines().next().unwrap()).expect("parse");
    assert!(row["startTs"].is_null(), "no marker → startTs null");
    assert!(row["durationMs"].is_null(), "no marker → durationMs null");
    assert!(row["endTs"].is_string(), "endTs is always stamped");
    assert_eq!(row["commits"], 0, "no commits.jsonl → commits 0");
}

#[test]
fn session_end_counts_commits_for_this_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);

    // Seed commits.jsonl with 2 rows for this session and 1 for another.
    let commits_jsonl = [
        r#"{"sessionId":"00000000-0000-4000-8000-000000000006"}"#,
        r#"{"sessionId":"other-session"}"#,
        r#"{"sessionId":"00000000-0000-4000-8000-000000000006"}"#,
    ]
    .join("\n");
    std::fs::write(dir.path().join("commits.jsonl"), commits_jsonl).expect("seed commits.jsonl");

    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", dir.path());
    cmd.args(["metrics", "log-session"]);
    let payload = session_payload(
        "00000000-0000-4000-8000-000000000006",
        "SessionEnd",
        &transcript,
        None,
    );
    let output = run_with_stdin(cmd, &payload);
    assert_eq!(output.status.code(), Some(0));

    let contents = std::fs::read_to_string(dir.path().join("sessions.jsonl")).expect("row written");
    let row: serde_json::Value =
        serde_json::from_str(contents.lines().next().unwrap()).expect("parse");
    assert_eq!(row["commits"], 2, "only this session's commit rows count");
}

/// cadence-hooks#1589: a session started under this binary has a commit
/// counter, and SessionEnd takes its count from it, not from the ledger. The
/// seeded ledger rows would say 2; the counter says 0, and wins. The counter
/// is removed once read.
#[test]
fn session_end_counts_commits_from_the_counter_not_the_ledger() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);
    let ledger = [
        r#"{"sessionId":"00000000-0000-4000-8000-000000000007"}"#,
        r#"{"sessionId":"00000000-0000-4000-8000-000000000007"}"#,
    ]
    .join("\n");
    std::fs::write(dir.path().join("commits.jsonl"), ledger).expect("seed commits.jsonl");

    for (sub, event) in [
        ("log-session-start", "SessionStart"),
        ("log-session", "SessionEnd"),
    ] {
        let payload = with_source(
            &session_payload(
                "00000000-0000-4000-8000-000000000007",
                event,
                &transcript,
                None,
            ),
            "startup",
        );
        run_metrics(dir.path(), sub, &payload);
    }

    let contents = std::fs::read_to_string(dir.path().join("sessions.jsonl")).expect("row written");
    let row: serde_json::Value =
        serde_json::from_str(contents.lines().next().unwrap()).expect("parse");
    assert_eq!(row["commits"], 0, "the counter, not the ledger, decides");
    assert!(
        !dir.path()
            .join("state/commits/00000000-0000-4000-8000-000000000007")
            .exists(),
        "SessionEnd removes the counter it read"
    );
}

fn with_source(payload: &str, source: &str) -> String {
    let mut v: serde_json::Value = serde_json::from_str(payload).expect("payload json");
    v["source"] = serde_json::Value::String(source.into());
    v.to_string()
}

fn run_metrics(metrics: &std::path::Path, sub: &str, payload: &str) {
    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", metrics);
    cmd.args(["metrics", sub]);
    assert_eq!(run_with_stdin(cmd, payload).status.code(), Some(0), "{sub}");
}

/// A resume after SessionEnd gets no counter, so its commit count comes from
/// the ledger and still includes the commits made before the resume.
#[test]
fn a_resumed_session_counts_its_earlier_commits_from_the_ledger() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);
    let start = |src: &str| {
        with_source(
            &session_payload(
                "00000000-0000-4000-8000-000000000008",
                "SessionStart",
                &transcript,
                None,
            ),
            src,
        )
    };
    let end = session_payload(
        "00000000-0000-4000-8000-000000000008",
        "SessionEnd",
        &transcript,
        None,
    );
    run_metrics(dir.path(), "log-session-start", &start("startup"));
    run_metrics(dir.path(), "log-session", &end);
    // Two commits landed in the ledger before the resume.
    let ledger = [
        r#"{"sessionId":"00000000-0000-4000-8000-000000000008"}"#,
        r#"{"sessionId":"00000000-0000-4000-8000-000000000008"}"#,
    ]
    .join("\n");
    std::fs::write(dir.path().join("commits.jsonl"), ledger).expect("seed commits.jsonl");
    run_metrics(dir.path(), "log-session-start", &start("resume"));
    assert!(
        !dir.path()
            .join("state/commits/00000000-0000-4000-8000-000000000008")
            .exists(),
        "a resume starts no counter"
    );
    run_metrics(dir.path(), "log-session", &end);
    let contents = std::fs::read_to_string(dir.path().join("sessions.jsonl")).expect("rows");
    let last: serde_json::Value =
        serde_json::from_str(contents.lines().last().unwrap()).expect("parse");
    assert_eq!(last["commits"], 2, "the pre-resume commits still count");
}

/// A scratch repo with one commit; returns its HEAD. Isolated from the
/// operator's git config.
fn git_repo(dir: &std::path::Path) -> String {
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@invalid")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    std::fs::create_dir_all(dir).unwrap();
    git(&["init", "-q"]);
    git(&["commit", "-q", "--allow-empty", "-m", "one"]);
    git(&["rev-parse", "HEAD"])
}

/// Land a second commit in `repo` with `before` as the snapshot, then run
/// `log-commit` for `session`.
fn commit_and_log(
    metrics: &std::path::Path,
    repo: &std::path::Path,
    session: &str,
    transcript: &std::path::Path,
) {
    let before = git_repo_head(repo);
    let state = metrics.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join(format!("{session}.before")), &before).unwrap();
    let status = std::process::Command::new("git")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "two",
        ])
        .current_dir(repo)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@invalid")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@invalid")
        .status()
        .expect("git commit");
    assert!(status.success());
    let payload = serde_json::json!({
        "session_id": session,
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git commit -m two"},
        "transcript_path": transcript.to_string_lossy(),
        "cwd": repo.to_string_lossy(),
    })
    .to_string();
    run_metrics(metrics, "log-commit", &payload);
}

fn git_repo_head(repo: &std::path::Path) -> String {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("git rev-parse");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_rows(metrics: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(metrics.join("commits.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("row"))
        .collect()
}

/// With a counter, log-commit resumes from the counter's `last`, not from the
/// ledger: `last` says m1 and the ledger says m2, and the new row's
/// `sinceMarker` is m1. The commit then bumps the counter and moves `last`.
#[test]
fn log_commit_resumes_from_the_counter_not_the_ledger() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (metrics, repo) = (dir.path().join("metrics"), dir.path().join("repo"));
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);
    git_repo(&repo);
    let start = with_source(
        &session_payload(
            "00000000-0000-4000-8000-000000000009",
            "SessionStart",
            &transcript,
            None,
        ),
        "startup",
    );
    run_metrics(&metrics, "log-session-start", &start);
    std::fs::write(
        metrics.join("state/commits/00000000-0000-4000-8000-000000000009/last"),
        "m1",
    )
    .unwrap();
    std::fs::write(
        metrics.join("commits.jsonl"),
        "{\"sessionId\":\"00000000-0000-4000-8000-000000000009\",\"lastMessageId\":\"m2\"}\n",
    )
    .unwrap();
    commit_and_log(
        &metrics,
        &repo,
        "00000000-0000-4000-8000-000000000009",
        &transcript,
    );
    let rows = commit_rows(&metrics);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[1]["sinceMarker"], "m1");
    let count =
        std::fs::metadata(metrics.join("state/commits/00000000-0000-4000-8000-000000000009/count"))
            .unwrap()
            .len();
    assert_eq!(count, 1);
    assert_eq!(
        std::fs::read_to_string(
            metrics.join("state/commits/00000000-0000-4000-8000-000000000009/last")
        )
        .unwrap(),
        "m2"
    );
}

/// Without a counter (a session from before the upgrade), log-commit resumes
/// from the ledger and creates no counter.
#[test]
fn log_commit_without_a_counter_uses_the_ledger_and_creates_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (metrics, repo) = (dir.path().join("metrics"), dir.path().join("repo"));
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);
    git_repo(&repo);
    std::fs::create_dir_all(&metrics).unwrap();
    std::fs::write(
        metrics.join("commits.jsonl"),
        "{\"sessionId\":\"00000000-0000-4000-8000-000000000010\",\"lastMessageId\":\"m1\"}\n",
    )
    .unwrap();
    commit_and_log(
        &metrics,
        &repo,
        "00000000-0000-4000-8000-000000000010",
        &transcript,
    );
    let rows = commit_rows(&metrics);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[1]["sinceMarker"], "m1");
    // No `count` or `last`, so a later commit still reads the ledger.
    let state = metrics.join("state/commits/00000000-0000-4000-8000-000000000010");
    let mut left: Vec<_> = std::fs::read_dir(state)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    left.sort();
    assert_eq!(left, ["billed", "offset"]);
}

/// A row that fails to write leaves the counter where it was.
#[test]
fn a_failed_commit_row_leaves_the_counter_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (metrics, repo) = (dir.path().join("metrics"), dir.path().join("repo"));
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);
    git_repo(&repo);
    let start = with_source(
        &session_payload(
            "00000000-0000-4000-8000-000000000011",
            "SessionStart",
            &transcript,
            None,
        ),
        "startup",
    );
    run_metrics(&metrics, "log-session-start", &start);
    std::fs::create_dir_all(metrics.join("commits.jsonl")).unwrap();
    commit_and_log(
        &metrics,
        &repo,
        "00000000-0000-4000-8000-000000000011",
        &transcript,
    );
    let count =
        std::fs::metadata(metrics.join("state/commits/00000000-0000-4000-8000-000000000011/count"))
            .unwrap()
            .len();
    assert_eq!(count, 0);
}

// ── Fail-open: an unwritable metrics dir never perturbs the exit code ─────

#[test]
fn unwritable_metrics_dir_fails_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);

    // Point CADENCE_METRICS_DIR at a *file* — create_dir_all fails, the write
    // is skipped, and the logger still exits 0 without panicking.
    let blocker = dir.path().join("not-a-dir");
    std::fs::write(&blocker, "x").expect("write blocker file");

    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", &blocker);
    cmd.args(["metrics", "log-session"]);
    let payload = session_payload(
        "00000000-0000-4000-8000-000000000003",
        "SessionEnd",
        &transcript,
        None,
    );
    let output = run_with_stdin(cmd, &payload);
    assert_eq!(output.status.code(), Some(0), "fail-open: still exits 0");
}

// ── The grading key (cadence-ecosystem#524) ──────────────────────────────

/// A transcript with two real gaps: one under the cache TTL and one over it.
///
/// The timestamps are what make this a grading fixture rather than a token
/// one — `write_transcript` above carries none, so it grades to all zeroes and
/// could not tell a working grader from a stubbed one.
fn write_timestamped_transcript(path: &std::path::Path) {
    let transcript = [
        r#"{"type":"user","timestamp":"2020-01-01T00:00:00Z","message":{"role":"user","content":"hi"}}"#,
        // 46 minutes: a gap, but under the 1h TTL, so a measured zero.
        r#"{"type":"assistant","timestamp":"2020-01-01T00:46:00Z","message":{"id":"m1","role":"assistant","model":"claude-opus-5","usage":{"input_tokens":1000,"cache_creation_input_tokens":500000,"cache_read_input_tokens":0,"output_tokens":100}}}"#,
        // 2 hours: over the TTL, restarting on a priced model.
        r#"{"type":"assistant","timestamp":"2020-01-01T02:46:00Z","message":{"id":"m2","role":"assistant","model":"claude-opus-5","usage":{"input_tokens":2000,"cache_creation_input_tokens":1000000,"cache_read_input_tokens":0,"output_tokens":200}}}"#,
    ]
    .join("\n");
    std::fs::write(path, transcript).expect("write transcript");
}

#[test]
fn session_end_row_carries_a_grading() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_timestamped_transcript(&transcript);

    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", dir.path());
    cmd.args(["metrics", "log-session"]);
    let payload = session_payload(
        "00000000-0000-4000-8000-000000000012",
        "SessionEnd",
        &transcript,
        Some("clear"),
    );
    let output = run_with_stdin(cmd, &payload);
    assert_eq!(output.status.code(), Some(0), "loggers always exit 0");

    let contents = std::fs::read_to_string(dir.path().join("sessions.jsonl"))
        .expect("sessions.jsonl must exist after SessionEnd");
    let row: serde_json::Value =
        serde_json::from_str(contents.lines().next().expect("one row")).expect("row parses");

    // Additive — the version does not move for a new key.
    assert_eq!(row["schemaVersion"], 3, "additive fields do not bump");

    assert_eq!(
        row["startupTokens"],
        serde_json::json!({"input": 1000, "cacheCreate": 500000, "cacheRead": 0, "total": 501000}),
        "turn 1's usage is the startup tax"
    );

    let g = &row["grading"];
    assert!(
        g.is_object(),
        "grading is always an object, never null: {row}"
    );
    assert_eq!(g["wallClockMs"], 9_960_000, "00:00:00 -> 02:46:00");
    assert_eq!(g["gaps"].as_array().expect("gaps array").len(), 2);
    assert_eq!(
        g["gaps"][0]["coldRestartUsd"], 0.0,
        "46 minutes is under the TTL — a measured zero, not a null"
    );
    // 1,000,000 tokens x (10.00 - 0.50) / 1e6 = 9.50, at the embedded rates.
    assert_eq!(g["gaps"][1]["coldRestartUsd"], 9.5);
    assert_eq!(g["coldRestartUsdTotal"], 9.5);
    assert_eq!(g["assistantTurns"], 2);
    assert_eq!(g["userPrompts"], 1);
    assert_eq!(g["flags"]["afkGap"], true);
    assert_eq!(g["flags"]["coldRestart"], true);
    assert_eq!(g["config"]["grindTurnsPerPrompt"], 30.0);

    // The invariant that outranks every field above.
    assert!(
        !contents.contains("\"hi\""),
        "no prompt text may reach a metrics record: {contents}"
    );
}

#[test]
fn session_end_records_outcomes_links_and_interrupts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);
    let extra = [
        r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"git push -u origin feat"}}]}}"#,
        r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"t2","name":"Edit","input":{"file_path":"/r/a.rs"}}]}}"#,
        r#"{"type":"pr-link","sessionId":"00000000-0000-4000-8000-000000000001","prUrl":"https://github.com/o/r/pull/7"}"#,
        r#"{"type":"user","message":{"role":"user","content":"[Request interrupted by user]"}}"#,
    ];
    let mut body = std::fs::read_to_string(&transcript).expect("read transcript");
    for line in extra {
        body.push('\n');
        body.push_str(line);
    }
    std::fs::write(&transcript, body).expect("write transcript");

    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", dir.path());
    cmd.args(["metrics", "log-session"]);
    let output = run_with_stdin(
        cmd,
        &session_payload(
            "00000000-0000-4000-8000-000000000001",
            "SessionEnd",
            &transcript,
            None,
        ),
    );
    assert_eq!(output.status.code(), Some(0), "loggers always exit 0");

    let contents = std::fs::read_to_string(dir.path().join("sessions.jsonl")).expect("row written");
    let row: serde_json::Value = serde_json::from_str(contents.trim()).expect("row parses");
    assert_eq!(row["outcomes"]["pushes"], 1);
    assert_eq!(row["outcomes"]["filesWritten"], 1);
    assert_eq!(
        row["prLinks"],
        serde_json::json!(["https://github.com/o/r/pull/7"])
    );
    assert_eq!(row["interrupts"], 1);
    assert!(row["assistantExecMs"].is_i64(), "{row}");
    assert!(row["humanSteeringMs"].is_i64(), "{row}");
    assert!(
        row.get("startupTokens").is_none(),
        "no timestamped assistant turn, so no startup tax: {row}"
    );
}

#[test]
fn subagent_stop_row_carries_the_agents_startup_tokens() {
    let dir = tempfile::tempdir().expect("tempdir");
    let parent = dir
        .path()
        .join("00000000-0000-4000-8000-000000000013.jsonl");
    std::fs::write(&parent, "").expect("write parent");
    let agents = dir
        .path()
        .join("00000000-0000-4000-8000-000000000013")
        .join("subagents");
    std::fs::create_dir_all(&agents).expect("agent dir");
    let agent = [
        r#"{"type":"user","isSidechain":true,"timestamp":"2020-01-01T00:00:00Z","message":{"role":"user","content":"brief"}}"#,
        r#"{"type":"assistant","isSidechain":true,"timestamp":"2020-01-01T00:00:01Z","message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":3,"cache_creation_input_tokens":12000,"cache_read_input_tokens":20000,"output_tokens":10}}}"#,
        r#"{"type":"assistant","isSidechain":true,"timestamp":"2020-01-01T00:00:09Z","message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":5,"cache_creation_input_tokens":100,"cache_read_input_tokens":32000,"output_tokens":10}}}"#,
    ]
    .join("\n");
    std::fs::write(agents.join("agent-a1.jsonl"), agent).expect("write agent");

    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", dir.path());
    cmd.args(["metrics", "log-subagent"]);
    let payload = serde_json::json!({
        "session_id": "00000000-0000-4000-8000-000000000013",
        "hook_event_name": "SubagentStop",
        "transcript_path": parent.to_string_lossy(),
        "agent_id": "a1",
        "agent_type": "Explore",
        "cwd": "/tmp",
    });
    let output = run_with_stdin(cmd, &payload.to_string());
    assert_eq!(output.status.code(), Some(0), "loggers always exit 0");

    let contents =
        std::fs::read_to_string(dir.path().join("subagents.jsonl")).expect("row written");
    let row: serde_json::Value = serde_json::from_str(contents.trim()).expect("row parses");
    assert_eq!(
        row["startupTokens"],
        serde_json::json!({"input": 3, "cacheCreate": 12000, "cacheRead": 20000, "total": 32003}),
        "{row}"
    );
    assert!(!contents.contains("brief"), "no prompt text: {contents}");
}

#[test]
fn hook_runs_roll_up_onto_the_session_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let transcript = dir.path().join("transcript.jsonl");
    write_timestamped_transcript(&transcript);

    // Two logger runs in this session, each timed at the dispatch seam.
    for _ in 0..2 {
        let mut cmd = cadence_hooks();
        cmd.env("CADENCE_METRICS_DIR", dir.path());
        // Pinned on: an inherited opt-out would skip the recording under test.
        cmd.env("CADENCE_HOOK_TIMING_ROLLUP", "1");
        cmd.args(["metrics", "log-subagent"]);
        let payload = serde_json::json!({
            "session_id": "00000000-0000-4000-8000-000000000014",
            "hook_event_name": "SubagentStart",
            "cwd": "/tmp",
        });
        let out = run_with_stdin(cmd, &payload.to_string());
        assert_eq!(out.status.code(), Some(0));
    }
    let times = dir
        .path()
        .join("state/hooktime/00000000-0000-4000-8000-000000000014/times");
    assert!(times.is_file(), "the seam recorded each run");

    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", dir.path());
    cmd.env("CADENCE_HOOK_TIMING_ROLLUP", "1");
    cmd.args(["metrics", "log-session"]);
    let out = run_with_stdin(
        cmd,
        &session_payload(
            "00000000-0000-4000-8000-000000000014",
            "SessionEnd",
            &transcript,
            None,
        ),
    );
    assert_eq!(out.status.code(), Some(0));

    let contents = std::fs::read_to_string(dir.path().join("sessions.jsonl")).expect("row");
    let row: serde_json::Value = serde_json::from_str(contents.trim()).expect("row parses");
    let sub = &row["hookTime"]["byHook"]["log-subagent"];
    assert_eq!(sub["calls"], 2, "{row}");
    assert_eq!(sub["event"], "logger");
    assert!(row["hookTime"]["totalMs"].is_u64());
    assert!(
        !dir.path()
            .join("state/hooktime/00000000-0000-4000-8000-000000000014")
            .exists(),
        "the session's times are removed once rolled up"
    );
}

/// cameronsjo/cadence-hooks#1786: a message with lines on both sides of a
/// commit is billed once, so the commit rows add up to the session row. The
/// second range repeats `m1`, which is not its marker (`m2` is).
#[test]
fn a_message_split_by_a_commit_is_billed_once() {
    split_messages_are_billed_once("00000000-0000-4000-8000-000000000020", &[]);
}

/// The same after a resume, which has no commit counter: an id billed before
/// the resume (range 1) or since it (range 3) is not billed again.
#[test]
fn a_message_split_by_a_commit_is_billed_once_after_a_resume() {
    split_messages_are_billed_once("00000000-0000-4000-8000-000000000021", &[1]);
    split_messages_are_billed_once("00000000-0000-4000-8000-000000000022", &[1, 3]);
}

/// A session whose `billed` file does not reach back to its earlier rows (an
/// older binary wrote them, or the state was swept). The second commit bills
/// `m1` again, but the third must not go back past it and bill `m2` again.
#[test]
fn a_partly_known_session_does_not_bill_older_messages_again() {
    let session = "00000000-0000-4000-8000-000000000023";
    let dir = tempfile::tempdir().expect("tempdir");
    let (metrics, repo) = (dir.path().join("metrics"), dir.path().join("repo"));
    let transcript = dir.path().join("transcript.jsonl");
    git_repo(&repo);
    let mut text = String::new();
    for (i, range) in [&["m1", "m2"][..], &["m1"], &["m3"]]
        .into_iter()
        .enumerate()
    {
        text.extend(range.iter().map(|id| million_token_line(id)));
        std::fs::write(&transcript, &text).unwrap();
        commit_and_log(&metrics, &repo, session, &transcript);
        if i == 0 {
            std::fs::remove_dir_all(metrics.join("state/commits").join(session)).unwrap();
        }
    }
    let rows = commit_rows(&metrics);
    let tokens: Vec<_> = rows.iter().map(|r| r["tokens"]["input"].clone()).collect();
    assert_eq!(tokens, [2_000_000, 1_000_000, 1_000_000], "{rows:?}");
}

/// One transcript line of message `id`, with a million input tokens.
fn million_token_line(id: &str) -> String {
    format!(
        r#"{{"type":"assistant","message":{{"id":"{id}","role":"assistant","model":"claude-opus-4-7","usage":{{"input_tokens":1000000,"output_tokens":0}}}}}}"#
    ) + "\n"
}

/// Commit after each of four ranges, ending and resuming the session before
/// the ranges in `resume_before`, and compare the rows with the session's.
fn split_messages_are_billed_once(session: &str, resume_before: &[usize]) {
    let dir = tempfile::tempdir().expect("tempdir");
    let (metrics, repo) = (dir.path().join("metrics"), dir.path().join("repo"));
    let transcript = dir.path().join("transcript.jsonl");
    git_repo(&repo);
    let start = |source: &str| {
        let payload = session_payload(session, "SessionStart", &transcript, None);
        run_metrics(
            &metrics,
            "log-session-start",
            &with_source(&payload, source),
        );
    };
    let end = || {
        let payload = session_payload(session, "SessionEnd", &transcript, Some("other"));
        run_metrics(&metrics, "log-session", &payload);
    };
    start("startup");

    let mut text = String::new();
    // The third range repeats its marker `m3` after the new `m4`. The last holds
    // only repeats: it keeps its row, at zero cost.
    let ranges = [["m1", "m2"], ["m1", "m3"], ["m4", "m3"], ["m2", "m1"]];
    for (i, range) in ranges.into_iter().enumerate() {
        if resume_before.contains(&i) {
            end();
            start("resume");
        }
        text.extend(range.map(million_token_line));
        std::fs::write(&transcript, &text).unwrap();
        commit_and_log(&metrics, &repo, session, &transcript);
    }
    let rows = commit_rows(&metrics);
    let tokens: Vec<_> = rows.iter().map(|r| r["tokens"]["input"].clone()).collect();
    assert_eq!(tokens, [2_000_000, 1_000_000, 1_000_000, 0], "{rows:?}");

    end();
    // A resumed session has a row per SessionEnd; the latest is its cost.
    let sessions = std::fs::read_to_string(metrics.join("sessions.jsonl")).expect("session row");
    let last: serde_json::Value =
        serde_json::from_str(sessions.lines().last().unwrap()).expect("parse");
    assert_eq!(last["commits"], 4, "every commit is counted");
    let commits: f64 = rows.iter().map(|r| r["costUsd"].as_f64().unwrap()).sum();
    let session_cost = last["costUsd"].as_f64().unwrap();
    assert!(session_cost > 0.0);
    assert!(
        (commits - session_cost).abs() < 1e-9,
        "commits {commits} against session {session_cost}"
    );
}

/// A session whose id is not a UUID has its rows in the side files
/// (cameronsjo/cadence-hooks#1751), and with no counter it must still find its
/// own commits there: each is priced from the one before, and all are counted.
#[test]
fn a_non_uuid_session_finds_its_commits_in_the_side_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (metrics, repo) = (dir.path().join("metrics"), dir.path().join("repo"));
    let transcript = dir.path().join("transcript.jsonl");
    write_transcript(&transcript);
    git_repo(&repo);
    std::fs::create_dir_all(&metrics).unwrap();
    std::fs::write(
        metrics.join("commits.testrows.jsonl"),
        "{\"sessionId\":\"other-id\",\"lastMessageId\":\"m1\"}\n",
    )
    .unwrap();
    commit_and_log(&metrics, &repo, "other-id", &transcript);
    let end = session_payload("other-id", "SessionEnd", &transcript, None);
    run_metrics(&metrics, "log-session", &end);

    let last = |file: &str| -> serde_json::Value {
        let text = std::fs::read_to_string(metrics.join(file)).expect(file);
        serde_json::from_str(text.lines().last().unwrap()).expect("parse")
    };
    assert_eq!(last("commits.testrows.jsonl")["sinceMarker"], "m1");
    assert_eq!(last("sessions.testrows.jsonl")["commits"], 2);
    assert!(!metrics.join("commits.jsonl").exists());
}
