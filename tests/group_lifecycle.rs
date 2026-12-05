//! `cadence-hooks group` over the lifecycle hooks: SessionStart checks and
//! loggers, and the SessionEnd loggers, run in one process and leave what the
//! same hooks leave when each is its own process.

mod support;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use support::cadence_hooks;

const SESSION: &str = "sess-lifecycle-1";

/// One run's private state: repo, metrics dir, marker dir and config dir, so a
/// standalone run and a group run never see each other's registry or markers.
struct World {
    _tmp: tempfile::TempDir,
    repo: PathBuf,
    metrics: PathBuf,
    markers: PathBuf,
    config: PathBuf,
}

fn git(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git runs");
    assert!(out.status.success(), "git {args:?} failed");
}

fn world() -> World {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let repo = root.join("repo");
    for dir in ["repo", "metrics", "markers", "config"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["config", "user.email", "t@t"]);
    git(&repo, &["config", "user.name", "t"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
    World {
        metrics: root.join("metrics"),
        markers: root.join("markers"),
        config: root.join("config"),
        repo,
        _tmp: tmp,
    }
}

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run(w: &World, args: &[&str], event: &str) -> Ran {
    let payload = format!(
        r#"{{"session_id":"{SESSION}","hook_event_name":"{event}","source":"startup","cwd":"{}"}}"#,
        w.repo.display()
    );
    let mut child = cadence_hooks()
        .args(args)
        .current_dir(&w.repo)
        .env("CADENCE_METRICS_DIR", &w.metrics)
        .env("CADENCE_MARKER_DIR", &w.markers)
        .env("CLAUDE_CONFIG_DIR", &w.config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cadence-hooks");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    Ran {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn context(ran: &Ran) -> String {
    if ran.stdout.trim().is_empty() {
        return String::new();
    }
    let v: serde_json::Value = serde_json::from_str(ran.stdout.trim()).expect("JSON envelope");
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], "SessionStart");
    v["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn registry_file(w: &World) -> PathBuf {
    w.repo
        .join(".claude")
        .join("sessions")
        .join(format!("{SESSION}.json"))
}

fn start_marker(w: &World) -> PathBuf {
    w.metrics.join("state").join(format!("{SESSION}.start"))
}

fn drifted_baseline(w: &World) -> PathBuf {
    let path = w.config.join("platform-baseline.json");
    std::fs::write(
        &path,
        r#"{"claude_code":{"last_swept_version":"1.0.0","swept_on":"2026-01-01","sweep_doc":"x"},"cadence_hooks":{"current_version":"99.0.0"}}"#,
    )
    .unwrap();
    path
}

/// The SessionStart group says what its members say alone (same envelope, the
/// `--baseline` option reaching platform-drift) and registers the session and
/// writes the start marker, as the separate processes do.
#[test]
fn session_start_group_matches_the_standalone_hooks() {
    let alone = world();
    let baseline = drifted_baseline(&alone);
    let drift = run(
        &alone,
        &[
            "cadence",
            "platform-drift",
            "--baseline",
            baseline.to_str().unwrap(),
        ],
        "SessionStart",
    );
    let start = run(&alone, &["session", "start"], "SessionStart");
    let logger = run(&alone, &["metrics", "log-session-start"], "SessionStart");
    assert_eq!(drift.code, Some(0), "{}", drift.stderr);
    assert!(
        context(&drift).contains("behind"),
        "the drifted baseline must nudge standalone: {}",
        drift.stdout
    );
    assert!(registry_file(&alone).is_file() && start_marker(&alone).is_file());

    let grouped = world();
    let baseline = drifted_baseline(&grouped);
    let spec = format!("cadence/platform-drift={}", baseline.display());
    let ran = run(
        &grouped,
        &["group", &spec, "session/start", "metrics/log-session-start"],
        "SessionStart",
    );
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    let got = context(&ran);
    for part in [context(&drift), context(&start)] {
        for paragraph in part.split("\n\n").filter(|p| !p.is_empty()) {
            assert!(
                got.contains(paragraph),
                "group output lost a standalone paragraph: {paragraph:?}\n--- group:\n{got}"
            );
        }
    }
    assert!(logger.stdout.trim().is_empty(), "the logger says nothing");
    assert!(
        registry_file(&grouped).is_file(),
        "session/start registered"
    );
    assert!(
        start_marker(&grouped).is_file(),
        "log-session-start wrote its marker"
    );
}

/// `session/end` and `session/backstop-record` in one group still deregister
/// the session, and a logger group emits nothing.
#[test]
fn session_end_group_deregisters_the_session() {
    let w = world();
    run(&w, &["session", "start"], "SessionStart");
    assert!(registry_file(&w).is_file());

    let ran = run(
        &w,
        &["group", "session/end", "session/backstop-record"],
        "SessionEnd",
    );
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(ran.stdout.trim().is_empty(), "stdout: {}", ran.stdout);
    assert!(ran.stderr.trim().is_empty(), "stderr: {}", ran.stderr);
    assert!(
        !registry_file(&w).exists(),
        "session/end removed the record"
    );
}

/// A logger outside the lifecycle set is skipped with a notice, and the rest of
/// the group still runs.
#[test]
fn a_logger_that_cannot_group_is_skipped_and_the_others_run() {
    let w = world();
    let ran = run(
        &w,
        &["group", "metrics/log-commit", "session/start"],
        "SessionStart",
    );
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(
        context(&ran).contains("metrics/log-commit"),
        "{}",
        ran.stdout
    );
    assert!(registry_file(&w).is_file(), "session/start still ran");
}
