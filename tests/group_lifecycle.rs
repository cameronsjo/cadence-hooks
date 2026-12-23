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

/// `canonicalize` (for long names on Windows, where the temp dir can be an
/// 8.3 short path) without the `\\?\` verbatim prefix it adds there: the cwd
/// Claude Code sends is the plain `C:\…` form, so that is what the hooks get.
fn canonical_plain(path: &Path) -> PathBuf {
    let canonical = std::fs::canonicalize(path).unwrap();
    match canonical.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => canonical,
    }
}

fn world() -> World {
    let tmp = tempfile::tempdir().unwrap();
    let root = canonical_plain(tmp.path());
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
    run_env(w, args, event, &[])
}

fn run_env(w: &World, args: &[&str], event: &str, env: &[(&str, &str)]) -> Ran {
    run_payload(w, args, event, env, &[])
}

/// `run_env` with extra top-level payload fields, which override the defaults.
fn run_payload(
    w: &World,
    args: &[&str],
    event: &str,
    env: &[(&str, &str)],
    fields: &[(&str, &str)],
) -> Ran {
    // Built with serde so a Windows path's backslashes are escaped.
    let mut payload = serde_json::json!({
        "session_id": SESSION,
        "hook_event_name": event,
        "source": "startup",
        "cwd": w.repo.to_str().expect("UTF-8 temp path"),
    });
    for (key, value) in fields {
        payload[*key] = serde_json::Value::from(*value);
    }
    let payload = payload.to_string();
    let mut child = cadence_hooks()
        .args(args)
        .current_dir(&w.repo)
        .env("CADENCE_METRICS_DIR", &w.metrics)
        .env("CADENCE_MARKER_DIR", &w.markers)
        .env("CLAUDE_CONFIG_DIR", &w.config)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cadence-hooks");
    // A member set the group rejects exits before reading stdin, so the
    // pipe can close mid-write. That BrokenPipe is expected (#59).
    match child.stdin.take().unwrap().write_all(payload.as_bytes()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => panic!("failed to write to child stdin: {e}"),
    }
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

/// `/clear` ends the session id but not the work: the grouped backstop-record
/// sees the SessionEnd `reason` and leaves no loose-ends marker, while a real
/// exit in the same dirty tree still leaves one (#1928).
#[test]
fn backstop_record_in_a_group_skips_a_clear() {
    let w = world();
    std::fs::write(w.repo.join("dirty.txt"), "x").unwrap();
    let marker = w.repo.join(".claude").join("sessions").join(".loose-ends");
    let end = ["group", "session/end", "session/backstop-record"];

    run(&w, &["session", "start"], "SessionStart");
    let ran = run_payload(&w, &end, "SessionEnd", &[], &[("reason", "clear")]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(!marker.exists(), "a clear must not record loose ends");

    run(&w, &["session", "start"], "SessionStart");
    let ran = run_payload(
        &w,
        &end,
        "SessionEnd",
        &[],
        &[("reason", "prompt_input_exit")],
    );
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(marker.is_file(), "a real exit records loose ends");
}

/// The warn half: a `clear` or `compact` start leaves the marker unread and
/// says nothing, and the next `startup` start shows it (#1928 review). Driven
/// through the grouped hook, so a dispatch that dropped `source` goes red.
#[test]
fn backstop_warn_in_a_group_skips_a_clear_start() {
    let w = world();
    std::fs::write(w.repo.join("dirty.txt"), "x").unwrap();
    let marker = w.repo.join(".claude").join("sessions").join(".loose-ends");
    let end = ["group", "session/end", "session/backstop-record"];
    let start = ["group", "session/start", "session/backstop-warn"];

    run(&w, &["session", "start"], "SessionStart");
    let ran = run_payload(
        &w,
        &end,
        "SessionEnd",
        &[],
        &[("reason", "prompt_input_exit")],
    );
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(marker.is_file(), "a real exit records loose ends");

    for source in ["clear", "compact"] {
        let ran = run_payload(&w, &start, "SessionStart", &[], &[("source", source)]);
        assert_eq!(ran.code, Some(0), "{}", ran.stderr);
        assert!(
            !context(&ran).contains("uncommitted"),
            "{source}: {}",
            ran.stdout
        );
        assert!(marker.is_file(), "{source} must leave the marker");
    }

    let ran = run_payload(&w, &start, "SessionStart", &[], &[("source", "startup")]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(context(&ran).contains("uncommitted"), "{}", ran.stdout);
    assert!(!marker.exists(), "startup consumes the marker");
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

/// `session/end` wired into a PreToolUse group is skipped with a notice and
/// leaves the session registered.
#[test]
fn a_lifecycle_logger_off_its_event_is_skipped() {
    let w = world();
    run(&w, &["session", "start"], "SessionStart");
    assert!(registry_file(&w).is_file());

    let ran = run(
        &w,
        &["group", "session/end", "session/backstop-record"],
        "PreToolUse",
    );
    // Notices with nothing else to say go to stderr as a non-blocking warning
    // (exit 1), as for any group whose only output is a rejected member.
    assert_eq!(ran.code, Some(1), "{}", ran.stderr);
    let said = format!("{}{}", ran.stdout, ran.stderr);
    for hook in ["'end'", "'backstop-record'"] {
        assert!(
            said.contains(hook) && said.contains("SessionEnd logger"),
            "{hook} skip notice missing: {said}"
        );
    }
    assert!(
        registry_file(&w).is_file(),
        "session/end must not deregister on a PreToolUse payload"
    );
}

/// `guardrails/enforcement-status` reports the bypass, so it cannot sit in a
/// group, which the bypass gate stops before any member runs: the member is
/// named under CADENCE_BYPASS=1 instead of going silent, and is rejected
/// with the same notice when no bypass is set.
#[test]
fn a_bypass_exempt_member_is_rejected_and_named_under_bypass() {
    let w = world();
    let args = ["group", "guardrails/enforcement-status", "session/start"];

    let bypassed = run_env(&w, &args, "SessionStart", &[("CADENCE_BYPASS", "1")]);
    assert_eq!(bypassed.code, Some(0), "{}", bypassed.stderr);
    assert!(
        bypassed.stderr.contains(
            "group member 'guardrails/enforcement-status' must keep running under CADENCE_BYPASS"
        ),
        "stderr: {}",
        bypassed.stderr
    );
    assert!(
        !registry_file(&w).exists(),
        "the bypass still stops the rest of the group"
    );

    let plain = run(&w, &args, "SessionStart");
    assert_eq!(plain.code, Some(0), "{}", plain.stderr);
    assert!(
        context(&plain).contains("'guardrails/enforcement-status' must keep running"),
        "stdout: {} stderr: {}",
        plain.stdout,
        plain.stderr
    );
    assert!(registry_file(&w).is_file(), "session/start still ran");
}

/// A member this binary does not know (a plugin newer than the binary) gets
/// its notice once a day. The group runs on every matching tool call, and a
/// notice alone exits 1, which Claude Code shows as "hook failed" each time
/// (#1848). Later calls that day pass silently.
#[test]
fn an_unknown_member_is_named_once_a_day() {
    let w = world();
    let args = ["group", "cadence/no-such-hook"];
    let first = run(&w, &args, "SessionStart");
    assert_eq!(first.code, Some(1), "{}", first.stderr);
    assert!(
        first.stderr.contains("cadence/no-such-hook"),
        "{}",
        first.stderr
    );
    assert!(
        first.stderr.contains("cadence-hooks doctor"),
        "{}",
        first.stderr
    );
    for _ in 0..2 {
        let again = run(&w, &args, "SessionStart");
        assert_eq!(again.code, Some(0), "{}", again.stderr);
        assert!(
            again.stderr.is_empty(),
            "a repeat is silent: {}",
            again.stderr
        );
        assert!(again.stdout.is_empty(), "{}", again.stdout);
    }
    // Another unknown member still gets its own notice the same day.
    let other = run(&w, &["group", "cadence/other-hook"], "SessionStart");
    assert_eq!(other.code, Some(1), "{}", other.stderr);
    assert!(
        other.stderr.contains("cadence/other-hook"),
        "{}",
        other.stderr
    );
}
