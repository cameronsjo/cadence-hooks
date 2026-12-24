//! Integration tests for `metrics snapshot` + `metrics log-commit` when the
//! commit command `cd`s into another repo first (cameronsjo/cadence-hooks#1734,
//! #1768) or names one with `git -C` (#1767).
//!
//! The fixture is an outer repo `R` holding an independent nested repo
//! `R/inner`, each with its own first commit, so their HEADs differ. A fresh
//! linked worktree would start at `R`'s HEAD and hide the bug.
//!
//! The binary runs with `CADENCE_METRICS_DIR` pointed at a per-test tempdir.
//!
//! Unix only: the fixture paths go into shell `cd` commands and are
//! canonicalized, and on Windows that yields `\\?\` verbatim paths the shell
//! reader would take as escapes. The marker parse is covered on every
//! platform by `common`'s unit tests.
#![cfg(unix)]

mod support;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const SESSION: &str = "00000000-0000-4000-8000-000000000001";

fn run_metrics(metrics: &Path, sub: &str, payload: &str) {
    let mut cmd = support::cadence_hooks();
    cmd.env_remove("CLAUDECODE");
    cmd.env_remove("CADENCE_METRICS_PRICES");
    cmd.env("CADENCE_METRICS_DIR", metrics);
    cmd.args(["metrics", sub]);
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("failed to execute binary");
    if let Some(ref mut stdin) = child.stdin {
        match stdin.write_all(payload.as_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("failed to write to child stdin: {e}"),
        }
    }
    let out = child.wait_with_output().expect("failed to wait on binary");
    assert_eq!(out.status.code(), Some(0), "{sub}");
}

/// Without a transcript `log-commit` returns before it reads the marker.
fn write_transcript(path: &Path) {
    let transcript = [
        r#"{"type":"user","message":{"role":"user","content":"hi"}}"#,
        r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":1000,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":100}}}"#,
    ]
    .join("\n");
    std::fs::write(path, transcript).expect("write transcript");
}

/// Run hermetic git in `dir` and return its trimmed stdout.
fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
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
}

fn init_repo(dir: &Path, message: &str) -> String {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q"]);
    git(dir, &["commit", "-q", "--allow-empty", "-m", message]);
    git(dir, &["rev-parse", "HEAD"])
}

struct Fixture {
    _tmp: tempfile::TempDir,
    metrics: PathBuf,
    transcript: PathBuf,
    outer: PathBuf,
    inner: PathBuf,
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().canonicalize().unwrap();
    let outer = root.join("R");
    let inner = outer.join("inner");
    let outer_head = init_repo(&outer, "outer");
    let inner_head = init_repo(&inner, "inner");
    assert_ne!(outer_head, inner_head, "fixture repos must start apart");
    let transcript = root.join("transcript.jsonl");
    write_transcript(&transcript);
    Fixture {
        metrics: root.join("metrics"),
        transcript,
        outer,
        inner,
        _tmp: tmp,
    }
}

fn payload(f: &Fixture, event: &str, command: &str, cwd: &Path) -> String {
    serde_json::json!({
        "session_id": SESSION,
        "hook_event_name": event,
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "transcript_path": f.transcript.to_string_lossy(),
        "cwd": cwd.to_string_lossy(),
    })
    .to_string()
}

fn marker(f: &Fixture) -> String {
    std::fs::read_to_string(f.metrics.join("state").join(format!("{SESSION}.before")))
        .expect("snapshot wrote a marker")
}

fn commit_rows(metrics: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(metrics.join("commits.jsonl"))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("row"))
        .collect()
}

/// Snapshot from `R` with `cd inner && git commit`, optionally commit in
/// `inner`, then run `log-commit` from `post_cwd`. Returns inner's HEAD
/// before and after.
fn commit_through_cd(f: &Fixture, commit: bool, post_cwd: &Path) -> (String, String) {
    let command = "cd inner && git commit -m two";
    let before = git(&f.inner, &["rev-parse", "HEAD"]);
    run_metrics(
        &f.metrics,
        "snapshot",
        &payload(f, "PreToolUse", command, &f.outer),
    );
    if commit {
        git(&f.inner, &["commit", "-q", "--allow-empty", "-m", "two"]);
    }
    let after = git(&f.inner, &["rev-parse", "HEAD"]);
    run_metrics(
        &f.metrics,
        "log-commit",
        &payload(f, "PostToolUse", command, post_cwd),
    );
    (before, after)
}

/// The `cd` persisted, so PostToolUse `cwd` is `R/inner`. Before this fix the
/// row's `commitHashBefore` was `R`'s HEAD.
#[test]
fn a_persisted_cd_logs_both_shas_from_the_inner_repo() {
    let f = fixture();
    let inner = f.inner.clone();
    let (before, after) = commit_through_cd(&f, true, &inner);
    let rows = commit_rows(&f.metrics);
    assert_eq!(rows.len(), 1, "one row: {rows:?}");
    assert_eq!(rows[0]["commitHashBefore"], before.as_str());
    assert_eq!(rows[0]["commitHashAfter"], after.as_str());
    assert_eq!(rows[0]["repo"], "inner");
}

/// The `cd` did not persist, so PostToolUse `cwd` is still `R`. Before this
/// fix no row was written, because `R`'s HEAD never moved.
#[test]
fn an_unpersisted_cd_still_logs_the_commit() {
    let f = fixture();
    let outer = f.outer.clone();
    let (before, after) = commit_through_cd(&f, true, &outer);
    let rows = commit_rows(&f.metrics);
    assert_eq!(rows.len(), 1, "one row: {rows:?}");
    assert_eq!(rows[0]["commitHashBefore"], before.as_str());
    assert_eq!(rows[0]["commitHashAfter"], after.as_str());
    assert_eq!(rows[0]["repo"], "inner");
}

/// A `cd inner && git commit` that commits nothing writes no row. Before this
/// fix the differing HEADs of `R` and `inner` wrote a phantom one.
#[test]
fn a_cd_commit_that_lands_nothing_writes_no_row() {
    let f = fixture();
    let inner = f.inner.clone();
    let (before, after) = commit_through_cd(&f, false, &inner);
    assert_eq!(before, after);
    assert!(commit_rows(&f.metrics).is_empty());
}

/// Snapshot from `R/inner` with `cd <outside repo> && git commit`, optionally
/// commit there, then run `log-commit` with the `cd` persisted.
fn commit_outside_the_tree(f: &Fixture, commit: bool) -> PathBuf {
    let other = f.outer.parent().unwrap().join("other");
    init_repo(&other, "other");
    let command = format!("cd {} && git commit -m two", other.to_string_lossy());
    run_metrics(
        &f.metrics,
        "snapshot",
        &payload(f, "PreToolUse", &command, &f.inner),
    );
    let inner_head = git(&f.inner, &["rev-parse", "HEAD"]);
    assert_eq!(
        marker(f),
        format!("{inner_head}\n{}\nunresolved", f.inner.display()),
        "the marker names the directory HEAD was read from"
    );
    if commit {
        git(&other, &["commit", "-q", "--allow-empty", "-m", "two"]);
    }
    run_metrics(
        &f.metrics,
        "log-commit",
        &payload(f, "PostToolUse", &command, &other),
    );
    other
}

/// cameronsjo/cadence-hooks#1768: before-SHA from one repo, after-SHA from
/// another. The row is dropped, and the session's next commit still prices
/// everything since `session-start`.
#[test]
fn a_persisted_cd_outside_the_session_tree_writes_no_row() {
    let f = fixture();
    let start = serde_json::json!({
        "session_id": SESSION,
        "hook_event_name": "SessionStart",
        "source": "startup",
        "cwd": f.outer.to_string_lossy(),
    });
    run_metrics(&f.metrics, "log-session-start", &start.to_string());
    commit_outside_the_tree(&f, true);
    let rows = commit_rows(&f.metrics);
    assert!(rows.is_empty(), "a cross-repo row: {rows:?}");

    let inner = f.inner.clone();
    commit_through_cd(&f, true, &inner);
    let rows = commit_rows(&f.metrics);
    assert_eq!(rows.len(), 1, "one row: {rows:?}");
    assert_eq!(rows[0]["sinceMarker"], "session-start");
    assert_eq!(rows[0]["messagesScanned"], 1);
}

/// The same `cd` with nothing committed wrote a phantom row.
#[test]
fn a_cd_outside_the_session_tree_that_lands_nothing_writes_no_row() {
    let f = fixture();
    commit_outside_the_tree(&f, false);
    let rows = commit_rows(&f.metrics);
    assert!(rows.is_empty(), "a phantom row: {rows:?}");
}

/// A `cd` the snapshot cannot be sure of (`cd sub || exit`) that stays in the
/// same repo still logs: both directories are in one repo.
#[test]
fn an_unresolved_cd_within_one_repo_still_logs() {
    let f = fixture();
    let sub = f.outer.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let command = "cd sub || exit; git commit -m two";
    let before = git(&f.outer, &["rev-parse", "HEAD"]);
    run_metrics(
        &f.metrics,
        "snapshot",
        &payload(&f, "PreToolUse", command, &f.outer),
    );
    git(&f.outer, &["commit", "-q", "--allow-empty", "-m", "two"]);
    run_metrics(
        &f.metrics,
        "log-commit",
        &payload(&f, "PostToolUse", command, &sub),
    );
    let rows = commit_rows(&f.metrics);
    assert_eq!(rows.len(), 1, "one row: {rows:?}");
    assert_eq!(rows[0]["commitHashBefore"], before.as_str());
}

/// With no `cd` the marker's second line is the PreToolUse `cwd`.
#[test]
fn a_commit_with_no_cd_records_the_cwd_in_the_marker() {
    let f = fixture();
    run_metrics(
        &f.metrics,
        "snapshot",
        &payload(&f, "PreToolUse", "git commit -m two", &f.outer),
    );
    let head = git(&f.outer, &["rev-parse", "HEAD"]);
    assert_eq!(marker(&f), format!("{head}\n{}", f.outer.display()));
}

/// cameronsjo/cadence-hooks#1767: `git -C` moves only git, so the PostToolUse
/// `cwd` never changes and `R`'s HEAD never moves. No row was written.
#[test]
fn git_dash_c_into_a_nested_repo_logs_the_commit() {
    let f = fixture();
    std::fs::create_dir_all(f.outer.join("sub")).unwrap();
    std::os::unix::fs::symlink(&f.inner, f.outer.join("my app")).unwrap();
    for command in [
        "git -C inner commit -m two".to_string(),
        "git -C inner add -A && git -C inner commit -m two".to_string(),
        format!("git -C '{}' commit -m two", f.inner.display()),
        "git -C 'my app' commit -m two".to_string(),
        "git -c user.name=x -C inner commit -m two".to_string(),
        "git -C sub -C ../inner commit -m two".to_string(),
        "(git -C inner commit -m two)".to_string(),
    ] {
        let _ = std::fs::remove_file(f.metrics.join("commits.jsonl"));
        let before = git(&f.inner, &["rev-parse", "HEAD"]);
        run_metrics(
            &f.metrics,
            "snapshot",
            &payload(&f, "PreToolUse", &command, &f.outer),
        );
        git(&f.inner, &["commit", "-q", "--allow-empty", "-m", "two"]);
        let after = git(&f.inner, &["rev-parse", "HEAD"]);
        let post = payload(&f, "PostToolUse", &command, &f.outer);
        run_metrics(&f.metrics, "log-commit", &post);
        let rows = commit_rows(&f.metrics);
        assert_eq!(rows.len(), 1, "{command}: {rows:?}");
        assert_eq!(rows[0]["commitHashBefore"], before.as_str(), "{command}");
        assert_eq!(rows[0]["commitHashAfter"], after.as_str(), "{command}");
        assert_eq!(rows[0]["repo"], "inner", "{command}");
    }
}

/// A `-C` outside the session's tree never points git at that repo.
#[test]
fn git_dash_c_outside_the_session_tree_is_not_followed() {
    let f = fixture();
    let other = f.outer.parent().unwrap().join("other");
    let other_head = init_repo(&other, "other");
    let command = format!("git -C {} commit -m two", other.display());
    run_metrics(
        &f.metrics,
        "snapshot",
        &payload(&f, "PreToolUse", &command, &f.outer),
    );
    assert!(!marker(&f).contains(&other_head), "{}", marker(&f));
    git(&other, &["commit", "-q", "--allow-empty", "-m", "two"]);
    run_metrics(
        &f.metrics,
        "log-commit",
        &payload(&f, "PostToolUse", &command, &f.outer),
    );
    assert!(commit_rows(&f.metrics).is_empty());
}

/// Two `hooks.json` entries can match one call and run at once; one row is
/// written however many processes see the marker.
#[test]
fn concurrent_log_commits_write_one_row() {
    let f = fixture();
    let command = "git -C inner commit -m two";
    run_metrics(
        &f.metrics,
        "snapshot",
        &payload(&f, "PreToolUse", command, &f.outer),
    );
    git(&f.inner, &["commit", "-q", "--allow-empty", "-m", "two"]);
    let post = payload(&f, "PostToolUse", command, &f.outer);
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| run_metrics(&f.metrics, "log-commit", &post));
        }
    });
    assert_eq!(commit_rows(&f.metrics).len(), 1);
}

/// `concurrent_log_commits_write_one_row` failed on macOS with two rows, which
/// needs two processes to unlink one marker. Keeping a second name for the file
/// lets a second process unlink it too, on any platform.
#[test]
fn a_second_successful_unlink_of_the_marker_writes_no_second_row() {
    let f = fixture();
    let command = "git -C inner commit -m two";
    run_metrics(
        &f.metrics,
        "snapshot",
        &payload(&f, "PreToolUse", command, &f.outer),
    );
    let before = f.metrics.join("state").join(format!("{SESSION}.before"));
    let kept = f.metrics.join("state").join("kept");
    std::fs::hard_link(&before, &kept).unwrap();
    git(&f.inner, &["commit", "-q", "--allow-empty", "-m", "two"]);
    let post = payload(&f, "PostToolUse", command, &f.outer);
    run_metrics(&f.metrics, "log-commit", &post);
    assert_eq!(commit_rows(&f.metrics).len(), 1);
    // A racing process reads the ledger before that row lands. Without this the
    // second run finds no new usage and writes nothing whatever it claims.
    std::fs::remove_file(f.metrics.join("commits.jsonl")).unwrap();
    std::fs::rename(&kept, &before).unwrap();
    run_metrics(&f.metrics, "log-commit", &post);
    assert!(commit_rows(&f.metrics).is_empty());
}

/// The command removed the directory the snapshot read. git given a missing
/// directory would run in the hook process's own, so no row is written.
#[test]
fn a_repo_removed_by_the_command_writes_no_row() {
    let f = fixture();
    let command = "git -C inner commit -m two && rm -r inner";
    run_metrics(
        &f.metrics,
        "snapshot",
        &payload(&f, "PreToolUse", command, &f.outer),
    );
    std::fs::remove_dir_all(&f.inner).unwrap();
    // The test process runs inside this checkout, a third repo.
    run_metrics(
        &f.metrics,
        "log-commit",
        &payload(&f, "PostToolUse", command, &f.outer),
    );
    let rows = commit_rows(&f.metrics);
    assert!(rows.is_empty(), "a row from another repo: {rows:?}");
}
