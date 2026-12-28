//! `session start` spawns no `git` in the ordinary checkout: up to date, no
//! linked worktree, no plan in flight (cameronsjo/cadence-hooks#1858). A spawn
//! is most of the hook's time when the machine is busy.

#![cfg(unix)]

mod support;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .current_dir(dir)
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

/// A checkout level with its `origin`, and a `git` on `PATH` that logs calls.
fn checkout(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "one"]);
    git(root, &["clone", "-q", "--bare", "repo", "origin.git"]);
    git(&repo, &["remote", "add", "origin", "../origin.git"]);
    git(&repo, &["fetch", "-q", "origin"]);
    git(&repo, &["remote", "set-head", "origin", "-a"]);

    let found = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .unwrap();
    let real = String::from_utf8(found.stdout).unwrap();
    let bin = root.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let log = root.join("calls");
    std::fs::write(
        bin.join("git"),
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            real.trim()
        ),
    )
    .unwrap();
    std::fs::set_permissions(bin.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
    repo
}

/// Run `session start` in `repo`: its stdout and the git calls it made.
fn start(root: &Path, repo: &Path) -> (String, Vec<String>) {
    let _ = std::fs::remove_file(root.join("calls"));
    let payload = serde_json::json!({
        "session_id": "s-1",
        "hook_event_name": "SessionStart",
        "source": "startup",
        "cwd": repo,
    });
    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap()
    );
    let mut child = support::cadence_hooks()
        .args(["session", "start"])
        .env("PATH", path)
        .env("HOME", root)
        .env("CLAUDE_CONFIG_DIR", root.join("config"))
        .env("CADENCE_METRICS_DIR", root.join("metrics"))
        .env("CADENCE_MARKER_DIR", root.join("markers"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let calls = std::fs::read_to_string(root.join("calls")).unwrap_or_default();
    (
        String::from_utf8(out.stdout).unwrap(),
        calls.lines().map(String::from).collect(),
    )
}

#[test]
fn an_ordinary_checkout_starts_without_git() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = checkout(tmp.path());
    let (_, calls) = start(tmp.path(), &repo);
    assert_eq!(calls, Vec::<String>::new());
}

#[test]
fn a_checkout_that_is_behind_or_has_worktrees_still_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = checkout(tmp.path());
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "two"]);
    git(&repo, &["push", "-q", "origin", "main"]);
    git(&repo, &["reset", "-q", "--hard", "HEAD~1"]);
    git(&repo, &["worktree", "add", "-q", "../wt", "-b", "done"]);
    let (stdout, calls) = start(tmp.path(), &repo);
    assert!(stdout.contains("1 commits behind origin/main"), "{stdout}");
    assert!(stdout.contains("Worktrees: 1 merged"), "{stdout}");
    assert!(!calls.is_empty());
}
