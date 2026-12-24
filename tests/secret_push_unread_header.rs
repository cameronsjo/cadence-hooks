//! `cadence prevent-secret-push` on a patch whose `diff --git` header it cannot
//! read (cameronsjo/cadence-hooks#1761). No real file name makes git print one,
//! so a fake `git` on `PATH` rewrites the header.

#![cfg(unix)]

mod support;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args([
            "-c",
            "commit.gpgSign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

/// A repository with one unpublished commit adding `x.txt` holding `body`, and
/// a `bin/git` that garbles the diff headers of `git log`.
fn scratch(body: &str) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, bin) = (tmp.path().join("repo"), tmp.path().join("bin"));
    std::fs::create_dir(&repo).unwrap();
    std::fs::create_dir(&bin).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(
        &repo,
        &["remote", "add", "origin", "https://example.com/r.git"],
    );
    std::fs::write(repo.join("x.txt"), body).unwrap();
    git(&repo, &["add", "x.txt"]);
    git(&repo, &["commit", "-q", "-m", "add"]);

    let shim = bin.join("git");
    std::fs::write(
        &shim,
        "#!/bin/sh\nPATH=\"${PATH#*:}\"\ncase \" $* \" in\n\
         *\" log \"*) git \"$@\" | sed 's/^diff --git .*/diff --git garbled/' ;;\n\
         *) exec git \"$@\" ;;\nesac\n",
    )
    .unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    tmp
}

fn push(tmp: &Path) -> std::process::Output {
    let payload = serde_json::json!({
        "session_id": "s",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git push origin main"},
        "cwd": tmp.join("repo"),
    });
    let path = std::env::var("PATH").unwrap();
    let mut child = support::cadence_hooks()
        .args(["cadence", "prevent-secret-push"])
        .env("PATH", format!("{}:{path}", tmp.join("bin").display()))
        .env("CADENCE_METRICS_DIR", tmp.join("metrics"))
        .env_remove("CADENCE_ALLOW_SECRET_PUSH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn an_unreadable_header_warns_and_lets_the_push_through() {
    let tmp = scratch("hello\n");
    let out = push(tmp.path());
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("goes ahead without a full secret scan"),
        "{stdout}"
    );
    assert!(stdout.contains("header in commit"), "{stdout}");
}

#[test]
fn a_secret_under_an_unreadable_header_still_blocks() {
    // Built by concatenation so this file carries no live-shaped literal.
    let tmp = scratch(&format!("{}{}\n", "AKIA", "IOSFODNN7EXAMPLE"));
    let out = push(tmp.path());
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}
