//! `guardrails verify-pr-autoclose-wait` end to end: a merge payload piped
//! into the built binary, with a stub `gh` on PATH and the wait set to 0.
//!
//! The unit tests drive `handle_merge` through a fake runner; this proves the
//! dispatcher's async-rewake rendering (exit 2, message on stderr), the
//! old-name disable, and the panic exit on the real process.

mod support;

use cadence_hooks_core::git_fixtures::{git_in, init_repo};
use std::io::Write;
use std::path::Path;
use std::process::{Output, Stdio};

/// A `gh` that answers the four calls the merge flow makes with no wait:
/// `pr view` (PR 8, merged into `main` now, body `Closes #5`), `repo view`
/// (default branch `main`), `issue view` (`OPEN`) and `issue close`
/// (success). Every argv is appended to `log`.
fn write_stub_gh(dir: &Path, log: &Path) {
    let path = dir.join("gh");
    let script = format!(
        r#"#!/bin/sh
echo "$*" >> "{log}"
case "$1 $2" in
  "pr view")
    now=$(/bin/date -u +%Y-%m-%dT%H:%M:%SZ)
    printf '{{"body":"Closes #5","mergeCommit":{{"oid":"abcdef1234567"}},"state":"MERGED","mergedAt":"%s","baseRefName":"main"}}\n' "$now"
    ;;
  "repo view") echo main ;;
  "issue view") echo OPEN ;;
  "issue close") exit 0 ;;
  *) exit 1 ;;
esac
"#,
        log = log.display()
    );
    std::fs::write(&path, script).expect("write stub gh");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod stub gh");
    }
}

/// Run the wait half on `gh pr merge 8` in a checkout whose origin is
/// github.com's `owner/repo`, with `env` set on the child.
fn run_wait(env: &[(&str, &str)]) -> (Output, String) {
    let scratch = tempfile::tempdir().expect("scratch");
    let repo = scratch.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo dir");
    init_repo(&repo);
    git_in(
        &repo,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/owner/repo.git",
        ],
    );
    let bin = scratch.path().join("bin");
    std::fs::create_dir_all(&bin).expect("bin dir");
    let log = scratch.path().join("gh.log");
    write_stub_gh(&bin, &log);
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let payload = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "gh pr merge 8" },
        "tool_response": { "stdout": "" },
        "cwd": repo,
    })
    .to_string();
    let mut cmd = support::cadence_hooks();
    cmd.args(["guardrails", "verify-pr-autoclose-wait"])
        .env("PATH", path)
        .env("GH_AUTOCLOSE_WAIT_SECONDS", "0")
        .env("CADENCE_METRICS_DIR", scratch.path().join("metrics"))
        .env_remove("GH_REPO")
        .env_remove("GH_HOST")
        .env_remove("CADENCE_TEST_PANIC");
    for (name, value) in env {
        cmd.env(name, value);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cadence-hooks");
    // A disabled guard exits before it reads stdin, so the pipe can close
    // mid-write. That BrokenPipe is expected.
    match child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.as_bytes())
    {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => panic!("write payload: {e}"),
    }
    let out = child.wait_with_output().expect("wait");
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    (out, calls)
}

/// Positive control for the stub: a straggler is closed and reported on
/// stderr with exit 2, which wakes Claude.
// Unix only: the stub `gh` is a `#!/bin/sh` script, which Windows cannot execute.
#[cfg(unix)]
#[test]
fn a_straggler_close_exits_two_with_the_report_on_stderr() {
    let (out, calls) = run_wait(&[]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr: {stderr}\ncalls: {calls}"
    );
    assert!(
        stderr.contains("closed 1 straggler issue(s) for PR #8: #5"),
        "stderr: {stderr}"
    );
    assert!(calls.contains("issue close 5"), "calls: {calls}");
}

/// Either half's name in `CADENCE_DISABLE` stands the close down: exit 0,
/// nothing on stderr, no `issue close`. The sync half's name ran the close
/// before the split, so its disable must keep working.
#[test]
fn either_halfs_disable_closes_nothing() {
    for name in ["verify-pr-autoclose", "verify-pr-autoclose-wait"] {
        let (out, calls) = run_wait(&[("CADENCE_DISABLE", name)]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{name}: stderr: {stderr}");
        assert!(!stderr.contains("straggler"), "{name}: stderr: {stderr}");
        assert!(!calls.contains("issue close"), "{name}: calls: {calls}");
    }
}

/// A panic in the hook exits 0: a fault must never wake Claude.
#[cfg(debug_assertions)]
#[test]
fn a_panic_exits_zero() {
    let (out, calls) = run_wait(&[("CADENCE_TEST_PANIC", "1")]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!calls.contains("issue close"), "calls: {calls}");
}
