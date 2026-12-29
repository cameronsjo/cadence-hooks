//! Integration tests for the `denials.jsonl` audit log written at the dispatch
//! outcome→exit-code seam (O1).
//!
//! Drives the built binary end to end: an Edit to `.env` piped to
//! `cadence prevent-secret-writes` must (a) still block byte-identically, and (b) append
//! exactly one privacy-safe deny row to `denials.jsonl`. A companion run against
//! an unwritable metrics dir proves the write is fail-open and never perturbs
//! the block (ADR-0001).

mod support;

use std::io::Write;
use std::process::{Command, Output};

fn cadence_hooks() -> Command {
    let mut cmd = support::cadence_hooks();
    // Isolate from the test runner's session env so the block output and the
    // logging decision are deterministic.
    cmd.env_remove("CADENCE_LOG_NUDGES");
    cmd.env_remove("CADENCE_NO_FEEDBACK_FOOTER");
    cmd.env_remove("CLAUDECODE");
    cmd.env_remove("CLAUDE_EFFORT");
    cmd
}

/// An Edit to a `.env` file. `cadence prevent-secret-writes` fires a hard
/// block (exit 2) on the path alone, without touching git state.
fn run_blocking_edit(
    metrics_dir: &std::path::Path,
    payload_cwd: &std::path::Path,
    old_private_content: &str,
    new_private_content: &str,
) -> Output {
    let file_path = payload_cwd.join(".env");
    std::fs::write(&file_path, format!("A={old_private_content}\n"))
        .expect("failed to create controlled Edit target");
    let payload = serde_json::json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": file_path,
            "new_string": format!("A={new_private_content}\n"),
            "old_string": format!("A={old_private_content}\n"),
        },
        "session_id": "00000000-0000-4000-8000-000000000001",
        "cwd": payload_cwd,
    })
    .to_string();

    let mut cmd = cadence_hooks();
    cmd.args(["cadence", "prevent-secret-writes"]);
    cmd.env("CADENCE_METRICS_DIR", metrics_dir);
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().expect("failed to spawn binary");
    if let Some(ref mut stdin) = child.stdin {
        match stdin.write_all(payload.as_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("failed to write child stdin: {e}"),
        }
    }
    child.wait_with_output().expect("failed to wait on binary")
}

fn denial_rows(metrics_dir: &std::path::Path) -> Vec<serde_json::Value> {
    let path = metrics_dir.join("denials.jsonl");
    match std::fs::read_to_string(&path) {
        Ok(contents) => contents
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("each denials.jsonl line is valid JSON"))
            .collect(),
        Err(_) => vec![],
    }
}

fn private_content_sentinels(nonce_dir: &std::path::Path) -> (String, String) {
    // A fresh tempdir basename makes the exact sentinels runtime-specific, so
    // they cannot accidentally match a fixed checkout or repository name.
    let nonce = nonce_dir.file_name().unwrap().to_string_lossy();
    (
        format!("DENIAL_LOG_OLD_PRIVATE_{nonce}"),
        format!("DENIAL_LOG_NEW_PRIVATE_{nonce}"),
    )
}

#[test]
fn block_writes_one_privacy_safe_deny_row() {
    let tmp = tempfile::tempdir().unwrap();
    let (old_private_content, new_private_content) = private_content_sentinels(tmp.path());
    let out = run_blocking_edit(
        tmp.path(),
        tmp.path(),
        &old_private_content,
        &new_private_content,
    );

    // The block itself is unchanged: exit 2, block message + feedback footer.
    assert_eq!(
        out.status.code(),
        Some(2),
        "prevent-secret-writes block must exit 2"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("BLOCKED: '.env' is a protected file"),
        "block message present: {stderr}"
    );
    assert!(
        stderr.contains("/cadence:file-issue feedback"),
        "feedback footer present: {stderr}"
    );
    assert!(out.stdout.is_empty(), "a block must emit no stdout");

    // Exactly one deny row, with the canonical hook name and no sensitive keys.
    let rows = denial_rows(tmp.path());
    assert_eq!(rows.len(), 1, "exactly one denial row: {rows:?}");
    let row = &rows[0];
    assert_eq!(
        row["hook"], "prevent-secret-writes",
        "canonical registry name, not Check::name()"
    );
    assert_eq!(row["decision"], "deny");
    assert_eq!(row["event"], "PreToolUse");
    assert_eq!(row["tool"], "Edit");
    assert_eq!(row["sessionId"], "00000000-0000-4000-8000-000000000001");
    assert!(row["ts"].is_string());
    assert!(row["repo"].is_string());

    // Privacy by construction: no command, file path, or edited content anywhere.
    let obj = row.as_object().expect("row is an object");
    for forbidden in ["command", "file_path", "filePath", "content", "new_string"] {
        assert!(
            !obj.contains_key(forbidden),
            "row must not carry '{forbidden}': {row}"
        );
    }
    let serialized = row.to_string();
    assert!(
        !serialized.contains(tmp.path().to_string_lossy().as_ref()),
        "leaked path: {serialized}"
    );
    assert!(
        !serialized.contains(&old_private_content),
        "leaked old edited content: {serialized}"
    );
    assert!(
        !serialized.contains(&new_private_content),
        "leaked new edited content: {serialized}"
    );
}

#[test]
fn nudge_writes_one_row_by_default() {
    // The #420 default flip, proven through the built binary: with
    // CADENCE_LOG_NUDGES unset (the harness strips it), a nudging check must
    // append one decision:"nudge" row. warn-branch-base nudges deterministically
    // on this payload — pure command tokenization, no git state required
    // (verified from a non-git cwd).
    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path().join("cwd");
    std::fs::create_dir_all(&cwd).unwrap();
    // Build via serde_json so the cwd is JSON-escaped — a raw format! left
    // Windows path backslashes unescaped, the binary failed open on the
    // malformed payload, and the test failed only on Windows CI.
    let payload = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {"command": "git checkout -b probe-branch probe-base"},
        "session_id": "00000000-0000-4000-8000-000000000002",
        "cwd": cwd,
    })
    .to_string();

    let mut cmd = cadence_hooks();
    cmd.args(["guardrails", "warn-branch-base"]);
    cmd.env("CADENCE_METRICS_DIR", tmp.path());
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn binary");
    if let Some(ref mut stdin) = child.stdin {
        match stdin.write_all(payload.as_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("failed to write child stdin: {e}"),
        }
    }
    let out = child.wait_with_output().expect("failed to wait on binary");

    assert_eq!(out.status.code(), Some(0), "a nudge is advisory — exit 0");
    let rows = denial_rows(tmp.path());
    assert_eq!(
        rows.len(),
        1,
        "default-on must write the nudge row: {rows:?}"
    );
    assert_eq!(rows[0]["decision"], "nudge");
    assert_eq!(rows[0]["hook"], "warn-branch-base");
}

#[test]
fn logging_does_not_perturb_the_block_when_write_fails() {
    // Byte-identity: the block's stderr and exit code must be the same whether
    // the denial write succeeds (writable dir) or fail-opens (unwritable dir).
    // This is the load-bearing "logger must not touch enforcement output" check.
    let ok = tempfile::tempdir().unwrap();
    let (old_private_content, new_private_content) = private_content_sentinels(ok.path());
    let writable = run_blocking_edit(
        ok.path(),
        ok.path(),
        &old_private_content,
        &new_private_content,
    );

    // An unwritable metrics dir: a path whose parent is a regular file, so
    // create_dir_all fails and the writer degrades to a no-op.
    let blocker_dir = tempfile::tempdir().unwrap();
    let blocker_file = blocker_dir.path().join("not-a-dir");
    std::fs::write(&blocker_file, b"x").unwrap();
    let unwritable_metrics = blocker_file.join("metrics");
    let failopen = run_blocking_edit(
        &unwritable_metrics,
        ok.path(),
        &old_private_content,
        &new_private_content,
    );

    assert_eq!(writable.status.code(), Some(2));
    assert_eq!(
        failopen.status.code(),
        Some(2),
        "fail-open write still exits 2"
    );
    assert_eq!(
        writable.stderr, failopen.stderr,
        "block stderr must be byte-identical regardless of write outcome"
    );
    assert_eq!(writable.stdout, failopen.stdout, "no stdout in either case");

    // The fail-open run wrote nothing; the writable run wrote exactly one row.
    assert!(!unwritable_metrics.join("denials.jsonl").exists());
    assert_eq!(denial_rows(ok.path()).len(), 1);
}

#[test]
fn a_block_then_a_changed_call_writes_one_changed_verdict() {
    let metrics = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (old, new) = private_content_sentinels(cwd.path());
    let out = run_blocking_edit(metrics.path(), cwd.path(), &old, &new);
    assert_eq!(out.status.code(), Some(2), "the .env edit blocks");
    let pending = metrics
        .path()
        .join("state/blocks/00000000-0000-4000-8000-000000000001/prevent-secret-writes");
    assert!(pending.is_file(), "the block leaves a pending marker");

    // The session reworks the call: a plain file, allowed.
    let payload = serde_json::json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": cwd.path().join("notes.md"),
            "old_string": "a",
            "new_string": "b",
        },
        "session_id": "00000000-0000-4000-8000-000000000001",
        "cwd": cwd.path(),
    })
    .to_string();
    let mut cmd = cadence_hooks();
    cmd.args(["cadence", "prevent-secret-writes"]);
    cmd.env("CADENCE_METRICS_DIR", metrics.path());
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("spawn");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "the reworked call is allowed");

    let text = std::fs::read_to_string(metrics.path().join("block-verdicts.jsonl"))
        .expect("a verdict row");
    let rows: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 1, "{text}");
    assert_eq!(rows[0]["hook"], "prevent-secret-writes");
    assert_eq!(rows[0]["verdict"], "changed");
    assert_eq!(rows[0]["sessionId"], "00000000-0000-4000-8000-000000000001");
    assert!(rows[0]["afterMs"].is_u64());
    assert!(!pending.exists(), "a verdict clears the marker");
    for secret in [old.as_str(), new.as_str(), ".env", "notes.md"] {
        assert!(!text.contains(secret), "no content: {text}");
    }
}

#[test]
fn denials_and_metrics_cat_carry_harness_and_machine_id() {
    let metrics = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let file_path = cwd.path().join(".env");
    std::fs::write(&file_path, "A=1\n").unwrap();
    let payload = serde_json::json!({
        "tool_name": "Edit",
        "tool_input": {
            "file_path": file_path,
            "old_string": "A=1\n",
            "new_string": "A=2\n",
        },
        "session_id": "00000000-0000-4000-8000-000000000003",
        "cwd": cwd.path(),
    })
    .to_string();

    // Row 1: explicit AI_AGENT + CADENCE_MACHINE_ID.
    let mut cmd1 = cadence_hooks();
    cmd1.args(["cadence", "prevent-secret-writes"])
        .env("CADENCE_METRICS_DIR", metrics.path())
        .env("AI_AGENT", "codex_0-2-0_agent")
        .env("CADENCE_MACHINE_ID", "workstation-a")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child1 = cmd1.spawn().unwrap();
    child1
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out1 = child1.wait_with_output().unwrap();
    assert_eq!(out1.status.code(), Some(2));

    // Row 2: claude-code AI_AGENT + unset CADENCE_MACHINE_ID (falls back to 12-hex digest).
    let mut cmd2 = cadence_hooks();
    cmd2.args(["cadence", "prevent-secret-writes"])
        .env("CADENCE_METRICS_DIR", metrics.path())
        .env("AI_AGENT", "claude-code_2-1-215_agent")
        .env_remove("CADENCE_MACHINE_ID")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child2 = cmd2.spawn().unwrap();
    child2
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out2 = child2.wait_with_output().unwrap();
    assert_eq!(out2.status.code(), Some(2));

    // Read back via `metrics cat denials` and verify grouping fields.
    let cat = cadence_hooks()
        .args(["metrics", "cat", "denials"])
        .env("CADENCE_METRICS_DIR", metrics.path())
        .output()
        .unwrap();
    assert_eq!(cat.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&cat.stdout);
    let rows: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonl"))
        .collect();
    assert_eq!(rows.len(), 2, "{stdout}");
    assert_eq!(rows[0]["harness"], "codex");
    assert_eq!(rows[0]["machineId"], "workstation-a");
    assert_eq!(rows[1]["harness"], "claude");
    let digest = rows[1]["machineId"]
        .as_str()
        .expect("12-hex digest machineId");
    assert_eq!(digest.len(), 12, "{digest}");
    assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()), "{digest}");
}

/// The `rule` field end to end (cadence-hooks#1754): the rule that fired, a
/// fixed name with nothing from the command in it, and null for a hook that
/// names none.
#[test]
fn a_row_names_the_rule_that_fired() {
    let metrics = tempfile::tempdir().unwrap();
    let markers = tempfile::tempdir().unwrap();
    for (hook, command, code) in [
        ("git-safety", "git push --force origin main", 2),
        ("git-safety", "git rebase main", 0),
        ("warn-overshare", "git push origin topic", 0),
        ("prevent-secret-leaks", "cat .env", 2),
    ] {
        let payload = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": {"command": command},
        });
        let mut child = cadence_hooks()
            .args(["cadence", hook])
            .env("CADENCE_METRICS_DIR", metrics.path())
            .env("CADENCE_MARKER_DIR", markers.path())
            .env_remove("CADENCE_SKIP_OVERSHARE_AUDIT")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(payload.to_string().as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(code), "{hook} {command}: {out:?}");
    }
    let rules: Vec<_> = denial_rows(metrics.path())
        .into_iter()
        .map(|row| row["rule"].clone())
        .collect();
    assert_eq!(
        rules,
        [
            serde_json::json!("force-push-protected"),
            serde_json::json!("rebase"),
            serde_json::json!("push"),
            serde_json::Value::Null,
        ]
    );
}

const OUTCOME_SESSION: &str = "00000000-0000-4000-8000-000000000001";

/// One hook process of the tool call `id` in [`OUTCOME_SESSION`].
fn run_hook(metrics: &std::path::Path, args: [&str; 2], id: &str, command: &str) -> Output {
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_use_id": id,
        "tool_input": {"command": command},
        "session_id": OUTCOME_SESSION,
        "cwd": metrics,
    });
    pipe(metrics, args, &payload)
}

fn pipe(metrics: &std::path::Path, args: [&str; 2], payload: &serde_json::Value) -> Output {
    let mut child = cadence_hooks()
        .args(args)
        .env("CADENCE_METRICS_DIR", metrics)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(payload.to_string().as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

fn outcome_text(metrics: &std::path::Path) -> String {
    std::fs::read_to_string(metrics.join("guard-outcomes.jsonl")).unwrap_or_default()
}

/// A nudge is followed to the session's next call, and any hook can settle it
/// (cameronsjo/cadence-hooks#1602).
#[test]
fn a_nudge_is_followed_to_the_next_call() {
    let metrics = tempfile::tempdir().unwrap();
    let dir = metrics.path();
    let git_safety = ["cadence", "git-safety"];
    let leaks = ["cadence", "prevent-secret-leaks"];

    let out = run_hook(dir, git_safety, "toolu_1", "git commit --amend");
    assert_eq!(out.status.code(), Some(0), "a nudge lets the call run");
    run_hook(dir, leaks, "toolu_1", "git commit --amend");
    assert_eq!(outcome_text(dir), "", "a sibling hook is not the next call");

    run_hook(dir, leaks, "toolu_2", "git log --oneline");
    let text = outcome_text(dir);
    assert_eq!(text.lines().count(), 1, "{text}");
    let row: serde_json::Value = serde_json::from_str(&text).unwrap();
    let denial = &denial_rows(dir)[0];
    assert_eq!(denial["decision"], "nudge");
    assert_eq!(row["denialTs"], denial["ts"]);
    for key in ["hook", "event", "decision", "rule", "tool", "sessionId"] {
        assert_eq!(row[key], denial[key], "{key}");
    }
    assert_eq!(row["outcome"], "changed");
    assert_eq!(row["nextTool"], "Bash");
    for content in ["amend\"}", "commit --", "oneline", "toolu_"] {
        assert!(!text.contains(content), "no content: {text}");
    }
}

#[test]
fn a_fire_with_no_next_call_is_closed_when_the_session_ends() {
    let metrics = tempfile::tempdir().unwrap();
    let dir = metrics.path();
    let blocked = run_hook(
        dir,
        ["cadence", "git-safety"],
        "toolu_1",
        "git reset --hard",
    );
    assert_eq!(blocked.status.code(), Some(2));
    let end = serde_json::json!({"hook_event_name": "SessionEnd", "session_id": OUTCOME_SESSION});
    pipe(dir, ["metrics", "log-session"], &end);
    let row: serde_json::Value = serde_json::from_str(&outcome_text(dir)).unwrap();
    assert_eq!(row["decision"], "deny");
    assert_eq!(row["outcome"], "none");
    assert!(!dir.join("state/outcomes").join(OUTCOME_SESSION).exists());
}

/// A nudge that `CADENCE_LOG_NUDGES=0` keeps out of the denial log has no row
/// to follow.
#[test]
fn a_nudge_that_is_not_logged_is_not_followed() {
    let metrics = tempfile::tempdir().unwrap();
    let mut child = cadence_hooks()
        .args(["cadence", "git-safety"])
        .env("CADENCE_METRICS_DIR", metrics.path())
        .env("CADENCE_LOG_NUDGES", "0")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let payload = serde_json::json!({"tool_name": "Bash", "tool_use_id": "toolu_1",
        "tool_input": {"command": "git commit --amend"}, "session_id": OUTCOME_SESSION});
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(payload.to_string().as_bytes()).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("additionalContext"), "it nudged: {stdout}");
    assert!(!metrics.path().join("state/outcomes").exists());
}
