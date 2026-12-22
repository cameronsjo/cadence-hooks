//! Integration tests for the `failopen.jsonl` telemetry stream — the
//! fire-and-forget record of the binary's fail-open paths (panic, stdin-parse
//! failure, clap version-skew). Companion to `version_mismatch.rs`, which
//! covers the same fail-open *behavior* (exit codes, stderr) without asserting
//! on the telemetry rows.
//!
//! The panic path is covered by the `CADENCE_TEST_PANIC` tests at the bottom.
//! No *real* check or logger has a CLI-reachable panic — which is precisely why
//! cameronsjo/cadence-hooks#349 (a `Check` dispatch path whose panic guard was
//! unreachable) went unnoticed for as long as it did — so `dispatch.rs` carries
//! a `#[cfg(debug_assertions)]` env-gated trigger inside the guarded region.
//! Those two tests therefore only pass against a debug build, which is what
//! `cargo test` produces.

mod support;

use std::io::Write;
use std::process::{Command, Output};

fn cadence_hooks() -> Command {
    support::cadence_hooks()
}

fn failopen_rows(metrics_dir: &std::path::Path) -> Vec<serde_json::Value> {
    read_jsonl(&metrics_dir.join("failopen.jsonl"))
}

fn read_jsonl(path: &std::path::Path) -> Vec<serde_json::Value> {
    match std::fs::read_to_string(path) {
        Ok(contents) => contents
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("each JSONL line is valid JSON"))
            .collect(),
        Err(_) => vec![],
    }
}

/// Run the binary with `{}` on stdin and the synthetic panic trigger armed,
/// against a fresh metrics dir. Returns the process output plus the dir, so a
/// caller can read both `failopen.jsonl` and `hooks.jsonl` from it.
fn run_with_panic_armed(args: &[&str]) -> (Output, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = cadence_hooks();
    cmd.args(args);
    cmd.env("CADENCE_METRICS_DIR", tmp.path());
    cmd.env("CADENCE_TEST_PANIC", "1");
    // Every run is "slow", so the timing row is written unconditionally.
    cmd.env("CADENCE_HOOK_TIMING_THRESHOLD_MS", "0");
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().expect("failed to spawn binary");
    if let Some(ref mut stdin) = child.stdin {
        match stdin.write_all(b"{}") {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("failed to write child stdin: {e}"),
        }
    }
    let out = child.wait_with_output().expect("failed to wait on binary");
    (out, tmp)
}

#[test]
fn unknown_subcommand_writes_version_mismatch_row() {
    let tmp = tempfile::tempdir().unwrap();
    let out: Output = cadence_hooks()
        .args(["future-plugin", "some-hook"])
        .env("CADENCE_METRICS_DIR", tmp.path())
        .output()
        .expect("failed to execute binary");

    assert_eq!(
        out.status.code(),
        Some(1),
        "unknown subcommand still exits 1 (warn): {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let rows = failopen_rows(tmp.path());
    assert_eq!(rows.len(), 1, "exactly one failopen row: {rows:?}");
    let row = &rows[0];
    assert_eq!(row["reason"], "version_mismatch");
    assert_eq!(row["namespace"], "future-plugin");
    assert_eq!(row["subcommand"], "some-hook");
    assert_eq!(row["binaryVersion"], env!("CARGO_PKG_VERSION"));
    assert!(row["ts"].is_string());
    // The clap error *kind*, not the full multi-line ANSI-colored error.
    assert_eq!(row["error"], "InvalidSubcommand");
}

/// An unknown subcommand wired into a plugin fires on every hook call; the
/// ledger keeps one row per (version, namespace, subcommand) per day.
#[test]
fn repeated_unknown_subcommand_writes_one_version_mismatch_row_per_pair() {
    let tmp = tempfile::tempdir().unwrap();
    // The first call of a pair today shows the notice and exits 1; a repeat
    // exits 0 with nothing on stderr, so Claude Code stops showing "hook
    // failed" on every matching call (#1848).
    let run = |ns: &str, sub: &str, first: bool| {
        let out = run_with_stdin(
            &[ns, sub],
            tmp.path(),
            br#"{"hook_event_name":"PreToolUse","session_id":"s"}"#,
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        if first {
            assert_eq!(out.status.code(), Some(1), "{stderr}");
            assert!(stderr.contains("unrecognized subcommand"), "{stderr}");
        } else {
            assert_eq!(out.status.code(), Some(0), "{stderr}");
            assert!(stderr.is_empty(), "a repeat is silent: {stderr}");
        }
    };
    for call in 0..3 {
        run("future-plugin", "some-hook", call == 0);
    }
    assert_eq!(failopen_rows(tmp.path()).len(), 1, "same pair: one row");
    // The markers live beside the ledger they rate-limit, not in the config
    // dir: one for the row, one for the notice.
    let markers = std::fs::read_dir(tmp.path().join("state"))
        .expect("the claim writes under <metrics_dir>/state")
        .count();
    assert_eq!(
        markers, 2,
        "a row marker and a notice marker for the one pair"
    );
    run("future-plugin", "other-hook", true);
    let rows = failopen_rows(tmp.path());
    assert_eq!(rows.len(), 2, "a second pair gets its own row: {rows:?}");
    assert_eq!(rows[1]["subcommand"], "other-hook");
}

/// Run the binary with `stdin` piped in, against `metrics_dir`.
fn run_with_stdin(args: &[&str], metrics_dir: &std::path::Path, stdin: &[u8]) -> Output {
    let mut child = cadence_hooks()
        .args(args)
        .env("CADENCE_METRICS_DIR", metrics_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn binary");
    if let Some(mut pipe) = child.stdin.take() {
        match pipe.write_all(stdin) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("failed to write child stdin: {e}"),
        }
    }
    child.wait_with_output().expect("failed to wait on binary")
}

/// A hand run that clap rejects fails every time: an unknown flag on a known
/// command (`redact-scan --bad-flag`) and an unknown subcommand with no hook
/// payload on stdin. A silent exit 0 there reads as a clean run (#1917 review).
#[test]
fn a_cli_typo_fails_every_time() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [
        &["cadence", "redact-scan", "--no-such-flag"][..],
        &["cadence", "redact-scan", "--other-bad-flag"][..],
        &["future-plugin", "some-hook"][..],
    ] {
        for _ in 0..2 {
            let out = run_with_stdin(args, tmp.path(), b"some text to scan");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
            assert!(stderr.contains("unrecognized"), "{args:?}: {stderr}");
            assert!(!stderr.contains("once a day"), "{args:?}: {stderr}");
        }
    }
}

#[test]
fn malformed_stdin_on_a_check_writes_parse_row() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = cadence_hooks();
    cmd.args(["cadence", "terminology"]);
    cmd.env("CADENCE_METRICS_DIR", tmp.path());
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().expect("failed to spawn binary");
    if let Some(ref mut stdin) = child.stdin {
        match stdin.write_all(b"not valid json") {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("failed to write child stdin: {e}"),
        }
    }
    let out = child.wait_with_output().expect("failed to wait on binary");

    assert_eq!(
        out.status.code(),
        Some(0),
        "malformed stdin fails open (exit 0), never blocks: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let rows = failopen_rows(tmp.path());
    assert_eq!(rows.len(), 1, "exactly one failopen row: {rows:?}");
    let row = &rows[0];
    assert_eq!(row["reason"], "parse");
    assert_eq!(row["namespace"], "cadence");
    assert_eq!(row["subcommand"], "terminology");
    assert_eq!(row["binaryVersion"], env!("CARGO_PKG_VERSION"));
    let error = row["error"].as_str().expect("parse rows carry an error");
    assert!(
        error.contains("Failed to parse hook JSON"),
        "the parser's own message is recorded: {error}"
    );
}

#[test]
fn malformed_stdin_on_a_logger_writes_parse_row() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = cadence_hooks();
    cmd.args(["metrics", "log-subagent"]);
    cmd.env("CADENCE_METRICS_DIR", tmp.path());
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().expect("failed to spawn binary");
    if let Some(ref mut stdin) = child.stdin {
        match stdin.write_all(b"not valid json") {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("failed to write child stdin: {e}"),
        }
    }
    let out = child.wait_with_output().expect("failed to wait on binary");

    assert_eq!(
        out.status.code(),
        Some(0),
        "malformed stdin fails open (exit 0), never blocks: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let rows = failopen_rows(tmp.path());
    assert_eq!(rows.len(), 1, "exactly one failopen row: {rows:?}");
    let row = &rows[0];
    assert_eq!(row["reason"], "parse");
    assert_eq!(row["namespace"], "metrics");
    assert_eq!(row["subcommand"], "log-subagent");
    assert_eq!(row["binaryVersion"], env!("CARGO_PKG_VERSION"));
    let error = row["error"].as_str().expect("parse rows carry an error");
    assert!(
        error.contains("Failed to parse hook JSON"),
        "the parser's own message is recorded: {error}"
    );
}

// --- panic path (cameronsjo/cadence-hooks#349) ---

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "CADENCE_TEST_PANIC exists only in debug builds"
)]
fn a_panicking_check_fails_open_and_dispatch_survives_it() {
    // The one test that proves #349 fixed. Before the fix the global panic hook
    // called `process::exit(1)` *before* unwinding began, so `catch_unwind` in
    // dispatch never regained control and the run ended mid-flight.
    //
    // The exit code is deliberately UNCHANGED at 1 — it is the fail-open warn
    // code, and it keeps the panic visible (Claude Code surfaces stderr on a
    // non-zero, non-2 exit). So the exit code alone cannot distinguish fixed
    // from broken here; the `hooks.jsonl` row below is what does, because it is
    // written only after `catch_unwind` returns.
    let (out, tmp) = run_with_panic_armed(&["cadence", "terminology"]);

    assert_eq!(
        out.status.code(),
        Some(1),
        "a panicking check warns (exit 1) and never blocks (exit 2): {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let rows = failopen_rows(tmp.path());
    assert_eq!(rows.len(), 1, "exactly one row per panic: {rows:?}");
    assert_eq!(rows[0]["reason"], "panic");
    let error = rows[0]["error"]
        .as_str()
        .expect("the panic row carries the payload");
    // Match on the file name alone, without a leading separator: `Location::file()`
    // yields the path as the compiler saw it, so a `src/` prefix is `src\` on
    // Windows. The property under test is that the location was recorded and
    // points at the dispatch site, which the bare file name pins on every host.
    assert!(
        error.contains("CADENCE_TEST_PANIC") && error.contains("dispatch.rs:"),
        "payload and source location are both recorded: {error}"
    );

    // THE load-bearing assertion: the timing row proves dispatch RESUMED past
    // the panic rather than being aborted. Pre-fix this file is empty, because
    // the panic hook exited the process before the telemetry tail could run.
    let timings = read_jsonl(&tmp.path().join("hooks.jsonl"));
    assert_eq!(
        timings.len(),
        1,
        "dispatch ran its telemetry tail after catching the panic: {timings:?}"
    );
    assert_eq!(timings[0]["hook"], "terminology");

    // The breadcrumb the non-zero exit exists to surface.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("internal error (panic)"),
        "the operator sees the panic on the turn it happens: {stderr}"
    );
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "CADENCE_TEST_PANIC exists only in debug builds"
)]
fn a_panicking_logger_still_exits_zero() {
    // `run_logged_logger` documents an always-exit-0 contract. Until #349 that
    // contract was violated by any panic, because the panic hook exited 1
    // before the existing `catch_unwind` could see the unwind.
    //
    // The logger keeps exit 0 where the check path above keeps exit 1: a logger
    // enforces nothing, so a panicking one has no enforcement failure to make
    // visible, and its contract is the stronger constraint.
    let (out, tmp) = run_with_panic_armed(&["metrics", "log-subagent"]);

    assert_eq!(
        out.status.code(),
        Some(0),
        "a logger never emits a non-zero exit, panic or not: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let rows = failopen_rows(tmp.path());
    assert_eq!(rows.len(), 1, "exactly one row per panic: {rows:?}");
    assert_eq!(rows[0]["reason"], "panic");
    assert!(rows[0]["error"].is_string());

    let timings = read_jsonl(&tmp.path().join("hooks.jsonl"));
    assert_eq!(
        timings.len(),
        1,
        "the timing write after the guard still ran: {timings:?}"
    );
}

/// Pipe `payload` to `args` against a fresh metrics dir; return the dir.
fn run_with_payload(args: &[&str], payload: &str) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let mut child = cadence_hooks()
        .args(args)
        .env("CADENCE_METRICS_DIR", tmp.path())
        .env_remove("CADENCE_DISABLE")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn binary");
    if let Some(ref mut stdin) = child.stdin {
        let _ = stdin.write_all(payload.as_bytes());
    }
    let out = child.wait_with_output().expect("failed to wait on binary");
    assert_eq!(
        out.status.code(),
        Some(0),
        "drift never changes the exit code"
    );
    tmp
}

/// #364: an object whose declared field mismatches writes one `schema_drift`
/// row naming the key, the tool and the field, never a value, on both the
/// check and the logger dispatch paths.
#[test]
fn object_shaped_mismatch_writes_schema_drift_row() {
    let secret = "never-copy-this-value";
    let payload = format!(
        r#"{{"session_id":"s","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{{"command":"ls"}},"tool_response":{{"stdout":{{"t":"{secret}"}}}}}}"#
    );
    for args in [
        &["metrics", "log-subagent"][..],
        &["cadence", "git-safety"][..],
    ] {
        let tmp = run_with_payload(args, &payload);
        let rows = failopen_rows(tmp.path());
        assert_eq!(rows.len(), 1, "{args:?}: {rows:?}");
        assert_eq!(rows[0]["reason"], "schema_drift");
        assert_eq!(rows[0]["subcommand"], args[1]);
        assert_eq!(
            rows[0]["error"],
            "tool_response: object did not match its typed shape"
        );
        assert_eq!(rows[0]["toolName"], "Bash", "{args:?}");
        assert_eq!(rows[0]["field"], "stdout", "{args:?}");
        let raw = std::fs::read_to_string(tmp.path().join("failopen.jsonl")).unwrap();
        assert!(!raw.contains(secret), "no payload value reaches the ledger");
    }
}

/// #364: a `group` fan-out writes the drift rows once for the payload, not
/// once per member.
#[test]
fn group_fan_out_writes_schema_drift_once() {
    let payload = r#"{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":{"t":"x"}}}"#;
    let tmp = run_with_payload(
        &[
            "group",
            "cadence/git-safety",
            "cadence/prevent-secret-leaks",
            "cadence/prevent-secret-writes",
        ],
        payload,
    );
    let rows = failopen_rows(tmp.path());
    assert_eq!(rows.len(), 1, "one drift row per payload key: {rows:?}");
    assert_eq!(rows[0]["reason"], "schema_drift");
    assert_eq!(rows[0]["subcommand"], "git-safety");
}

/// A wrong-typed `tool_input` field is named on the row, and a payload that
/// matches its typed shape writes no row at all.
#[test]
fn drift_row_names_the_mistyped_tool_input_field() {
    let drifted = r#"{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls","description":{"text":"never-copy-this"}}}"#;
    let clean = r#"{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls","description":"list"}}"#;
    for args in [
        &["metrics", "log-subagent"][..],
        &["cadence", "git-safety"][..],
    ] {
        let tmp = run_with_payload(args, drifted);
        let rows = failopen_rows(tmp.path());
        assert_eq!(rows.len(), 1, "{args:?}: {rows:?}");
        assert_eq!(rows[0]["toolName"], "Bash", "{args:?}");
        assert_eq!(rows[0]["field"], "description", "{args:?}");
        let raw = std::fs::read_to_string(tmp.path().join("failopen.jsonl")).unwrap();
        assert!(
            !raw.contains("never-copy-this"),
            "no payload value reaches the ledger"
        );

        let tmp = run_with_payload(args, clean);
        assert!(failopen_rows(tmp.path()).is_empty(), "{args:?}");
    }
}

/// A tool name outside the plain charset is recorded as `"other"`, so a
/// payload-supplied name cannot put arbitrary text on the row.
#[test]
fn drift_row_records_an_unplain_tool_name_as_other() {
    let payload = r#"{"session_id":"s","hook_event_name":"PostToolUse","tool_name":"Bash; rm -rf ~","tool_input":{"command":"ls"},"tool_response":{"stdout":{"t":"x"}}}"#;
    let tmp = run_with_payload(&["metrics", "log-subagent"], payload);
    let rows = failopen_rows(tmp.path());
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["toolName"], "other");
    let raw = std::fs::read_to_string(tmp.path().join("failopen.jsonl")).unwrap();
    assert!(
        !raw.contains("rm -rf"),
        "the raw name never reaches the ledger"
    );
}

/// A drifted payload with no `tool_name` records `toolName: null`.
#[test]
fn drift_row_without_a_tool_name_records_null() {
    let payload = r#"{"session_id":"s","hook_event_name":"PostToolUse","tool_response":{"stdout":{"t":"x"}}}"#;
    let tmp = run_with_payload(&["metrics", "log-subagent"], payload);
    let rows = failopen_rows(tmp.path());
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0]["toolName"].is_null(), "{rows:?}");
    assert_eq!(rows[0]["field"], "stdout");
}

/// cadence-hooks#1895: Workflow's `args` is any JSON value, so an object
/// there writes no `schema_drift` row, while the same object under a Skill
/// call is still drift, and its value never reaches the ledger.
#[test]
fn workflow_object_args_writes_no_drift_row_but_skill_object_args_does() {
    let workflow = r#"{"session_id":"s","hook_event_name":"PostToolUse","tool_name":"Workflow","tool_input":{"args":{"q":"never-copy-this"}}}"#;
    let skill = r#"{"session_id":"s","hook_event_name":"PostToolUse","tool_name":"Skill","tool_input":{"skill":"x","args":{"q":"never-copy-this"}}}"#;
    for args in [
        &["metrics", "log-subagent"][..],
        &["session", "persist-plan-approval"][..],
    ] {
        let tmp = run_with_payload(args, workflow);
        assert!(failopen_rows(tmp.path()).is_empty(), "{args:?}");

        let tmp = run_with_payload(args, skill);
        let rows = failopen_rows(tmp.path());
        assert_eq!(rows.len(), 1, "{args:?}: {rows:?}");
        assert_eq!(rows[0]["reason"], "schema_drift");
        assert_eq!(rows[0]["toolName"], "Skill", "{args:?}");
        assert_eq!(rows[0]["field"], "args", "{args:?}");
        let raw = std::fs::read_to_string(tmp.path().join("failopen.jsonl")).unwrap();
        assert!(
            !raw.contains("never-copy-this"),
            "no args value reaches the ledger"
        );
    }
}

/// #364: expected per-tool variance (a non-object response) stays silent.
#[test]
fn non_object_tool_response_writes_no_failopen_row() {
    let payload = r#"{"session_id":"s","hook_event_name":"PostToolUse","tool_name":"Read","tool_response":"contents"}"#;
    for args in [
        &["metrics", "log-subagent"][..],
        &["cadence", "git-safety"][..],
    ] {
        let tmp = run_with_payload(args, payload);
        assert!(failopen_rows(tmp.path()).is_empty(), "{args:?}");
    }
}

/// A looped gh write to a repo the operator does not own.
const UNOWNED_LOOP: &str = "for i in 1 2; do gh issue close $i -R other/r; done";

/// The block reason for [`UNOWNED_LOOP`].
const UNOWNED_CAUSE: &str = "repo you don't own";

/// The size the retired loop parser refused to read past (12 KB). The tests
/// below still pin that commands this long get a verdict.
const MAX_PARSE_BYTES: usize = 12 * 1024;

/// `guardrails <guard>` on `command`, owners set to `cameronsjo`. Returns the
/// output and the wall-clock run time.
fn run_guardrail(
    guard: &str,
    metrics: &std::path::Path,
    command: &str,
) -> (std::process::Output, std::time::Duration) {
    let payload = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": metrics,
        "hook_event_name": "PreToolUse",
        "session_id": "x",
    })
    .to_string();
    let mut cmd = cadence_hooks();
    cmd.args(["guardrails", guard]);
    cmd.env("CADENCE_METRICS_DIR", metrics);
    cmd.env("CADENCE_ALLOWED_OWNERS", "cameronsjo");
    cmd.env_remove("CADENCE_TEST_PANIC");
    cmd.env_remove("CADENCE_DISABLE");
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let started = std::time::Instant::now();
    let mut child = cmd.spawn().expect("failed to spawn binary");
    if let Some(ref mut stdin) = child.stdin {
        match stdin.write_all(payload.as_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("failed to write child stdin: {e}"),
        }
    }
    let out = child.wait_with_output().expect("failed to wait on binary");
    (out, started.elapsed())
}

/// cameronsjo/cadence-hooks#1405 security reviews (I2, r2 I1): nesting deep
/// enough to overflow the parse thread's stack. An overflow aborts the
/// process (signal 6), which drops every verdict. Past [`MAX_PARSE_BYTES`]
/// the command is not parsed, and the guard still exits 2 on the unowned
/// write. The `[[ ! …` shape costs 2 bytes per level, the cheapest known; at 16 000
/// levels it aborts a debug build when the cap is lifted.
#[test]
fn nesting_past_the_byte_cap_still_gets_a_verdict() {
    let tmp = tempfile::tempdir().unwrap();
    let depth = 16_000;
    let just_over = MAX_PARSE_BYTES / 2 + 1;
    // `(command, blocked on the unowned target?)`. Every shape is:
    // `guard-gh-write` no longer refuses a command as too large to read, so
    // the `while` and `case` shapes are judged on the write they hold too
    // (cameronsjo/cadence-hooks#1633).
    let shapes = [
        (
            format!("[[ {}x ]] && {UNOWNED_LOOP}", "! ".repeat(just_over)),
            true,
        ),
        (
            format!("[[ {}x ]] && {UNOWNED_LOOP}", "! ".repeat(depth)),
            true,
        ),
        (
            format!(
                "{}{UNOWNED_LOOP}",
                "true && ".repeat(MAX_PARSE_BYTES / 8 + 1)
            ),
            true,
        ),
        (
            format!(
                "{}{UNOWNED_LOOP}{}",
                "if true; then ".repeat(depth),
                "; fi".repeat(depth)
            ),
            true,
        ),
        (
            format!(
                "{}{UNOWNED_LOOP}{}",
                "while true; do ".repeat(depth),
                "; done".repeat(depth)
            ),
            true,
        ),
        (
            format!(
                "{}{UNOWNED_LOOP}{}",
                "case x in x) ".repeat(depth),
                " ;; esac".repeat(depth)
            ),
            true,
        ),
    ];
    for (command, by_fallback) in &shapes {
        assert!(command.len() > MAX_PARSE_BYTES);
        let (out, _) = run_guardrail("guard-gh-write", tmp.path(), command);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let head = &command[..40];
        // The pin: an exit code, not a signal, so the process did not abort.
        assert_eq!(
            out.status.code(),
            Some(2),
            "{head}…: exited 2, not aborted: {stderr}"
        );
        if *by_fallback {
            assert!(
                stderr.contains(UNOWNED_CAUSE),
                "{head}…: still blocked as a write to an unowned repo: {stderr}"
            );
        }
    }
}

/// A command past [`MAX_PARSE_BYTES`] gets only each guard's parse-failure
/// fallback. Padding a dangerous loop or chain with a trailing comment must
/// not turn its block into an allow (cameronsjo/cadence-hooks#1405 security
/// review r2, Q2).
#[test]
fn padding_past_the_byte_cap_keeps_loop_and_chain_blocks() {
    let tmp = tempfile::tempdir().unwrap();
    let pad = format!("\n# {}", "x".repeat(MAX_PARSE_BYTES));
    for (guard, command, cause) in [
        ("guard-gh-write", UNOWNED_LOOP, UNOWNED_CAUSE),
        (
            "guard-gh-write",
            "while read i; do gh pr merge $i -R other/r; done < prs",
            UNOWNED_CAUSE,
        ),
    ] {
        let padded = format!("{command}{pad}");
        let (out, _) = run_guardrail(guard, tmp.path(), &padded);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{guard} {command:?}: {stderr}");
        assert!(stderr.contains(cause), "{guard} {command:?}: {stderr}");
    }
}

/// cameronsjo/cadence-hooks#1755: `failopen.jsonl` rows carry `sessionId` when
/// the payload provides one (and `null` when stdin failed to parse or carried
/// no session id), so real sessions can be separated from hand pipe-probes.
#[test]
fn failopen_rows_record_session_id_when_available() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Malformed stdin has no parsed payload -> `sessionId: null`.
    let mut cmd = cadence_hooks();
    cmd.args(["cadence", "terminology"]);
    cmd.env("CADENCE_METRICS_DIR", tmp.path());
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn binary");
    if let Some(ref mut stdin) = child.stdin {
        let _ = stdin.write_all(b"not valid json");
    }
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(0));

    // 2. Schema drift on a parsed payload carries its `sessionId`.
    let drift_payload = r#"{"session_id":"probe-session-1755","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls","description":{"unexpected":1}},"cwd":"/"}"#;
    let mut cmd = cadence_hooks();
    cmd.args(["cadence", "terminology"]);
    cmd.env("CADENCE_METRICS_DIR", tmp.path());
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn binary");
    if let Some(ref mut stdin) = child.stdin {
        let _ = stdin.write_all(drift_payload.as_bytes());
    }
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(0));

    let rows = failopen_rows(tmp.path());
    let parse_row = rows
        .iter()
        .find(|r| r["reason"] == "parse")
        .expect("parse row");
    assert_eq!(parse_row["schemaVersion"], 2);
    assert!(parse_row.as_object().unwrap().contains_key("sessionId"));
    assert!(parse_row["sessionId"].is_null(), "{parse_row}");

    let drift_row = rows
        .iter()
        .find(|r| r["reason"] == "schema_drift")
        .expect("schema_drift row");
    assert_eq!(drift_row["schemaVersion"], 2);
    assert_eq!(drift_row["sessionId"], "probe-session-1755", "{drift_row}");
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "CADENCE_TEST_PANIC exists only in debug builds"
)]
fn panic_failopen_row_carries_session_id() {
    let tmp = tempfile::tempdir().unwrap();
    let payload = r#"{"session_id":"panic-session-1755","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"/"}"#;
    let mut cmd = cadence_hooks();
    cmd.args(["cadence", "terminology"]);
    cmd.env("CADENCE_METRICS_DIR", tmp.path());
    cmd.env("CADENCE_TEST_PANIC", "1");
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn binary");
    if let Some(ref mut stdin) = child.stdin {
        let _ = stdin.write_all(payload.as_bytes());
    }
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(1));

    let rows = failopen_rows(tmp.path());
    let panic_row = rows
        .iter()
        .find(|r| r["reason"] == "panic")
        .expect("panic row");
    assert_eq!(panic_row["schemaVersion"], 2);
    assert_eq!(panic_row["sessionId"], "panic-session-1755", "{panic_row}");
}
