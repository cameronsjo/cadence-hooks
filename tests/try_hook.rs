//! Integration tests for the `try` subcommand (issue #56) and the
//! piped-stdin path of the interactive-terminal guard.
//!
//! The TTY branch of the guard itself is not testable here — test runners
//! (and CI) never attach a terminal to stdin, which is also why the guard
//! can never misfire in production. Its message contents are unit-tested
//! in cadence-hooks-core.

use std::io::Write;
use std::process::Command;

fn cadence_hooks() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cadence-hooks"));
    // Ensure tests don't inherit env vars from the test runner's session
    cmd.env_remove("CADENCE_BYPASS");
    cmd.env_remove("CADENCE_DISABLE");
    cmd.env_remove("CLAUDECODE");
    cmd.env_remove("CLAUDE_CODE_REMOTE");
    // A Claude session's own session root and config dir must never reach a
    // hook this suite drives: `persist-plan-approval` resolves its destination
    // from both (cadence-hooks#1021), so inheriting them would let `make ci`
    // inside a session write into the real checkout or `~/.claude`.
    cmd.env_remove("CLAUDE_PROJECT_DIR");
    cmd.env("CLAUDE_CONFIG_DIR", scratch_config_dir());
    cmd
}

/// One scratch config dir shared by every spawn in this test binary. A
/// `static` is never dropped, so the dir is left under the OS temp dir after
/// the run; that is the cost of keeping the no-argument helper.
fn scratch_config_dir() -> &'static std::path::Path {
    static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    DIR.get_or_init(|| tempfile::tempdir().expect("scratch config dir"))
        .path()
}

/// Spawns the binary with JSON on stdin and returns the completed output.
///
/// A child that decides its outcome without reading stdin (a bypassed or
/// disabled hook exits immediately) may close the pipe before the write
/// completes — that BrokenPipe is expected, not a test failure (#59).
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

// ── try: happy paths ─────────────────────────────────────────────────

#[test]
fn try_runs_a_check_and_reports_outcome() {
    let mut cmd = cadence_hooks();
    cmd.args(["try", "cadence", "terminology"]);

    let output = cmd.output().expect("failed to execute binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    // The sample Bash payload ("git status") trips no terminology rule —
    // a silent allow, which the decoded outcome reports as ALLOW (not the
    // old ambiguous "ALLOW / NUDGE").
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(stdout.contains("Hook:"), "report shows hook line: {stdout}");
    assert!(
        stdout.contains("PreToolUse"),
        "report shows the event: {stdout}"
    );
    assert!(
        stdout.contains("Payload:"),
        "report echoes payload: {stdout}"
    );
    assert!(
        stdout.contains("Outcome:  ALLOW (exit 0)"),
        "report shows decoded outcome: {stdout}"
    );
}

#[test]
fn try_nudge_renders_context_as_readable_text() {
    // warn-cron-datetime is pure logic: any CronCreate nudges, with a newline
    // in the context.
    let dir = std::env::temp_dir().join(format!("cadence-try-nudge-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let payload_path = dir.join("payload.json");
    std::fs::write(
        &payload_path,
        r#"{"tool_name":"CronCreate","tool_input":{}}"#,
    )
    .unwrap();

    let mut cmd = cadence_hooks();
    cmd.args([
        "try",
        "guardrails",
        "warn-cron-datetime",
        "--payload",
        payload_path.to_str().unwrap(),
    ]);

    let output = cmd.output().expect("failed to execute binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("Outcome:  NUDGE (exit 0)"),
        "nudge outcome is decoded, not ambiguous: {stdout}"
    );
    assert!(
        stdout.contains("Context injected (what Claude sees):"),
        "nudge heading present: {stdout}"
    );
    assert!(
        !stdout.contains("hookSpecificOutput"),
        "protocol envelope is decoded away, not echoed: {stdout}"
    );
    assert!(
        !stdout.contains("\\n"),
        "context renders real newlines, not escapes: {stdout}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn try_runs_a_logger() {
    // No CADENCE_METRICS_DIR override needed — try_hook.rs sandboxes every
    // logger invocation to its own scratch dir internally (#269).
    let mut cmd = cadence_hooks();
    cmd.args(["try", "metrics", "snapshot"]);

    let output = cmd.output().expect("failed to execute binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Loggers always exit 0.
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("logger"),
        "report labels the event as logger: {stdout}"
    );
}

#[test]
fn try_injects_cwd_into_sample_payload() {
    let mut cmd = cadence_hooks();
    cmd.args(["try", "cadence", "terminology"]);

    let output = cmd.output().expect("failed to execute binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains(r#""cwd":"#),
        "sample payload carries cwd: {stdout}"
    );
}

#[test]
fn try_accepts_payload_file_override() {
    let dir = std::env::temp_dir().join(format!("cadence-try-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let payload_path = dir.join("payload.json");
    std::fs::write(
        &payload_path,
        r#"{"tool_name":"Bash","tool_input":{"command":"echo custom-payload-marker"}}"#,
    )
    .unwrap();

    let mut cmd = cadence_hooks();
    cmd.args([
        "try",
        "cadence",
        "terminology",
        "--payload",
        payload_path.to_str().unwrap(),
    ]);

    let output = cmd.output().expect("failed to execute binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("custom-payload-marker"),
        "report echoes the file payload: {stdout}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn try_reads_a_payload_piped_to_stdin() {
    // A piped payload used to be ignored in favour of the generated sample,
    // so a probe piped to `try` tested `git status` and could read ALLOW.
    let mut cmd = cadence_hooks();
    cmd.args(["try", "cadence", "terminology"]);
    let output = run_with_stdin(
        cmd,
        r#"{"tool_name":"Bash","tool_input":{"command":"echo piped-payload-marker"}}"#,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("piped-payload-marker"),
        "report echoes the piped payload: {stdout}"
    );
    assert!(
        !stdout.contains("git status"),
        "the generated sample must not run: {stdout}"
    );
}

#[test]
fn try_payload_file_wins_over_piped_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let payload_path = dir.path().join("payload.json");
    std::fs::write(
        &payload_path,
        r#"{"tool_name":"Bash","tool_input":{"command":"echo file-marker"}}"#,
    )
    .unwrap();

    let mut cmd = cadence_hooks();
    cmd.args(["try", "cadence", "terminology", "--payload"])
        .arg(&payload_path);
    let output = run_with_stdin(
        cmd,
        r#"{"tool_name":"Bash","tool_input":{"command":"echo stdin-marker"}}"#,
    );
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        stdout.contains("file-marker"),
        "file payload runs: {stdout}"
    );
    assert!(
        !stdout.contains("stdin-marker"),
        "stdin is not read: {stdout}"
    );
}

#[test]
fn try_refuses_a_piped_payload_it_cannot_read() {
    let mut cmd = cadence_hooks();
    cmd.args(["try", "cadence", "terminology"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("spawn");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&[0xff, 0xfe, b'{'])
        .unwrap();
    let output = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("cannot read the payload piped to stdin"),
        "names the stdin read failure: {stderr}"
    );
}

// ── try: error paths ─────────────────────────────────────────────────

#[test]
fn try_unknown_hook_points_to_list() {
    let mut cmd = cadence_hooks();
    cmd.args(["try", "bogus", "nothere"]);

    let output = cmd.output().expect("failed to execute binary");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains("cadence-hooks list"),
        "error points to list: {stderr}"
    );
}

#[test]
fn try_wrong_namespace_suggests_correct_one() {
    let mut cmd = cadence_hooks();
    cmd.args(["try", "cadence", "guard-push-remote"]);

    let output = cmd.output().expect("failed to execute binary");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains("guardrails"),
        "error names the right namespace: {stderr}"
    );
    assert!(
        stderr.contains("try guardrails guard-push-remote"),
        "error gives the corrected command: {stderr}"
    );
}

#[test]
fn try_missing_payload_file_errors() {
    let mut cmd = cadence_hooks();
    cmd.args([
        "try",
        "cadence",
        "terminology",
        "--payload",
        "/nonexistent/payload.json",
    ]);

    let output = cmd.output().expect("failed to execute binary");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains("cannot read payload file"),
        "error names the problem: {stderr}"
    );
}

// ── try: exemptions ──────────────────────────────────────────────────

#[test]
fn try_works_during_bypass() {
    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_BYPASS", "1");
    cmd.args(["try", "cadence", "terminology"]);

    let output = cmd.output().expect("failed to execute binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    // try itself is a CLI command, exempt from bypass. The hook it spawns IS
    // bypassed (exits 0 with the bypass warning) — the report stays honest.
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(stdout.contains("Outcome:"), "report still prints: {stdout}");
}

#[test]
fn bypass_exemption_is_positional_not_any_token() {
    // A hook invocation whose *argument* equals a CLI-action word must still
    // be bypassed — only the subcommand position grants the exemption.
    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_BYPASS", "1");
    cmd.args(["metrics", "log-commit", "--prices", "try"]);

    let output = run_with_stdin(cmd, "{}");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(0));
    assert!(
        stderr.contains("bypassed"),
        "hook with 'try' as an argument value must still be bypassed: {stderr}"
    );
}

#[test]
fn session_cli_actions_remain_bypass_exempt() {
    // `session status` is argv[1]="session", argv[2]="status" — the positional
    // match must still exempt it.
    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_BYPASS", "1");
    cmd.args(["session", "status"]);

    let output = cmd.output().expect("failed to execute binary");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !stderr.contains("all enforcement bypassed"),
        "session status must not be short-circuited by bypass: {stderr}"
    );
}

// ── try: per-hook sample correctness ─────────────────────────────────

#[test]
fn try_log_subagent_uses_subagent_event_sample() {
    // No CADENCE_METRICS_DIR override needed here anymore — try_hook.rs now
    // sandboxes every logger invocation to a scratch dir internally (#269),
    // so this test no longer needs (or leaks into) a fixed-path tempdir.
    let mut cmd = cadence_hooks();
    cmd.args(["try", "metrics", "log-subagent"]);

    let output = cmd.output().expect("failed to execute binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    // The registry override must put a SubagentStop payload on stdin — the
    // generic PostToolUse fallback would make this logger no-op silently.
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("SubagentStop"),
        "log-subagent sample must use a Subagent event: {stdout}"
    );
}

#[test]
fn try_metrics_logger_never_writes_into_the_configured_metrics_dir() {
    // #269: `try metrics log-skill` (the issue's exact repro) appended a real
    // row to production `skills.jsonl`. Stand in for "the configured metrics
    // dir" with an isolated tempdir — this test must never observe (or
    // pollute) the real per-user directory on the machine running it — and
    // confirm no override is supplied by the caller, matching the real-world
    // repro where the driver agent set none either.
    let fake_config_dir = tempfile::tempdir().unwrap();

    let mut cmd = cadence_hooks();
    cmd.env("CLAUDE_CONFIG_DIR", fake_config_dir.path());
    cmd.env_remove("CADENCE_METRICS_DIR");
    cmd.args(["try", "metrics", "log-skill"]);

    let output = cmd.output().expect("failed to execute binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");

    let would_be_metrics_dir = fake_config_dir.path().join("metrics");
    assert!(
        !would_be_metrics_dir.join("skills.jsonl").exists(),
        "log-skill must not write into the configured metrics dir under try: {}",
        would_be_metrics_dir.display()
    );
}

#[test]
fn try_persist_plan_never_writes_a_real_plan_doc() {
    // Regression (cameronsjo/cadence-hooks#396 review): `try`'s normal cwd
    // injection (the real current_dir(), so most checks exercise real repo
    // detection) let a bare `cadence-hooks try session persist-plan-approval`
    // (or the since-removed `persist-plan`) actually create a plan doc in whatever repo
    // the user was standing in — verified end to end during review, a real
    // file landed and had to be manually removed. Stand explicitly inside a
    // REAL git repo (the worst case: the check's `repo_root` resolution
    // would otherwise succeed) and confirm neither subcommand writes
    // anything, regardless of the process's actual OS-level cwd.
    let repo = tempfile::tempdir().unwrap();
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(repo.path())
        .status()
        .expect("git init");
    assert!(init.success());

    // cadence-hooks#1021 made `CLAUDE_PROJECT_DIR` the session root, and a
    // non-repo root falls back to the user-scoped `<config_dir>/cadence/plans`.
    // Point both at places this test can inspect: the root at the real repo
    // (the worst case, since the resolver would otherwise target it) and the
    // config dir at a scratch dir.
    let config = tempfile::tempdir().unwrap();
    let mut cmd = cadence_hooks();
    cmd.args(["try", "session", "persist-plan-approval"]);
    cmd.current_dir(repo.path());
    cmd.env("CLAUDE_PROJECT_DIR", repo.path());
    cmd.env("CLAUDE_CONFIG_DIR", config.path());

    let output = cmd.output().expect("failed to execute binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");

    assert!(
        !repo.path().join("docs").exists(),
        "try must never write a real plan doc, even standing inside a real git repo"
    );
    assert!(
        !config.path().join("cadence").join("plans").exists(),
        "try must never write into the user-scoped plans dir either"
    );
    assert_eq!(
        std::fs::read_dir(repo.path()).unwrap().count(),
        1,
        "the CLAUDE_PROJECT_DIR repo holds only its .git"
    );
}

// ── interactive guard: piped stdin must never trip it ────────────────

#[test]
fn piped_stdin_does_not_trigger_interactive_guard() {
    let mut cmd = cadence_hooks();
    cmd.args(["cadence", "terminology"]);

    let output = run_with_stdin(cmd, "{}");
    let stderr = String::from_utf8_lossy(&output.stderr);

    // Empty-object payload → fail-open allow (exit 0), and no interactive guidance.
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        !stderr.contains("interactive command"),
        "guard must not fire on piped stdin: {stderr}"
    );
}

#[test]
fn piped_stdin_logger_does_not_trigger_interactive_guard() {
    // This calls the logger directly (no `try` wrapper, so try_hook.rs's
    // internal scratch-dir override doesn't apply here) — point metrics at
    // an isolated per-test tempdir so the logger's side effect lands nowhere
    // real and never accumulates residue across runs (#269).
    let scratch = tempfile::tempdir().unwrap();
    let mut cmd = cadence_hooks();
    cmd.env("CADENCE_METRICS_DIR", scratch.path());
    cmd.args(["metrics", "snapshot"]);

    let output = run_with_stdin(cmd, "{}");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        !stderr.contains("interactive command"),
        "guard must not fire on piped stdin: {stderr}"
    );
}

/// An ask envelope reads as ASK, not ALLOW: `try` exists to show what Claude
/// Code will do with a hook's answer (cameronsjo/cadence-hooks#1927).
#[test]
fn try_labels_an_ask_envelope_as_ask() {
    let dir = tempfile::tempdir().unwrap();
    let payload_path = dir.path().join("payload.json");
    std::fs::write(
        &payload_path,
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"op read op://v/i/token | gh auth login --with-token"},"cwd":"/tmp"}"#,
    )
    .unwrap();

    let mut cmd = cadence_hooks();
    cmd.args([
        "try",
        "cadence",
        "guard-secret-dump",
        "--payload",
        payload_path.to_str().unwrap(),
    ]);
    let output = cmd.output().expect("failed to execute binary");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("Outcome:  ASK (permission prompt) (exit 0)"),
        "ask outcome is named: {stdout}"
    );
    assert!(
        stdout.contains("Permission reason:"),
        "reason heading present: {stdout}"
    );
    assert!(
        !stdout.contains("hookSpecificOutput"),
        "protocol envelope is decoded away, not echoed: {stdout}"
    );
}
