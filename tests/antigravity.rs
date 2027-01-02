//! `cadence-hooks antigravity`, end to end: an Antigravity payload in, the
//! guard's own verdict out in Antigravity's shape (cadence-hooks#1691).

mod support;

use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn pipe(mut cmd: Command, stdin: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cadence-hooks");
    // A hook may exit before reading; the closed pipe is not a failure.
    let _ = child.stdin.take().unwrap().write_all(stdin);
    child.wait_with_output().expect("wait")
}

fn command(metrics: &Path, args: &[&str]) -> Command {
    let mut cmd = support::cadence_hooks();
    cmd.args(args).env("CADENCE_METRICS_DIR", metrics);
    cmd
}

/// Every answer must be exit 0 with one JSON object, so this is the only way
/// the tests read one.
fn reply(output: &Output) -> Value {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout:?}, stderr: {stderr}"))
}

fn ask_adapter(args: &[&str], payload: &Value) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let args: Vec<&str> = ["antigravity"].iter().chain(args).copied().collect();
    reply(&pipe(
        command(dir.path(), &args),
        payload.to_string().as_bytes(),
    ))
}

fn run_command(line: &str) -> Value {
    json!({
        "hookEventName": "PreToolUse",
        "conversationId": "c-1",
        "cwd": std::env::temp_dir(),
        "toolCall": { "id": "t-1", "name": "run_command", "args": { "CommandLine": line } }
    })
}

#[test]
fn a_dangerous_command_is_denied_with_the_guards_reason() {
    let answer = ask_adapter(&["cadence/git-safety"], &run_command("git reset --hard"));
    assert_eq!(answer["decision"], "deny");
    let reason = answer["reason"].as_str().unwrap();
    assert!(reason.contains("BLOCKED: git-safety"), "{reason}");
}

/// The adapter and the hook run directly must agree, on routine commands above
/// all.
#[test]
fn the_verdict_is_the_one_claude_code_gets() {
    let dir = tempfile::tempdir().unwrap();
    for (line, denied) in [
        ("git status", false),
        ("git push origin feature", false),
        ("cargo test --workspace", false),
        ("ls -la && echo done", false),
        ("git push --force origin main", true),
        ("cat .env", true),
    ] {
        let mut claude_denied = false;
        for (ns, hook) in [
            ("cadence", "git-safety"),
            ("cadence", "prevent-secret-leaks"),
        ] {
            let claude = json!({
                "hook_event_name": "PreToolUse", "session_id": "c-1", "cwd": std::env::temp_dir(),
                "tool_name": "Bash", "tool_input": { "command": line }
            });
            let output = pipe(
                command(dir.path(), &[ns, hook]),
                claude.to_string().as_bytes(),
            );
            claude_denied |= output.status.code() == Some(2);
        }
        assert_eq!(claude_denied, denied, "{line}");
        let answer = ask_adapter(
            &["cadence/git-safety", "cadence/prevent-secret-leaks"],
            &run_command(line),
        );
        let want = if denied { "deny" } else { "allow" };
        assert_eq!(answer["decision"], want, "{line}");
    }
}

#[test]
fn file_tools_reach_the_file_guards() {
    for (hook, name, args) in [
        (
            "cadence/prevent-secret-leaks",
            "view_file",
            json!({ "AbsolutePath": "/repo/.env" }),
        ),
        (
            "cadence/prevent-secret-writes",
            "write_to_file",
            json!({ "TargetFile": "/repo/.env", "CodeContent": "A=1" }),
        ),
        (
            "cadence/prevent-secret-writes",
            "multi_replace_file_content",
            json!({ "TargetFile": "/repo/.env", "ReplacementChunks": [
                { "TargetContent": "a", "ReplacementContent": "b" },
                { "TargetContent": "c", "ReplacementContent": "d" }
            ]}),
        ),
    ] {
        let payload = json!({ "toolCall": { "name": name, "args": args } });
        let answer = ask_adapter(&["--event", "PreToolUse", hook], &payload);
        assert_eq!(answer["decision"], "deny", "{name}");
    }
}

#[test]
fn a_secret_in_command_output_is_overwritten() {
    let token = format!("ghp_{}", "a1B2".repeat(9));
    let payload = |result: &str| {
        json!({
            "hookEventName": "PostToolUse", "conversationId": "c-1", "result": result,
            "toolCall": { "name": "run_command", "args": { "CommandLine": "env" } }
        })
    };
    let hook = ["cadence/redact-secret-output"];
    let answer = ask_adapter(&hook, &payload(&format!("x\nGH_TOKEN={token}\ny\n")));
    let output = answer["overwriteResult"].as_str().unwrap();
    assert!(!output.contains(&token), "{output}");
    assert!(
        output.starts_with("x\n") && output.ends_with("y\n"),
        "{output}"
    );
    assert_eq!(ask_adapter(&hook, &payload("nothing here")), json!({}));
}

/// An empty stdout can deny every tool call, so the failures that make other
/// subcommands exit with nothing on stdout still answer here.
#[test]
fn failures_still_answer_allow() {
    let allow = json!({ "decision": "allow" });
    let status = run_command("git status");
    assert_eq!(ask_adapter(&["cadence/no-such-hook"], &status), allow);
    assert_eq!(ask_adapter(&[], &status), allow, "no member");
    assert_eq!(
        ask_adapter(&["--nope", "cadence/git-safety"], &status),
        allow
    );
    let two = ["cadence/no-such-hook", "cadence/git-safety"];
    assert_eq!(ask_adapter(&two, &status)["decision"], "allow");

    let dir = tempfile::tempdir().unwrap();
    for junk in [&b""[..], b"not json", b"\xff\xfe", b"[]", b"7"] {
        let args = ["antigravity", "cadence/git-safety"];
        assert_eq!(reply(&pipe(command(dir.path(), &args), junk)), allow);
    }
}

#[test]
fn a_mistyped_call_is_denied_as_claude_code_denies_it() {
    let token = format!("ghp_{}", "a1B2".repeat(9));
    let call = |name: &str, args: Value| json!({ "toolCall": { "name": name, "args": args } });
    let hook = ["cadence/git-safety"];
    let payload = call("run_command", json!(["git reset --hard"]));
    assert_eq!(ask_adapter(&hook, &payload)["decision"], "deny");
    let chunks = json!([{ "TargetContent": "a", "ReplacementContent": token }]).to_string();
    let args = json!({ "TargetFile": "/repo/a.txt", "ReplacementChunks": chunks });
    let hook = ["cadence/prevent-secret-writes"];
    let answer = ask_adapter(&hook, &call("multi_replace_file_content", args));
    assert_eq!(answer["decision"], "deny");
}

#[test]
fn a_bad_command_line_answers_for_its_event() {
    let args = ["--event", "Stop", "--nope", "session/stop-check"];
    assert_eq!(ask_adapter(&args, &json!({})), json!({}));
}

/// Notes on stderr must not cost the verdict when nobody can read them.
#[cfg(target_os = "linux")]
#[test]
fn a_full_stderr_keeps_the_verdict() {
    let dir = tempfile::tempdir().unwrap();
    for (hook, want) in [("cadence/git-safety", "deny"), ("cadence/nope", "allow")] {
        let mut child = command(dir.path(), &["antigravity", hook])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create("/dev/full").unwrap())
            .spawn()
            .unwrap();
        let payload = run_command("git reset --hard").to_string();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let answer = reply(&child.wait_with_output().unwrap());
        assert_eq!(answer["decision"], want, "{hook}");
    }
}

/// `stop-check` finds its project through `CLAUDE_PROJECT_DIR`, which only
/// Claude Code sets.
#[cfg(unix)]
#[test]
fn a_failing_stop_check_sends_the_agent_back() {
    use std::os::unix::fs::PermissionsExt;
    let repo = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        let path = repo.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    };
    write(
        ".claude/settings.json",
        r#"{"env":{"CADENCE_STOP_CHECK":"1"}}"#,
    );
    let script = write("scripts/check.sh", "#!/bin/sh\necho red\nexit 1\n");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    for args in [&["init", "-q"][..], &["add", "-A"], &["commit", "-qm", "x"]] {
        let ok = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .current_dir(repo.path())
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }
    let scratch = tempfile::tempdir().unwrap();
    let args = ["antigravity", "--event", "Stop", "session/stop-check"];
    let mut stop = command(scratch.path(), &args);
    stop.env("CADENCE_MARKER_DIR", scratch.path().join("markers"))
        .env("HOME", scratch.path())
        // The hook runs only in an unattended session.
        .env("FORGECTL_WORKER", "w")
        .env_remove("FORGECTL_LEDGER");
    let payload =
        json!({ "conversationId": "sess-abc", "workspacePaths": [repo.path()], "fullyIdle": true });
    let output = pipe(stop, payload.to_string().as_bytes());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(reply(&output)["decision"], "continue", "{stderr}");
}

#[test]
fn a_payload_nested_too_deeply_for_a_security_guard_is_denied() {
    let dir = tempfile::tempdir().unwrap();
    let raw = format!(
        r#"{{"toolCall":{{"name":"run_command","args":{}{}}}}}"#,
        "[".repeat(200),
        "]".repeat(200)
    );
    let args = ["antigravity", "cadence/git-safety"];
    let answer = reply(&pipe(command(dir.path(), &args), raw.as_bytes()));
    assert_eq!(answer["decision"], "deny");
}

#[test]
fn the_operator_switches_apply_and_still_answer() {
    let dir = tempfile::tempdir().unwrap();
    let force = run_command("git reset --hard").to_string();
    let mut bypassed = command(dir.path(), &["antigravity", "cadence/git-safety"]);
    bypassed.env("CADENCE_BYPASS", "1");
    let answer = reply(&pipe(bypassed, force.as_bytes()));
    assert_eq!(answer, json!({ "decision": "allow" }));

    let mut refused = command(dir.path(), &["antigravity", "cadence/git-safety"]);
    refused.env("CADENCE_DISABLE", "git-safety");
    let answer = reply(&pipe(refused, force.as_bytes()));
    assert_eq!(answer["decision"], "deny", "a protected guard still runs");
}

#[test]
fn an_event_claude_code_lacks_runs_nothing() {
    let mut payload = run_command("git reset --hard");
    payload["hookEventName"] = "PreInvocation".into();
    assert_eq!(ask_adapter(&["cadence/git-safety"], &payload), json!({}));
}

/// Antigravity sends no transcript the guard can read, so the payload's
/// `modelName` is the only model it has.
#[test]
fn the_read_guard_judges_by_the_payloads_model() {
    let dir = tempfile::tempdir().unwrap();
    for (model, denied) in [("gemini-3-flash", true), ("claude-opus-4-8", false)] {
        let mut cmd = command(
            dir.path(),
            &[
                "antigravity",
                "--event",
                "PreToolUse",
                "guardrails/guard-read-model",
            ],
        );
        cmd.env("CADENCE_READ_MODEL_GUARD_MODELS", "opus")
            .env("CADENCE_READ_MODEL_GUARD_MODE", "allow")
            .env("CADENCE_READ_MODEL_GUARD_ON_UNKNOWN", "block");
        let payload = json!({
            "modelName": model,
            "toolCall": { "name": "view_file", "args": { "AbsolutePath": "/repo/notes.md" } }
        });
        let answer = reply(&pipe(cmd, payload.to_string().as_bytes()));
        assert_eq!(answer["decision"] == "deny", denied, "{model}: {answer}");
    }
}

#[test]
fn ledger_rows_name_the_harness() {
    let dir = tempfile::tempdir().unwrap();
    let args = ["antigravity", "cadence/git-safety"];
    let payload = run_command("git reset --hard").to_string();
    pipe(command(dir.path(), &args), payload.as_bytes());
    let rows: String = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| std::fs::read_to_string(entry.unwrap().path()).ok())
        .collect();
    assert!(rows.contains(r#""harness":"antigravity""#), "{rows}");
}

#[test]
fn hydrates_vault_owners_and_runbooks_from_user_settings() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("claude-cfg");
    let vault = dir.path().join("vault");
    let runbooks = dir.path().join("runbooks");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::create_dir_all(&runbooks).unwrap();
    std::fs::write(
        cfg.join("settings.json"),
        json!({
            "env": {
                "OBSIDIAN_VAULT": vault,
                "CADENCE_ALLOWED_OWNERS": "acme-owner",
                "CADENCE_RUNBOOKS_DIR": runbooks,
            }
        })
        .to_string(),
    )
    .unwrap();

    let run_with_settings = |hooks: &[&str], payload: &Value| -> Value {
        let mut args = vec!["antigravity"];
        args.extend_from_slice(hooks);
        let mut cmd = command(dir.path(), &args);
        cmd.env("CLAUDE_CONFIG_DIR", &cfg)
            .env_remove("OBSIDIAN_VAULT")
            .env_remove("CADENCE_ALLOWED_OWNERS")
            .env_remove("CADENCE_RUNBOOKS_DIR");
        reply(&pipe(cmd, payload.to_string().as_bytes()))
    };

    // 1. OBSIDIAN_VAULT hydrated -> vault-git-guard denies `git add .` in vault.
    let vault_add = json!({
        "hookEventName": "PreToolUse",
        "conversationId": "c-hyd-1",
        "cwd": vault,
        "toolCall": { "id": "t-1", "name": "run_command", "args": { "CommandLine": "git add ." } }
    });
    assert_eq!(
        run_with_settings(&["obsidian/vault-git-guard"], &vault_add)["decision"],
        "deny"
    );

    // 2. CADENCE_ALLOWED_OWNERS hydrated -> guard-gh-write allows owned repo and denies foreign repo.
    let gh_owned = run_command("gh issue create -R acme-owner/app -t x -b y");
    let gh_foreign = run_command("gh issue create -R stranger/app -t x -b y");
    assert_eq!(
        run_with_settings(&["guardrails/guard-gh-write"], &gh_owned)["decision"],
        "allow"
    );
    assert_eq!(
        run_with_settings(&["guardrails/guard-gh-write"], &gh_foreign)["decision"],
        "deny"
    );

    // 3. CADENCE_RUNBOOKS_DIR hydrated -> guard-runbook-scrub denies unscrubbed write into runbooks.
    let runbook_write = json!({
        "hookEventName": "PreToolUse",
        "conversationId": "c-hyd-3",
        "toolCall": {
            "id": "t-3",
            "name": "write_file",
            "args": {
                "TargetFile": runbooks.join("incident.md"),
                "Content": "unscrubbed notes"
            }
        }
    });
    assert_eq!(
        run_with_settings(&["guardrails/guard-runbook-scrub"], &runbook_write)["decision"],
        "deny"
    );
}

#[test]
fn vault_git_guard_fails_closed_on_malformed_json_only_when_configured() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault");
    std::fs::create_dir_all(&vault).unwrap();

    // Configured via `--vault`: malformed JSON exits 2 (block).
    let mut configured = command(
        dir.path(),
        &[
            "obsidian",
            "vault-git-guard",
            "--vault",
            vault.to_str().unwrap(),
        ],
    );
    configured.env_remove("OBSIDIAN_VAULT");
    let out = pipe(configured, b"{not valid json");
    assert_eq!(
        out.status.code(),
        Some(2),
        "configured vault-git-guard must fail closed on malformed JSON"
    );

    // Configured via `group obsidian/vault-git-guard=<PATH>`: malformed JSON also exits 2.
    let spec = format!("obsidian/vault-git-guard={}", vault.display());
    let mut grouped = command(dir.path(), &["group", &spec]);
    grouped.env_remove("OBSIDIAN_VAULT");
    let out = pipe(grouped, b"{not valid json");
    assert_eq!(
        out.status.code(),
        Some(2),
        "grouped configured vault-git-guard must fail closed on malformed JSON"
    );

    // Unconfigured (no flag, no env, isolated config dir): malformed JSON fails open (exit 0).
    let mut unconfigured = command(dir.path(), &["obsidian", "vault-git-guard"]);
    unconfigured.env_remove("OBSIDIAN_VAULT");
    let out = pipe(unconfigured, b"{not valid json");
    assert_eq!(
        out.status.code(),
        Some(0),
        "unconfigured vault-git-guard must keep failing open on machines without a vault"
    );
}
