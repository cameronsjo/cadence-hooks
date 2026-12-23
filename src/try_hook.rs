//! `cadence-hooks try <namespace> <subcommand>` — run a hook against a
//! generated sample payload and report the outcome.
//!
//! Self-executes the current binary with the payload piped to stdin, so the
//! exercised path (clap parse → stdin read → serde → check) is exactly what
//! Claude Code drives in production — nothing here can drift from the real
//! dispatch.

use crate::registry;
use cadence_hooks_core::{HookEvent, LOGGER_SAMPLE_PAYLOAD};
use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Maximum bytes of payload echoed in the report. User-supplied payloads
/// (`--payload`) can carry real command text or file content — bound the
/// echo so `try` never leaks full payloads into scrollback or CI logs.
/// `--show-payload` opts in to the full echo.
const PAYLOAD_PREVIEW_LIMIT: usize = 200;

/// How long `try` waits for the first byte of piped stdin. A pipe that stays
/// open with nothing on it (a harness that never closes stdin) must not hang
/// `try`; past this it runs the generated sample and says so. Once a byte has
/// arrived, `try` reads to end of file however long the producer takes.
const STDIN_WAIT: Duration = Duration::from_secs(2);

/// Run `<namespace> <subcommand>` against a payload and print a report.
///
/// The payload is the `--payload` file, else a payload piped to stdin, else a
/// generated sample. Stdin that is a terminal, empty, or silent for
/// [`STDIN_WAIT`] falls back to the sample.
///
/// Exit code: the hook's own exit code on a successful run (0 allow/nudge,
/// 2 block), or 1 when the hook could not be run at all (unknown name,
/// unreadable payload file or stdin, spawn failure).
pub fn run(
    namespace: &str,
    subcommand: &str,
    payload_file: Option<&Path>,
    show_payload: bool,
) -> i32 {
    let Some(entry) = registry::entry(namespace, subcommand) else {
        if let Some(actual_ns) = registry::namespace_of(subcommand) {
            eprintln!(
                "cadence-hooks: '{subcommand}' belongs to the '{actual_ns}' namespace, not '{namespace}'.\n\
                 \n\
                 Try: cadence-hooks try {actual_ns} {subcommand}"
            );
        } else {
            eprintln!(
                "cadence-hooks: no hook named '{namespace} {subcommand}'.\n\
                 \n\
                 See 'cadence-hooks list' for every hook and its namespace."
            );
        }
        return 1;
    };

    let (payload, user_supplied) = match payload_file {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(s) => (s, true),
            Err(e) => {
                eprintln!(
                    "cadence-hooks: cannot read payload file {}: {e}",
                    path.display()
                );
                return 1;
            }
        },
        None => {
            let piped = if std::io::stdin().is_terminal() {
                Piped::Empty
            } else {
                read_piped(std::io::stdin(), STDIN_WAIT)
            };
            match piped {
                Piped::Payload(s) => (s, true),
                Piped::Empty => (
                    sample_payload_with_cwd(namespace, subcommand, entry.event()),
                    false,
                ),
                Piped::TimedOut => {
                    eprintln!(
                        "cadence-hooks: stdin stayed open with no payload for {} s; \
                         running the generated sample. Pipe a payload, or pass --payload FILE.",
                        STDIN_WAIT.as_secs()
                    );
                    (
                        sample_payload_with_cwd(namespace, subcommand, entry.event()),
                        false,
                    )
                }
                Piped::Failed(e) => {
                    eprintln!("cadence-hooks: cannot read the payload piped to stdin: {e}");
                    return 1;
                }
            }
        }
    };

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cadence-hooks: cannot resolve own binary path: {e}");
            return 1;
        }
    };

    let event_label = if entry.events.is_empty() {
        "logger (reacts to hook_event_name in the payload)".to_string()
    } else {
        entry.events_label()
    };
    cadence_hooks_core::outln!("Hook:     {namespace} {subcommand} — {}", entry.description);
    cadence_hooks_core::outln!("Event:    {event_label}");
    cadence_hooks_core::outln!(
        "Payload:  {}",
        payload_preview(payload.trim(), user_supplied, show_payload)
    );
    cadence_hooks_core::outln!();

    // A metrics logger writes unconditionally and silently (no stdout on
    // success), so without this override `try` appends a real row to the
    // live production metrics stream every time it exercises one (#269).
    // Scratch dir is best-effort: if it can't be created, the child falls
    // back to the real metrics dir rather than failing the `try` run — the
    // pre-existing (buggy) behavior, not a new failure mode — but this must
    // never be a *silent* fallback, or the exact bug being fixed recurs
    // invisibly.
    let metrics_scratch = tempfile::tempdir().ok();
    if metrics_scratch.is_none() {
        eprintln!(
            "cadence-hooks: could not create a scratch metrics dir — this run \
             may write a real row into the production metrics directory."
        );
    }

    let mut command = Command::new(&exe);
    command
        .args([namespace, subcommand])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(scratch) = &metrics_scratch {
        command.env("CADENCE_METRICS_DIR", scratch.path());
    }
    // A write-side-effect hook gets a genuine no-write path, not just a
    // non-repo `cwd`: since cadence-hooks#1021, `persist-plan-approval` takes
    // its destination from `CLAUDE_PROJECT_DIR` and sends a non-repo root to
    // the user-scoped plans dir, so a sandbox `cwd` alone no longer keeps it
    // from writing. The opt-out stops it before any directory is resolved.
    if CWD_OVERRIDE_REFUSED.contains(&(namespace, subcommand)) {
        command.env("CADENCE_NO_PERSIST_PLAN", "1");
        command.env_remove("CLAUDE_PROJECT_DIR");
    }

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cadence-hooks: failed to spawn {}: {e}", exe.display());
            return 1;
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        // Ignore write errors: a hook that exits before reading stdin (e.g.
        // bypassed) closes the pipe early, and that's not a try failure.
        //
        // `main` restores SIG_DFL for SIGPIPE so that `… | head` exits quietly
        // instead of panicking. That is right for stdout and wrong here: this
        // is a pipe `try` owns both ends of, and the early-exit case above is
        // exactly the one SIG_DFL would turn into `try` being killed
        // mid-diagnostic. Ignore SIGPIPE for the write only; the guard puts
        // SIG_DFL back on drop, before any of the `println!`s below.
        //
        // It must also stay BELOW the `spawn` above: the child inherits the
        // disposition in force at spawn time, so creating the guard any earlier
        // would hand every hook `try` exercises an ignored SIGPIPE — the
        // opposite of the production behavior `try` exists to demonstrate, and
        // invisible in its output.
        let _sigpipe = crate::sigpipe::IgnoreGuard::new();
        let _ = stdin.write_all(payload.as_bytes());
    }

    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("cadence-hooks: failed to wait for hook: {e}");
            return 1;
        }
    };

    let code = output.status.code().unwrap_or(-1);
    let kind = classify_stdout(&output.stdout);

    cadence_hooks_core::outln!("Outcome:  {} (exit {code})", outcome_label(code, &kind));
    match &kind {
        StdoutKind::Empty => cadence_hooks_core::outln!("Stdout:   (none)"),
        StdoutKind::Nudge(ctx) => {
            cadence_hooks_core::outln!("Context injected (what Claude sees):");
            cadence_hooks_core::outln!();
            print_text_block(ctx);
        }
        StdoutKind::LoopBlock(reason) => {
            cadence_hooks_core::outln!("Re-prompt reason (fed back to Claude):");
            cadence_hooks_core::outln!();
            print_text_block(reason);
        }
        StdoutKind::Decision {
            reason, context, ..
        } => {
            if let Some(reason) = reason {
                cadence_hooks_core::outln!("Permission reason:");
                cadence_hooks_core::outln!();
                print_text_block(reason);
            }
            if let Some(context) = context {
                cadence_hooks_core::outln!("Context injected (what Claude sees):");
                cadence_hooks_core::outln!();
                print_text_block(context);
            }
        }
        StdoutKind::Rewrite { output, context } => {
            cadence_hooks_core::outln!("Tool output replaced with (what Claude sees):");
            cadence_hooks_core::outln!();
            print_text_block(output);
            if let Some(context) = context {
                cadence_hooks_core::outln!("Context injected:");
                cadence_hooks_core::outln!();
                print_text_block(context);
            }
        }
        StdoutKind::OtherJson(pretty) => {
            cadence_hooks_core::outln!("Stdout:");
            print_text_block(pretty);
        }
        StdoutKind::Raw(_) => print_stream("Stdout", &output.stdout),
    }
    print_stream("Stderr", &output.stderr);

    code
}

/// What `try` found on a non-terminal stdin.
#[derive(Debug, PartialEq)]
pub(crate) enum Piped {
    /// A payload: anything but whitespace.
    Payload(String),
    /// Nothing, or only whitespace (stdin is `/dev/null`, or closed at once).
    Empty,
    /// No byte and no end of file within the wait.
    TimedOut,
    /// The read failed (for example, the bytes are not UTF-8).
    Failed(String),
}

/// What the reader thread reports.
enum ReadEvent {
    /// The first bytes arrived; the rest follows in a [`ReadEvent::Done`].
    Started,
    /// End of file, or a read error.
    Done(std::io::Result<String>),
}

/// Read `reader` to end of file on a helper thread.
///
/// Only the wait for the first byte is bounded by `wait`: a slow producer that
/// has started (`ssh host cat p.json | try …`) is read to the end, because
/// dropping its bytes would run the sample in place of the payload. On a
/// timeout the thread is left blocked on the read; the process exits when
/// `try` finishes, which ends it.
pub(crate) fn read_piped<R: Read + Send + 'static>(mut reader: R, wait: Duration) -> Piped {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        let first = loop {
            match reader.read(&mut chunk) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                other => break other,
            }
        };
        let mut buf = match first {
            Err(e) => {
                let _ = tx.send(ReadEvent::Done(Err(e)));
                return;
            }
            Ok(0) => {
                let _ = tx.send(ReadEvent::Done(Ok(String::new())));
                return;
            }
            Ok(n) => chunk[..n].to_vec(),
        };
        let _ = tx.send(ReadEvent::Started);
        let rest = reader.read_to_end(&mut buf).and_then(|_| {
            String::from_utf8(buf)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        });
        let _ = tx.send(ReadEvent::Done(rest));
    });
    let done = match rx.recv_timeout(wait) {
        Ok(ReadEvent::Done(r)) => r,
        Ok(ReadEvent::Started) => match rx.recv() {
            Ok(ReadEvent::Done(r)) => r,
            _ => return Piped::Failed("the stdin reader stopped".into()),
        },
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return Piped::TimedOut,
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            return Piped::Failed("the stdin reader stopped".into());
        }
    };
    match done {
        Ok(s) if s.trim().is_empty() => Piped::Empty,
        Ok(s) => Piped::Payload(s),
        Err(e) => Piped::Failed(e.to_string()),
    }
}

/// The hook's stdout decoded per the hook protocol.
///
/// `try` is a teaching tool — the point is showing what the hook *says to
/// Claude*, not echoing the protocol envelope it says it in.
#[derive(Debug, PartialEq)]
enum StdoutKind {
    /// No output — a silent allow.
    Empty,
    /// Nudge envelope: `hookSpecificOutput.additionalContext` injected into
    /// Claude's context.
    Nudge(String),
    /// Re-prompt envelope: `decision: "block"` + `reason` fed back so the
    /// model rewrites (PostToolUse LoopBlock).
    LoopBlock(String),
    /// Permission envelope: `hookSpecificOutput.permissionDecision` (`ask`,
    /// `deny` or `allow`), with its reason and any context riding beside it.
    Decision {
        decision: String,
        reason: Option<String>,
        context: Option<String>,
    },
    /// Rewrite envelope: `hookSpecificOutput.updatedToolOutput` replaces the
    /// tool output Claude sees (PostToolUse). Pretty-printed.
    Rewrite {
        output: String,
        context: Option<String>,
    },
    /// Valid JSON without a recognized protocol shape (pretty-printed).
    OtherJson(String),
    /// Anything that isn't JSON.
    Raw(String),
}

/// Decode stdout into its protocol meaning.
fn classify_stdout(bytes: &[u8]) -> StdoutKind {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return StdoutKind::Empty;
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return StdoutKind::Raw(trimmed.to_string());
    };
    // LoopBlock first: its envelope also mirrors the message into
    // hookSpecificOutput.additionalContext, so the decision/reason pair is
    // the distinguishing shape.
    if v.get("decision").and_then(|d| d.as_str()) == Some("block")
        && let Some(reason) = v.get("reason").and_then(|r| r.as_str())
    {
        return StdoutKind::LoopBlock(reason.to_string());
    }
    let context = v
        .pointer("/hookSpecificOutput/additionalContext")
        .and_then(|c| c.as_str())
        .map(str::to_string);
    // A permission decision or a rewrite outranks the context beside it: the
    // decision is what Claude Code acts on (cameronsjo/cadence-hooks#1927).
    if let Some(decision) = v
        .pointer("/hookSpecificOutput/permissionDecision")
        .and_then(|d| d.as_str())
    {
        let reason = v
            .pointer("/hookSpecificOutput/permissionDecisionReason")
            .and_then(|r| r.as_str())
            .map(str::to_string);
        return StdoutKind::Decision {
            decision: decision.to_string(),
            reason,
            context,
        };
    }
    if let Some(output) = v.pointer("/hookSpecificOutput/updatedToolOutput") {
        let output = match output.as_str() {
            Some(text) => text.to_string(),
            None => serde_json::to_string_pretty(output).unwrap_or_else(|_| output.to_string()),
        };
        return StdoutKind::Rewrite { output, context };
    }
    if let Some(ctx) = context {
        return StdoutKind::Nudge(ctx);
    }
    StdoutKind::OtherJson(serde_json::to_string_pretty(&v).unwrap_or_else(|_| trimmed.to_string()))
}

/// The outcome label, sharpened by what stdout actually carried.
///
/// Exit 0 alone is ambiguous (allow and nudge share it); the decoded stdout
/// disambiguates.
///
/// A `permissionDecision` this binary does not know (such as `defer`) is
/// labelled by its own text, `DECISION: <value>`, never as an allow. A value
/// longer than 32 characters or holding anything but letters, digits, `-` and
/// `_` shows as `DECISION: ?`.
fn outcome_label(code: i32, kind: &StdoutKind) -> std::borrow::Cow<'static, str> {
    let label = match (code, kind) {
        (0, StdoutKind::Nudge(_)) => "NUDGE",
        (0, StdoutKind::LoopBlock(_)) => "LOOP-BLOCK (re-prompt)",
        (0, StdoutKind::Decision { decision, .. }) => match decision.as_str() {
            "ask" => "ASK (permission prompt)",
            "deny" => "DENY",
            "allow" => "ALLOW (permission granted)",
            other => {
                let shown = if !other.is_empty()
                    && other.len() <= 32
                    && other
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    other
                } else {
                    "?"
                };
                return format!("DECISION: {shown}").into();
            }
        },
        (0, StdoutKind::Rewrite { .. }) => "REWRITE (tool output replaced)",
        (0, _) => "ALLOW",
        (2, _) => "BLOCK",
        _ => "ERROR (non-blocking)",
    };
    label.into()
}

/// Print multi-line text indented two spaces.
fn print_text_block(text: &str) {
    for line in text.lines() {
        if line.is_empty() {
            cadence_hooks_core::outln!();
        } else {
            cadence_hooks_core::outln!("  {line}");
        }
    }
}

/// Bound the payload echo for user-supplied payloads; generated samples are
/// synthetic (no secrets) and always short enough to show in full.
fn payload_preview(payload: &str, user_supplied: bool, show_payload: bool) -> String {
    if !user_supplied || show_payload || payload.len() <= PAYLOAD_PREVIEW_LIMIT {
        return payload.to_string();
    }
    let truncated: String = payload.chars().take(PAYLOAD_PREVIEW_LIMIT).collect();
    format!(
        "{truncated}... ({} bytes total — pass --show-payload for the full payload)",
        payload.len()
    )
}

/// `(namespace, subcommand)` pairs whose sample payload's `cwd` `try` must
/// NEVER override with the real `current_dir()`.
///
/// `sample_payload_with_cwd`'s normal behavior — inject the real cwd, so most
/// checks exercise real repo/git-state detection — is correct for the
/// overwhelming majority of hooks, which only ever READ state. It is actively
/// dangerous for a hook with a genuine filesystem WRITE side effect: injecting
/// a real repo path let a bare `cadence-hooks try session persist-plan-approval`
/// (or the since-removed `persist-plan`) actually create a plan doc in whatever repo the
/// user happened to be standing in when they ran `try` (cameronsjo/cadence-hooks#396
/// review: a real plan doc landed in a real repo, then had to be removed).
///
/// A sandbox `cwd` is no longer what keeps `try` from writing: the
/// persist-plan resolver follows `CLAUDE_PROJECT_DIR` and falls back to a
/// user-scoped plans dir (cameronsjo/cadence-hooks#1021). For every entry here
/// `try` also sets `CADENCE_NO_PERSIST_PLAN=1` and removes `CLAUDE_PROJECT_DIR`
/// on the child, and that opt-out stops the hook before it resolves anything.
/// So `try` always reports ALLOW for `session persist-plan-approval` and
/// demonstrates none of its branches. The nonexistent sample `cwd` each entry
/// carries in its `registry::sample_for` override is a second layer only.
const CWD_OVERRIDE_REFUSED: &[(&str, &str)] = &[("session", "persist-plan-approval")];

/// The sample payload for a hook, with the real working directory injected
/// so hooks that resolve git state see the repo `try` was run from — EXCEPT
/// for [`CWD_OVERRIDE_REFUSED`] entries, whose own sample `cwd` is left
/// exactly as the registry declared it.
///
/// Per-hook registry overrides (`registry::sample_for`) win over event-based
/// samples — loggers gate on `hook_event_name` and command shapes, so the
/// generic fallback can exercise the wrong branch.
fn sample_payload_with_cwd(namespace: &str, subcommand: &str, event: Option<HookEvent>) -> String {
    let base = match registry::sample_for(namespace, subcommand) {
        Some(sample) => sample,
        None => match event {
            Some(e) => e.sample_payload(),
            None => LOGGER_SAMPLE_PAYLOAD,
        },
    };
    if CWD_OVERRIDE_REFUSED.contains(&(namespace, subcommand)) {
        return base.to_string();
    }
    match serde_json::from_str::<serde_json::Value>(base) {
        Ok(mut v) => {
            if let Some(obj) = v.as_object_mut()
                && let Ok(cwd) = std::env::current_dir()
            {
                obj.insert(
                    "cwd".into(),
                    serde_json::Value::String(cwd.display().to_string()),
                );
            }
            v.to_string()
        }
        // Unreachable while the round-trip unit tests hold, but degrade
        // gracefully rather than panic.
        Err(_) => base.to_string(),
    }
}

/// Print a captured output stream: inline when short, indented block when long.
fn print_stream(label: &str, bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_end();
    if trimmed.is_empty() {
        cadence_hooks_core::outln!("{label}:   (none)");
    } else if trimmed.lines().count() == 1 {
        cadence_hooks_core::outln!("{label}:   {trimmed}");
    } else {
        cadence_hooks_core::outln!("{label}:");
        for line in trimmed.lines() {
            cadence_hooks_core::outln!("  {line}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_payload_with_cwd_injects_cwd() {
        let payload =
            sample_payload_with_cwd("cadence", "terminology", Some(HookEvent::PreToolUse));
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert!(v.get("cwd").is_some(), "cwd should be injected: {payload}");
        assert_eq!(v["tool_name"], "Bash");
    }

    #[test]
    fn cwd_override_refused_never_injects_the_real_cwd() {
        // Regression (cameronsjo/cadence-hooks#396 review): these two hooks
        // have a genuine filesystem WRITE side effect — injecting the real
        // current_dir() let a bare `try` actually write a plan doc into
        // whatever repo the user was standing in. The sample's own
        // deliberately-nonexistent `cwd` must survive untouched.
        for (namespace, subcommand) in CWD_OVERRIDE_REFUSED {
            let payload =
                sample_payload_with_cwd(namespace, subcommand, Some(HookEvent::PostToolUse));
            let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
            assert_eq!(
                v["cwd"], "/nonexistent-cadence-hooks-try-sandbox",
                "{namespace} {subcommand} must keep its sentinel cwd, not the real current_dir(): {payload}"
            );
        }
    }

    #[test]
    fn sample_payload_for_logger_uses_metrics_shape() {
        let payload = sample_payload_with_cwd("session", "backstop-record", None);
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert!(v.get("hook_event_name").is_some());
        assert!(v.get("cwd").is_some());
    }

    #[test]
    fn sample_payload_uses_registry_override_for_log_subagent() {
        // log-subagent only reacts to SubagentStart/SubagentStop — the registry
        // override must win over the generic PostToolUse fallback.
        let payload = sample_payload_with_cwd("metrics", "log-subagent", None);
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(
            v["hook_event_name"], "SubagentStop",
            "registry override should be used: {payload}"
        );
    }

    #[test]
    fn generated_payload_preview_is_never_truncated() {
        let long_sample = format!(r#"{{"tool_name":"Bash","content":"{}"}}"#, "x".repeat(500));
        let preview = payload_preview(&long_sample, false, false);
        assert_eq!(preview, long_sample, "generated samples show in full");
    }

    #[test]
    fn user_payload_preview_is_bounded() {
        let long_payload = format!(r#"{{"tool_name":"Bash","content":"{}"}}"#, "x".repeat(500));
        let preview = payload_preview(&long_payload, true, false);
        assert!(preview.len() < long_payload.len(), "should truncate");
        assert!(
            preview.contains("--show-payload"),
            "should name the opt-in flag: {preview}"
        );
    }

    #[test]
    fn user_payload_shown_in_full_with_opt_in() {
        let long_payload = format!(r#"{{"tool_name":"Bash","content":"{}"}}"#, "x".repeat(500));
        let preview = payload_preview(&long_payload, true, true);
        assert_eq!(preview, long_payload, "--show-payload shows everything");
    }

    #[test]
    fn short_user_payload_shown_in_full() {
        let short = r#"{"tool_name":"Bash"}"#;
        let preview = payload_preview(short, true, false);
        assert_eq!(preview, short, "short payloads need no truncation");
    }

    // --- piped stdin ---

    #[test]
    fn piped_payload_is_used() {
        let piped = read_piped(
            std::io::Cursor::new(r#"{"tool_name":"Bash"}"#),
            Duration::from_secs(5),
        );
        assert_eq!(piped, Piped::Payload(r#"{"tool_name":"Bash"}"#.into()));
    }

    #[test]
    fn empty_or_blank_stdin_falls_back_to_the_sample() {
        for input in ["", "  \n"] {
            let piped = read_piped(std::io::Cursor::new(input), Duration::from_secs(5));
            assert_eq!(piped, Piped::Empty, "input {input:?}");
        }
    }

    #[test]
    fn stdin_that_never_closes_times_out() {
        struct Stalled;
        impl Read for Stalled {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_secs(3));
                Ok(0)
            }
        }
        assert_eq!(
            read_piped(Stalled, Duration::from_millis(50)),
            Piped::TimedOut
        );
    }

    #[test]
    fn a_slow_producer_that_started_in_time_is_read_in_full() {
        // First chunk inside the wait, the rest well after it: the payload
        // must not be dropped for the sample (the false-ALLOW this fixes).
        struct Slow(u8);
        impl Read for Slow {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0 += 1;
                let part: &[u8] = match self.0 {
                    1 => br#"{"tool_name":"#,
                    2 => {
                        std::thread::sleep(Duration::from_millis(300));
                        br#""Bash"}"#
                    }
                    _ => b"",
                };
                buf[..part.len()].copy_from_slice(part);
                Ok(part.len())
            }
        }
        assert_eq!(
            read_piped(Slow(0), Duration::from_millis(50)),
            Piped::Payload(r#"{"tool_name":"Bash"}"#.into())
        );
    }

    #[test]
    fn non_utf8_stdin_is_a_read_failure() {
        let piped = read_piped(
            std::io::Cursor::new(vec![0xff, 0xfe]),
            Duration::from_secs(5),
        );
        assert!(matches!(piped, Piped::Failed(_)), "{piped:?}");
    }

    // --- stdout protocol decoding ---

    #[test]
    fn classify_empty_stdout() {
        assert_eq!(classify_stdout(b""), StdoutKind::Empty);
        assert_eq!(classify_stdout(b"  \n"), StdoutKind::Empty);
    }

    #[test]
    fn classify_nudge_envelope_extracts_context() {
        let stdout = br#"{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"Line one.\nLine two."}}"#;
        match classify_stdout(stdout) {
            StdoutKind::Nudge(ctx) => {
                assert_eq!(ctx, "Line one.\nLine two.");
            }
            other => panic!("expected Nudge, got {other:?}"),
        }
    }

    #[test]
    fn classify_loop_block_wins_over_nudge_mirror() {
        // LoopBlock envelopes mirror the reason into additionalContext —
        // the decision/reason pair must take precedence.
        let stdout = br#"{"decision":"block","reason":"rewrite it","hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"rewrite it"}}"#;
        match classify_stdout(stdout) {
            StdoutKind::LoopBlock(reason) => assert_eq!(reason, "rewrite it"),
            other => panic!("expected LoopBlock, got {other:?}"),
        }
    }

    /// An ask envelope is an ASK, not an ALLOW, even with context beside it
    /// (cameronsjo/cadence-hooks#1927).
    #[test]
    fn classify_permission_decisions() {
        let stdout = br#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"confirm?","additionalContext":"note"}}"#;
        let kind = classify_stdout(stdout);
        assert_eq!(
            kind,
            StdoutKind::Decision {
                decision: "ask".into(),
                reason: Some("confirm?".into()),
                context: Some("note".into()),
            }
        );
        assert_eq!(outcome_label(0, &kind), "ASK (permission prompt)");
        let deny = classify_stdout(
            br#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"no"}}"#,
        );
        assert_eq!(outcome_label(0, &deny), "DENY");
        let allow = classify_stdout(
            br#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}"#,
        );
        assert_eq!(outcome_label(0, &allow), "ALLOW (permission granted)");
        let defer = classify_stdout(
            br#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"defer"}}"#,
        );
        assert_eq!(outcome_label(0, &defer), "DECISION: defer");
        let odd = classify_stdout(
            br#"{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"a b\u001b[31m"}}"#,
        );
        assert_eq!(outcome_label(0, &odd), "DECISION: ?");
    }

    /// A PostToolUse rewrite is named, not shown as ALLOW or NUDGE.
    #[test]
    fn classify_rewrite_envelope() {
        let stdout = br#"{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":"[REDACTED]","additionalContext":"masked a token"}}"#;
        let kind = classify_stdout(stdout);
        assert_eq!(
            kind,
            StdoutKind::Rewrite {
                output: "[REDACTED]".into(),
                context: Some("masked a token".into()),
            }
        );
        assert_eq!(outcome_label(0, &kind), "REWRITE (tool output replaced)");
    }

    #[test]
    fn classify_unrecognized_json_pretty_prints() {
        let stdout = br#"{"custom":{"nested":true}}"#;
        match classify_stdout(stdout) {
            StdoutKind::OtherJson(pretty) => {
                assert!(pretty.contains('\n'), "should be pretty-printed: {pretty}");
                assert!(pretty.contains("\"nested\": true"));
            }
            other => panic!("expected OtherJson, got {other:?}"),
        }
    }

    #[test]
    fn classify_non_json_is_raw() {
        assert_eq!(
            classify_stdout(b"plain text output"),
            StdoutKind::Raw("plain text output".to_string())
        );
    }

    #[test]
    fn outcome_labels_disambiguate_exit_zero() {
        assert_eq!(outcome_label(0, &StdoutKind::Empty), "ALLOW");
        assert_eq!(outcome_label(0, &StdoutKind::Nudge("ctx".into())), "NUDGE");
        assert_eq!(
            outcome_label(0, &StdoutKind::LoopBlock("r".into())),
            "LOOP-BLOCK (re-prompt)"
        );
        assert_eq!(outcome_label(2, &StdoutKind::Empty), "BLOCK");
        assert_eq!(outcome_label(1, &StdoutKind::Empty), "ERROR (non-blocking)");
    }
}
