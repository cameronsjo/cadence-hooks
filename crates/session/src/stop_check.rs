//! `session stop-check` — Stop.
//!
//! An unattended worker that stops while the repo's own checks fail leaves a
//! red branch nobody is watching. When a worker tries to stop, this hook runs
//! the repo's `scripts/check.sh` and sends the worker back while it fails.
//!
//! - **Workers only.** `FORGECTL_DRAIN_WORKER=1`, a non-empty
//!   `FORGECTL_WORKER`, or `CLAUDE_CODE_REMOTE=true`. Any other session exits
//!   before touching git or a file.
//! - **Opt-in per repo.** The tracked `.claude/settings.json` sets
//!   `env.CADENCE_STOP_CHECK` to `1` or `no-test`. The file is read, never the
//!   process environment, so a user-level value cannot opt in every repo.
//! - **The script is the committed one.** Tracked, reached through no symlink,
//!   inside the worktree, and run by argv.
//! - **Three tries.** The third failure in a row is recorded and the stop goes
//!   through, so a check that cannot pass never traps a worker.
//! - **Its own deadline.** Claude Code lets a stop through silently when a Stop
//!   hook times out, so the hook ends the check first and says so.
//!
//! Every failure of the hook itself lets the stop through with a
//! `systemMessage` (ADR-0001).

use crate::identity;
use cadence_hooks_core::display::{MAX_PATH_DISPLAY, sanitize_field, utf16_len};
use cadence_hooks_core::shell::{
    self, GitOutput, GitSpawn, git_output_detailed, kill_process_group, run_bounded_capped,
};
use cadence_hooks_core::{Check, CheckResult, HookInput, deadline, markers, paths, remote};
use cadence_hooks_metrics::common::utc_timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};

/// The key a repo sets in its tracked settings file to opt in.
pub const OPT_IN_KEY: &str = "CADENCE_STOP_CHECK";
/// Shortens the check's deadline, in milliseconds. It cannot lengthen it.
pub const DEADLINE_VAR: &str = "CADENCE_STOP_CHECK_DEADLINE_MS";
/// Set on the check's own environment, so a check that runs this hook (a test
/// suite, a nested session) does not start the check again.
const RUNNING_VAR: &str = "CADENCE_STOP_CHECK_RUNNING";

const SETTINGS: &str = ".claude/settings.json";
const SCRIPT: &str = "scripts/check.sh";

/// Under the 600 s hooks.json timeout, with room for the git reads before the
/// check and the record after it.
const MAX_DEADLINE: Duration = Duration::from_secs(540);
/// Failures in a row before the stop goes through.
const MAX_FAILURES: u32 = 3;
const MARKER_KIND: &str = "stop-check";
const STATE_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_STATE_BYTES: u64 = 4096;

/// How much of the check's output is held: its end, whatever it prints.
const OUTPUT_TAIL_BYTES: usize = 256 * 1024;
const TAIL_LINES: usize = 80;
/// Room for the tail in the one string a hook may write, headline excluded.
const TAIL_BUDGET_UTF16: usize = 8_000;
const MAX_LINE_CHARS: usize = 500;
const RECORD_LINES: usize = 20;
const MAX_RECORD_LINE_CHARS: usize = 300;

/// How often a running check is polled for its exit.
const POLL: Duration = Duration::from_millis(50);
/// How long to wait for the last output once the check is over.
const DRAIN: Duration = Duration::from_millis(500);
const MAIL_TIMEOUT: Duration = Duration::from_secs(10);
const MAIL_MAX_STDOUT: usize = 64 * 1024;
/// `forgectl surface send`: in the mailbox, delivered by a later flush.
const MAIL_QUEUED: i32 = 75;

pub struct StopCheck {
    /// Masks secrets and strips control characters. Injected by the binary: the
    /// redactor lives in the cadence crate, which this one does not depend on.
    redact: fn(&str) -> String,
}

impl StopCheck {
    pub fn new(redact: fn(&str) -> String) -> Self {
        Self { redact }
    }
}

impl Check for StopCheck {
    fn name(&self) -> &str {
        "stop-check"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let env = |key: &str| std::env::var_os(key).map(|v| v.to_string_lossy().into_owned());
        if env(RUNNING_VAR).is_some() || !is_unattended(env) {
            return CheckResult::allow();
        }
        self.decide(input)
            .unwrap_or_else(|why| CheckResult::system_message(format!("stop-check: {why}")))
    }

    fn spawns_subprocesses(&self) -> bool {
        true
    }
}

/// Whether this session has nobody watching it: a forgectl worker (the pair of
/// variables forgectl's own test reads) or a cloud session.
fn is_unattended(env: impl Fn(&str) -> Option<String>) -> bool {
    env("FORGECTL_DRAIN_WORKER").as_deref() == Some("1")
        || env("FORGECTL_WORKER").is_some_and(|v| !v.is_empty())
        || remote::is_remote_from(env(remote::REMOTE_VAR).as_deref())
}

/// How the repo asked for its check to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Full,
    NoTest,
}

impl Mode {
    fn args(self) -> &'static [&'static str] {
        match self {
            Mode::Full => &[],
            Mode::NoTest => &["--no-test"],
        }
    }

    fn label(self) -> &'static str {
        match self {
            Mode::Full => "scripts/check.sh",
            Mode::NoTest => "scripts/check.sh --no-test",
        }
    }
}

/// What a settings file says: `Ok(None)` is a repo that has not opted in, `Err`
/// a file or value the hook cannot act on.
fn parse_opt_in(settings: &str) -> Result<Option<Mode>, String> {
    let settings: Value =
        serde_json::from_str(settings).map_err(|_| format!("{SETTINGS} is not valid JSON"))?;
    let Some(value) = settings.pointer(&format!("/env/{OPT_IN_KEY}")) else {
        return Ok(None);
    };
    match value.as_str() {
        Some("1") => Ok(Some(Mode::Full)),
        Some("no-test") => Ok(Some(Mode::NoTest)),
        _ => {
            let shown = value
                .as_str()
                .map_or_else(|| value.to_string(), |s| format!("\"{s}\""));
            Err(format!(
                "{OPT_IN_KEY} in {SETTINGS} is {}, which is neither \"1\" nor \"no-test\"; \
                 the check did not run",
                sanitize_field(&shown, 60)
            ))
        }
    }
}

/// Whether `relative` is in the worktree at `root`. `Err` when it is there but
/// is, or is reached through, a symlink, or is not a file inside `root`.
fn plain_file_in(root: &Path, relative: &str) -> Result<bool, String> {
    let mut path = root.to_path_buf();
    for part in Path::new(relative) {
        path.push(part);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!("{relative} is, or is reached through, a symlink"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("cannot read {relative}: {e}")),
        }
    }
    let resolved = path
        .canonicalize()
        .map_err(|e| format!("cannot resolve {relative}: {e}"))?;
    if !resolved.starts_with(root) || !resolved.is_file() {
        return Err(format!("{relative} is not a file inside the worktree"));
    }
    Ok(true)
}

/// What git says about the worktree. Read before the check runs, because the
/// check outlives the budget the hook's git reads share.
#[derive(Debug, Default)]
struct RepoFacts {
    head: Option<String>,
    branch: Option<String>,
    slug: Option<String>,
    /// False when git could not say.
    clean: bool,
}

fn git_line(root: &str, args: &[&str]) -> Option<String> {
    match git_output_detailed(root, args) {
        GitOutput::Ok(out) if !out.is_empty() => Some(out),
        _ => None,
    }
}

fn repo_facts(root: &str) -> RepoFacts {
    let status = git_output_detailed(root, &["status", "--porcelain", "--untracked-files=normal"]);
    RepoFacts {
        head: git_line(root, &["rev-parse", "--verify", "HEAD"]),
        branch: git_line(root, &["symbolic-ref", "--short", "-q", "HEAD"]),
        slug: git_line(root, &["remote", "get-url", "origin"])
            .and_then(|url| shell::repo_from_url(&url)),
        clean: matches!(status, GitOutput::Ok(out) if out.is_empty()),
    }
}

/// One session's memory of its checks in one worktree.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    /// Failures in a row.
    failures: u32,
    /// The commit the last check passed on, when it ran on a clean tree. A pass
    /// on uncommitted changes says nothing about the commit under them.
    passed_head: Option<String>,
}

fn shown(path: &Path) -> String {
    sanitize_field(&path.to_string_lossy(), MAX_PATH_DISPLAY)
}

fn read_state(path: &Path) -> Result<State, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
        Err(e) => return Err(format!("cannot read its state file {}: {e}", shown(path))),
        Ok(_) => {}
    }
    paths::read_capped_nofollow(path, MAX_STATE_BYTES)
        .and_then(|text| serde_json::from_str(&text).ok())
        .ok_or_else(|| format!("cannot read its state file {}", shown(path)))
}

fn write_state(path: &Path, state: &State) -> Result<(), String> {
    serde_json::to_string(state)
        .map_err(io::Error::from)
        .and_then(|text| markers::write_private_marker(path, &text))
        .map_err(|e| format!("cannot write its state file {}: {e}", shown(path)))
}

fn clear_state(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(format!("cannot clear its state file {}: {e}", shown(path)))
        }
        _ => Ok(()),
    }
}

/// Remove state files no session has written for [`STATE_MAX_AGE`]. Best-effort.
fn prune_state(dir: &Path, now: SystemTime) {
    let prefix = format!("{MARKER_KIND}-");
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.trim_start_matches('.').starts_with(&prefix) {
            continue;
        }
        let expired = std::fs::symlink_metadata(entry.path())
            .and_then(|meta| meta.modified())
            .is_ok_and(|at| now.duration_since(at).is_ok_and(|age| age > STATE_MAX_AGE));
        if expired {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The deadline a raw [`DEADLINE_VAR`] value asks for.
fn deadline_from(raw: Option<&str>) -> Duration {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|ms| *ms > 0)
        .map_or(MAX_DEADLINE, |ms| {
            Duration::from_millis(ms).min(MAX_DEADLINE)
        })
}

/// How a check ended.
#[derive(Debug)]
enum Ended {
    Exited(ExitStatus),
    TimedOut,
}

/// Append `chunk`, keeping only the last `cap` bytes. True when any were dropped.
fn push_tail(tail: &mut VecDeque<u8>, chunk: &[u8], cap: usize) -> bool {
    tail.extend(chunk);
    let excess = tail.len().saturating_sub(cap);
    tail.drain(..excess);
    excess > 0
}

/// Run the check in its own process group with one pipe for both streams, and
/// return how it ended and the end of what it printed.
///
/// A thread drains the pipe for as long as anything writes to it, so a chatty
/// check cannot fill it and stall. A process the check left behind can hold the
/// pipe open after the check exits; the exit decides, and what is left of the
/// group is killed.
fn run_check(
    script: &Path,
    args: &[&str],
    root: &Path,
    limit: Duration,
) -> io::Result<(Ended, String)> {
    let started = Instant::now();
    let (mut reader, writer) = io::pipe()?;
    let mut cmd = Command::new(script);
    cmd.args(args)
        .current_dir(root)
        .env(RUNNING_VAR, "1")
        .stdin(Stdio::null())
        .stdout(writer.try_clone()?)
        .stderr(writer);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn()?;
    // The command holds this process's copies of the pipe's write end.
    drop(cmd);

    let tail = Arc::new(Mutex::new((VecDeque::new(), false)));
    let sink = Arc::clone(&tail);
    let (closed_tx, closed_rx) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut held = sink.lock().unwrap_or_else(|p| p.into_inner());
                    let cut = push_tail(&mut held.0, &chunk[..n], OUTPUT_TAIL_BYTES);
                    held.1 |= cut;
                }
            }
        }
        let _ = closed_tx.send(());
    });

    let ended = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ended::Exited(status),
            Ok(None) => {}
            Err(e) => {
                kill_process_group(&child);
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
        let left = limit.saturating_sub(started.elapsed());
        if left.is_zero() {
            kill_process_group(&child);
            let _ = child.kill();
            let _ = child.wait();
            break Ended::TimedOut;
        }
        std::thread::sleep(POLL.min(left));
    };
    if closed_rx.recv_timeout(DRAIN).is_err() {
        kill_process_group(&child);
        let _ = closed_rx.recv_timeout(DRAIN);
    }

    let held = tail.lock().unwrap_or_else(|p| p.into_inner());
    let bytes: Vec<u8> = held.0.iter().copied().collect();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    // The first line held may be the end of a longer one, and half a secret
    // does not look like one.
    let text = match text.split_once('\n') {
        Some((_, rest)) if held.1 => rest.to_string(),
        None if held.1 => String::new(),
        _ => text,
    };
    Ok((ended, text))
}

/// The last lines of `text`, each cut to [`MAX_LINE_CHARS`]: at most
/// [`TAIL_LINES`], and no more than fit [`TAIL_BUDGET_UTF16`], dropping the
/// oldest. The renderer's own clamp would keep the oldest instead.
fn last_lines(text: &str) -> Vec<String> {
    let mut used = 0;
    let mut lines: Vec<String> = text
        .trim_end()
        .lines()
        .rev()
        .take(TAIL_LINES)
        .map(|line| sanitize_field(line.trim_end(), MAX_LINE_CHARS))
        .take_while(|line| {
            used += utf16_len(line) + 1;
            used <= TAIL_BUDGET_UTF16
        })
        .collect();
    lines.reverse();
    lines
}

/// One given-up check, as the coordinator reads it.
struct Record<'a> {
    outcome: &'static str,
    check: &'static str,
    failures: u32,
    session_id: &'a str,
    root: &'a Path,
    facts: &'a RepoFacts,
    lines: Vec<String>,
}

impl Record<'_> {
    fn repo(&self) -> String {
        match &self.facts.slug {
            Some(slug) => sanitize_field(slug, MAX_PATH_DISPLAY),
            None => shown(self.root),
        }
    }

    fn branch(&self) -> String {
        let branch = self.facts.branch.as_deref().unwrap_or("(detached)");
        sanitize_field(branch, MAX_PATH_DISPLAY)
    }

    fn to_json(&self) -> Value {
        serde_json::json!({
            "ts": utc_timestamp(),
            "hook": "stop-check",
            "outcome": self.outcome,
            "check": self.check,
            "failures": self.failures,
            "repo": self.repo(),
            "worktree": shown(self.root),
            "branch": self.branch(),
            "session_id": self.session_id,
            "lines": self.lines,
        })
    }

    fn to_mail(&self) -> String {
        format!(
            "stop-check: {} {} on {} branch {} (session {}). The worker was let stop with the \
             check red. Its last lines:\n{}",
            self.check,
            self.outcome,
            self.repo(),
            self.branch(),
            self.session_id,
            self.lines.join("\n")
        )
    }
}

/// Where given-up checks are recorded.
fn record_path() -> Option<PathBuf> {
    paths::user_home().map(|home| home.join(".local/state/cadence/stop-check.jsonl"))
}

/// Append one line to `path`, creating it owner-only and never following a
/// symlink at its name.
fn append_record(path: &Path, record: &Value) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(format!("{record}\n").as_bytes())
}

/// Send `text` to the session that launched this worker.
fn mail_coordinator(root: &Path, text: &str) -> Result<(), String> {
    let mut cmd = Command::new("forgectl");
    cmd.args(["surface", "send", "coordinator", text])
        .current_dir(root);
    let already_hit = deadline::hit();
    let sent = run_bounded_capped(&mut cmd, MAIL_TIMEOUT, Some(MAIL_MAX_STDOUT));
    if !already_hit && deadline::hit() {
        deadline::note_hit_by("forgectl");
    }
    match sent {
        GitSpawn::Completed(out)
            if out.status.success() || out.status.code() == Some(MAIL_QUEUED) =>
        {
            Ok(())
        }
        GitSpawn::Completed(out) => Err(format!("forgectl surface send failed ({})", out.status)),
        GitSpawn::Truncated(_) => Err("forgectl surface send did not finish cleanly".to_string()),
        GitSpawn::SpawnFailed => Err("forgectl could not be run".to_string()),
        GitSpawn::TimedOut => Err("forgectl surface send timed out".to_string()),
    }
}

/// Record a check the worker is let stop on, and tell the coordinator when
/// there is one. Returns what happened, for the message.
fn hand_over(record: &Record<'_>) -> String {
    let mut notes = match record_path() {
        None => "It could not be recorded: no home directory".to_string(),
        Some(path) => match append_record(&path, &record.to_json()) {
            Ok(()) => format!("Recorded in {}", shown(&path)),
            Err(e) => format!("It could not be recorded in {}: {e}", shown(&path)),
        },
    };
    if std::env::var_os("FORGECTL_LEDGER").is_some_and(|v| !v.is_empty()) {
        match mail_coordinator(record.root, &record.to_mail()) {
            Ok(()) => notes.push_str("; the coordinator was told"),
            Err(why) => {
                notes.push_str("; the coordinator was not told: ");
                notes.push_str(&why);
            }
        }
    }
    notes
}

impl StopCheck {
    /// `Err` is a reason the stop goes through without a verdict.
    fn decide(&self, input: &HookInput) -> Result<CheckResult, String> {
        let cwd = match &input.cwd {
            Some(cwd) => cwd.clone(),
            None => std::env::current_dir()
                .map_err(|e| format!("cannot read the working directory: {e}"))?
                .to_string_lossy()
                .into_owned(),
        };
        let Some(root) = paths::find_git_root(&cwd) else {
            return Ok(CheckResult::allow());
        };
        let root = root
            .canonicalize()
            .map_err(|e| format!("cannot resolve the worktree {}: {e}", shown(&root)))?;

        if !plain_file_in(&root, SETTINGS)? {
            return Ok(CheckResult::allow());
        }
        let settings =
            paths::read_capped_nofollow(&root.join(SETTINGS), paths::MAX_UNTRUSTED_CONFIG_BYTES)
                .ok_or_else(|| format!("cannot read {SETTINGS}"))?;
        let Some(mode) = parse_opt_in(&settings)? else {
            return Ok(CheckResult::allow());
        };
        if !plain_file_in(&root, SCRIPT)? {
            return Ok(CheckResult::allow());
        }

        let git_root = shell::strip_verbatim_prefix(&root.to_string_lossy());
        let GitOutput::Ok(tracked) =
            git_output_detailed(&git_root, &["ls-files", "--", SETTINGS, SCRIPT])
        else {
            return Err(format!("git could not list {SETTINGS} and {SCRIPT}"));
        };
        for file in [SETTINGS, SCRIPT] {
            if !tracked.lines().any(|line| line == file) {
                return Err(format!(
                    "{file} is not tracked by git; the check did not run"
                ));
            }
        }

        let session_id = input
            .session_id()
            .filter(|id| identity::is_safe_session_id(id))
            .ok_or("the payload has no usable session_id; the check did not run")?;
        let Some(state_dir) = markers::private_marker_dir() else {
            return Err(format!(
                "no private state directory under {}; the check did not run",
                shown(&markers::marker_dir())
            ));
        };
        prune_state(&state_dir, SystemTime::now());
        let state_path = markers::session_marker(input, MARKER_KIND, Some(&git_root));
        let state = read_state(&state_path)?;

        let facts = repo_facts(&git_root);
        if facts.clean && facts.head.is_some() && facts.head == state.passed_head {
            return Ok(CheckResult::allow());
        }

        let limit = deadline_from(std::env::var(DEADLINE_VAR).ok().as_deref());
        let (ended, output) = run_check(&root.join(SCRIPT), mode.args(), &root, limit)
            .map_err(|e| format!("could not run {SCRIPT}: {e}"))?;
        // Absent reads as "still going", so a payload without the field cannot
        // restart the count on every stop.
        let earlier = match input.stop_hook_active {
            Some(false) => 0,
            _ => state.failures,
        };
        let (outcome, failures, what) = match ended {
            Ended::Exited(status) if status.success() => {
                let passed_head = facts.head.filter(|_| facts.clean);
                write_state(
                    &state_path,
                    &State {
                        failures: 0,
                        passed_head,
                    },
                )?;
                return Ok(CheckResult::allow());
            }
            Ended::Exited(status) => {
                let failures = earlier.saturating_add(1);
                if failures < MAX_FAILURES {
                    write_state(
                        &state_path,
                        &State {
                            failures,
                            passed_head: None,
                        },
                    )?;
                    let lines = last_lines(&(self.redact)(&output));
                    return Ok(CheckResult::block(format!(
                        "stop-check: {} failed ({status}), attempt {failures} of {MAX_FAILURES}. \
                         Fix what it reports, then finish again. Its last {} lines:\n{}",
                        mode.label(),
                        lines.len(),
                        lines.join("\n")
                    )));
                }
                let what = format!("failed {failures} times in a row");
                ("failed", failures, what)
            }
            Ended::TimedOut => {
                let what = format!(
                    "was still running after {}s and was stopped",
                    limit.as_secs()
                );
                ("timed out", earlier.saturating_add(1), what)
            }
        };

        let cleared = clear_state(&state_path);
        let relayed = (self.redact)(&output);
        let mut lines: Vec<String> = relayed
            .lines()
            .rev()
            .filter(|line| !line.trim().is_empty())
            .take(RECORD_LINES)
            .map(|line| sanitize_field(line.trim_end(), MAX_RECORD_LINE_CHARS))
            .collect();
        lines.reverse();
        let notes = hand_over(&Record {
            outcome,
            check: mode.label(),
            failures,
            session_id,
            root: &root,
            facts: &facts,
            lines,
        });
        let mut message = format!(
            "stop-check: {} {what}, so this worker was let stop with the check red. {notes}.",
            mode.label()
        );
        if let Err(why) = cleared {
            message.push_str(&format!(" It also {why}."));
        }
        Ok(CheckResult::system_message(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unattended(vars: &[(&str, &str)]) -> bool {
        is_unattended(|key| {
            vars.iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_string())
        })
    }

    #[test]
    fn only_the_three_worker_signals_count() {
        assert!(unattended(&[("FORGECTL_DRAIN_WORKER", "1")]));
        assert!(unattended(&[("FORGECTL_WORKER", "w")]));
        assert!(unattended(&[("CLAUDE_CODE_REMOTE", "true")]));
        assert!(!unattended(&[]));
        assert!(!unattended(&[("FORGECTL_DRAIN_WORKER", "0")]));
        assert!(!unattended(&[("FORGECTL_WORKER", "")]));
        assert!(!unattended(&[("FORGECTL_LEDGER", "/led")]));
    }

    #[test]
    fn opt_in_values() {
        let read = |v: &str| parse_opt_in(&format!(r#"{{"env":{{"CADENCE_STOP_CHECK":{v}}}}}"#));
        assert_eq!(read(r#""1""#), Ok(Some(Mode::Full)));
        assert_eq!(read(r#""no-test""#), Ok(Some(Mode::NoTest)));
        assert!(read(r#""yes""#).unwrap_err().contains("\"yes\""));
        assert!(read("1").unwrap_err().contains("is 1,"));
        assert_eq!(parse_opt_in("{}"), Ok(None));
        assert_eq!(parse_opt_in(r#"{"env":{"OTHER":"1"}}"#), Ok(None));
        assert!(parse_opt_in("{").is_err());
    }

    #[test]
    fn the_deadline_can_only_be_shortened() {
        assert_eq!(deadline_from(None), MAX_DEADLINE);
        assert_eq!(deadline_from(Some("250")), Duration::from_millis(250));
        for kept in ["0", "", "soon", "-5", "999999999"] {
            assert_eq!(deadline_from(Some(kept)), MAX_DEADLINE, "{kept:?}");
        }
    }

    #[test]
    fn the_held_output_is_bounded_to_its_end() {
        let mut tail = VecDeque::new();
        assert!(!push_tail(&mut tail, b"abc", 4));
        assert!(push_tail(&mut tail, b"def", 4));
        assert_eq!(tail, b"cdef");
    }

    #[test]
    fn the_newest_lines_survive_the_budget() {
        let few: String = (0..100).map(|i| format!("line {i}\n")).collect();
        let lines = last_lines(&few);
        assert_eq!(lines.len(), TAIL_LINES);
        assert_eq!(lines.last().unwrap(), "line 99");

        let long: String = (0..100)
            .map(|i| format!("{i} {}\n", "x".repeat(900)))
            .collect();
        let lines = last_lines(&long);
        assert!(lines.last().unwrap().starts_with("99 "));
        let total: usize = lines.iter().map(|l| utf16_len(l) + 1).sum();
        assert!(total <= TAIL_BUDGET_UTF16, "{total}");
        assert!(lines.len() > 10, "{}", lines.len());
    }

    #[test]
    fn old_state_is_pruned_and_other_markers_are_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let old = SystemTime::now() - STATE_MAX_AGE - Duration::from_secs(60);
        for (name, at) in [
            ("stop-check-1-1", old),
            ("stop-check-2-2", SystemTime::now()),
            ("polish-1-1", old),
        ] {
            let file = std::fs::File::create(tmp.path().join(name)).unwrap();
            file.set_modified(at).unwrap();
        }
        prune_state(tmp.path(), SystemTime::now());
        let left = |name: &str| tmp.path().join(name).exists();
        assert!(!left("stop-check-1-1"));
        assert!(left("stop-check-2-2"));
        assert!(left("polish-1-1"));
    }
}
