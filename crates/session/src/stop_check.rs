//! `session stop-check` — Stop.
//!
//! An unattended worker that stops while the repo's own checks fail leaves a
//! red branch nobody is watching. When a worker tries to stop, this hook runs
//! the repo's `scripts/check.sh` and sends the worker back while it fails.
//!
//! - **Workers only.** `FORGECTL_DRAIN_WORKER=1`, a non-empty
//!   `FORGECTL_WORKER`, or `CLAUDE_CODE_REMOTE=true`. Any other session exits
//!   before touching git or a file.
//! - **Finished workers only.** A stop with a background task still in flight is
//!   a pause, so it goes through unchecked. It is recorded, because the payload
//!   does not say whether the task (a dev server, say) will ever finish.
//! - **The session's own repo.** `CLAUDE_PROJECT_DIR` names it. The payload
//!   `cwd` counts only when the project is the primary checkout and `cwd` is in
//!   a linked worktree of it. A clone is never checked in the project's place,
//!   and a project that is itself a linked worktree is always the one checked.
//! - **Opt-in per repo.** The *committed* `.claude/settings.json` sets
//!   `env.CADENCE_STOP_CHECK` to `1` or `no-test`. It is read from the
//!   project's `HEAD`, never from the process environment, the working tree or
//!   an entered worktree, so neither a user-level value, an uncommitted edit nor
//!   a pull request checked out beside the project turns the check on or off.
//!   One checked out in the project itself can (`THREAT_MODEL.md`, Known gaps).
//! - **A committed script, as it is in the working tree.** `scripts/check.sh`
//!   must exist in `HEAD`, but the copy that runs is the one on disk, with any
//!   uncommitted edit: fixing the script can be the worker's job.
//! - **Three tries.** The third failure in a row is recorded and the stop goes
//!   through, so a check that cannot pass never traps a worker.
//! - **A check that cannot run here.** Exit 69 (`EX_UNAVAILABLE`) says a tool the
//!   check needs is missing. The worker cannot fix the machine, so the stop goes
//!   through and is recorded.
//! - **Its own deadline.** Claude Code lets a stop through silently when a Stop
//!   hook times out, so the hook ends the check first and says so.
//!
//! Every failure of the hook itself lets the stop through with a
//! `systemMessage` (ADR-0001).

use crate::identity;
use cadence_hooks_core::display::{MAX_PATH_DISPLAY, sanitize_field, utf16_len};
#[cfg(unix)]
use cadence_hooks_core::shell::kill_process_group;
use cadence_hooks_core::shell::{
    self, GitOutput, GitSpawn, git_output_detailed, run_bounded_capped,
};
use cadence_hooks_core::{Check, CheckResult, HookInput, deadline, markers, paths, remote};
use cadence_hooks_metrics::common::utc_timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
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
/// `EX_UNAVAILABLE`: the check's own word that this machine lacks a tool it needs.
const CHECK_UNAVAILABLE: i32 = 69;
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
/// One group kill can miss a process being forked as it is sent; the child keeps
/// the group, so a later one reaches it.
#[cfg(unix)]
const KILL_ROUNDS: u32 = 5;
#[cfg(unix)]
const KILL_GAP: Duration = Duration::from_millis(10);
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

/// Where git keeps what every worktree of the repo at `root` shares.
fn common_dir(root: &Path) -> Option<PathBuf> {
    paths::resolve_git_common_dir(root)?.canonicalize().ok()
}

/// Whether `root` is a linked worktree git has registered with the repo whose
/// common dir is `common`. A directory whose `.git` merely points at the repo is
/// not, and a symlinked `.git` is refused: resolved, it looks registered.
fn is_linked_worktree_of(root: &Path, common: &Path) -> bool {
    if common_dir(root).as_deref() != Some(common) {
        return false;
    }
    let dot_git = root.join(".git");
    if !std::fs::symlink_metadata(&dot_git).is_ok_and(|meta| meta.is_file()) {
        return false;
    }
    let Ok(dot_git) = dot_git.canonicalize() else {
        return false;
    };
    let admin_dirs = std::fs::read_dir(common.join("worktrees"));
    admin_dirs.into_iter().flatten().flatten().any(|admin| {
        paths::read_capped_nofollow(&admin.path().join("gitdir"), MAX_STATE_BYTES)
            .and_then(|link| admin.path().join(link.trim()).canonicalize().ok())
            .is_some_and(|link| link == dot_git)
    })
}

/// Where the opt-in is read, and what is checked.
struct Roots {
    /// The session's own project. Only its `HEAD` can switch the check on, so a
    /// branch checked out in another worktree cannot switch it on for itself.
    project: PathBuf,
    checked: PathBuf,
}

/// The project, and the worktree to check: the linked one `cwd` is in when the project is that
/// repo's primary checkout (a worktree entered mid-session, which leaves
/// `CLAUDE_PROJECT_DIR` where it was), else the project's. A project that is
/// itself a linked worktree is always the one checked. `Ok(None)` when the
/// project is no repo.
fn worktree_roots(project: Option<PathBuf>, cwd: Option<&str>) -> Result<Option<Roots>, String> {
    let project = project
        .filter(|dir| dir.is_absolute())
        .ok_or("CLAUDE_PROJECT_DIR is not an absolute path; the check did not run")?;
    let resolve = |root: PathBuf| {
        root.canonicalize()
            .map_err(|e| format!("cannot resolve the worktree {}: {e}", shown(&root)))
    };
    let Some(root) = paths::find_git_root(&project.to_string_lossy()) else {
        return Ok(None);
    };
    let root = resolve(root)?;
    let Some(entered) = cwd.and_then(paths::find_git_root) else {
        return Ok(Some(Roots {
            project: root.clone(),
            checked: root,
        }));
    };
    let entered = resolve(entered)?;
    let primary = std::fs::symlink_metadata(root.join(".git")).is_ok_and(|meta| meta.is_dir());
    let follow = primary
        && entered != root
        && common_dir(&root).is_some_and(|common| is_linked_worktree_of(&entered, &common));
    let checked = if follow { entered } else { root.clone() };
    Ok(Some(Roots {
        project: root,
        checked,
    }))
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

/// Whether `HEAD` names a branch that has no commit yet.
fn is_unborn(root: &str) -> bool {
    matches!(
        git_output_detailed(root, &["symbolic-ref", "-q", "HEAD"]),
        GitOutput::Ok(_)
    ) && matches!(
        git_output_detailed(root, &["rev-parse", "--verify", "-q", "HEAD"]),
        GitOutput::Failed
    )
}

/// The blob ids `HEAD` holds for the settings file and for the script, each only
/// when it is a regular file there. A repo with no commit holds neither.
fn committed_files(root: &str) -> Result<(Option<String>, Option<String>), String> {
    let listed = match git_output_detailed(root, &["ls-tree", "HEAD", "--", SETTINGS, SCRIPT]) {
        GitOutput::Ok(out) => out,
        GitOutput::Failed if is_unborn(root) => String::new(),
        _ => return Err("git could not list the committed files; the check did not run".into()),
    };
    // Each line: mode, type and id, separated by spaces, then a tab and the path.
    let blob = |path: &str| {
        listed.lines().find_map(|line| {
            let (entry, name) = line.split_once('\t')?;
            let mut fields = entry.split(' ');
            let regular = fields.next()?.starts_with("100") && fields.next()? == "blob";
            (regular && name == path).then(|| fields.next().map(str::to_string))?
        })
    };
    Ok((blob(SETTINGS), blob(SCRIPT)))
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
    let head = git_line(root, &["rev-parse", "--verify", "HEAD"]);
    let branch = git_line(root, &["symbolic-ref", "--short", "-q", "HEAD"]);
    let slug =
        git_line(root, &["remote", "get-url", "origin"]).and_then(|url| shell::repo_from_url(&url));
    // Last: on a large tree it can use up the time these reads share.
    let status = git_output_detailed(root, &["status", "--porcelain", "--untracked-files=normal"]);
    RepoFacts {
        head,
        branch,
        slug,
        clean: matches!(status, GitOutput::Ok(out) if out.is_empty()),
    }
}

/// One session's memory of its checks in one worktree.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    /// Failures in a row.
    failures: u32,
    /// The commit the last check passed on, or was given up on, when it ran on a
    /// clean tree. A run with uncommitted changes says nothing about the commit
    /// under them.
    settled_head: Option<String>,
}

fn shown(path: &Path) -> String {
    sanitize_field(&path.to_string_lossy(), MAX_PATH_DISPLAY)
}

/// A file that cannot be read is removed, so the next stop starts afresh.
fn read_state(path: &Path) -> Result<State, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
        Err(e) => return Err(format!("cannot read its state file {}: {e}", shown(path))),
        Ok(_) => {}
    }
    paths::read_capped_nofollow(path, MAX_STATE_BYTES)
        .and_then(|text| serde_json::from_str(&text).ok())
        .ok_or_else(|| {
            let fate = match std::fs::remove_file(path) {
                Ok(()) => "removed it".to_string(),
                Err(e) => format!("could not remove it: {e}"),
            };
            format!("cannot read its state file {}; {fate}", shown(path))
        })
}

fn write_state(path: &Path, state: &State) -> Result<(), String> {
    serde_json::to_string(state)
        .map_err(io::Error::from)
        .and_then(|text| markers::write_private_marker(path, &text))
        .map_err(|e| format!("cannot write its state file {}: {e}", shown(path)))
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

/// While one is held, SIGTERM, SIGINT and SIGHUP kill the check's process group
/// before they end this process. The check has its own group, so a signal sent to
/// the hook does not reach it, and its deadline would die with the hook.
#[cfg(unix)]
mod signals {
    use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

    const CAUGHT: [libc::c_int; 3] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP];
    /// The group to kill; 0 while the check is being started.
    static GROUP: AtomicI32 = AtomicI32::new(0);
    /// A signal that arrived while [`GROUP`] was 0.
    static PENDING: AtomicI32 = AtomicI32::new(0);

    /// Kill the group and end the process, with the shell's code for a signal.
    fn end(group: i32, signal: libc::c_int) -> ! {
        let gap = libc::timespec {
            tv_sec: 0,
            tv_nsec: super::KILL_GAP.subsec_nanos().into(),
        };
        // SAFETY: kill(2), nanosleep(2) and _exit(2) are async-signal-safe.
        // `gap` outlives the calls that read it, and the remaining time is not
        // asked for.
        unsafe {
            for _ in 0..super::KILL_ROUNDS {
                libc::kill(-group, libc::SIGKILL);
                libc::nanosleep(&raw const gap, std::ptr::null_mut());
            }
            libc::_exit(128 + signal)
        }
    }

    /// Async-signal-safe: two atomics and [`end`]. It stores before it
    /// loads, and [`Guard::watch`] does too, so one of them sees the other.
    extern "C" fn on_signal(signal: libc::c_int) {
        PENDING.store(signal, SeqCst);
        let group = GROUP.load(SeqCst);
        if group > 1 {
            end(group, signal);
        }
    }

    pub struct Guard([libc::sighandler_t; 3]);

    impl Guard {
        pub fn install() -> Self {
            GROUP.store(0, SeqCst);
            PENDING.store(0, SeqCst);
            let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            Self(CAUGHT.map(|signal| {
                // SAFETY: `on_signal` has the signature signal(2) expects and is
                // async-signal-safe.
                let before = unsafe { libc::signal(signal, handler) };
                if before == libc::SIG_IGN {
                    // A caller that had it ignored (nohup) still does.
                    // SAFETY: SIG_IGN is a valid disposition.
                    unsafe { libc::signal(signal, libc::SIG_IGN) };
                }
                before
            }))
        }

        /// The check is running as the leader of `group`.
        pub fn watch(&self, group: u32) {
            let group = i32::try_from(group).unwrap_or(0);
            GROUP.store(group, SeqCst);
            let pending = PENDING.load(SeqCst);
            if pending != 0 && group > 1 {
                end(group, pending);
            }
        }

        /// Put back what the signals did before.
        pub fn release(self) {}
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            for (signal, before) in CAUGHT.into_iter().zip(self.0) {
                if before != libc::SIG_ERR {
                    // SAFETY: `before` is the disposition signal(2) returned.
                    unsafe { libc::signal(signal, before) };
                }
            }
            GROUP.store(0, SeqCst);
        }
    }
}

/// Off unix the check has no group to kill.
#[cfg(not(unix))]
mod signals {
    pub struct Guard;

    impl Guard {
        pub fn install() -> Self {
            Self
        }

        pub fn watch(&self, _group: u32) {}

        pub fn release(self) {}
    }
}

/// Whether `child` has exited, without reaping it: until it is reaped its id
/// cannot be reused, so its process group can still be signalled safely.
#[cfg(unix)]
fn has_exited(child: &mut Child) -> io::Result<bool> {
    // SAFETY: siginfo_t is plain data, for which all zeroes is a valid value.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: `info` is a live siginfo_t that waitid(2) may write to.
    let rc = unsafe { libc::waitid(libc::P_PID, child.id(), &raw mut info, flags) };
    if rc == 0 {
        // Left zero when the child is still running.
        return Ok(info.si_signo != 0);
    }
    match io::Error::last_os_error() {
        e if e.kind() == io::ErrorKind::Interrupted => Ok(false),
        e => Err(e),
    }
}

#[cfg(not(unix))]
fn has_exited(child: &mut Child) -> io::Result<bool> {
    child.try_wait().map(|status| status.is_some())
}

/// Kill whatever is left of the check's group. Call before `child` is reaped.
#[cfg(unix)]
fn end_group(child: &Child) {
    for _ in 0..KILL_ROUNDS {
        kill_process_group(child);
        std::thread::sleep(KILL_GAP);
    }
}

#[cfg(not(unix))]
fn end_group(_child: &Child) {}

/// Run the check in its own process group with one pipe for both streams, and
/// return how it ended and the end of what it printed.
///
/// A thread drains the pipe for as long as anything writes to it, so a chatty
/// check cannot fill it and stall. The script's exit decides, and whatever is
/// left of its group is then killed, whether or not it holds the pipe.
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
    let signals = signals::Guard::install();
    let mut child = cmd.spawn()?;
    signals.watch(child.id());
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

    let exited = loop {
        match has_exited(&mut child) {
            Ok(false) => {}
            settled => break settled,
        }
        let left = limit.saturating_sub(started.elapsed());
        if left.is_zero() {
            break Ok(false);
        }
        std::thread::sleep(POLL.min(left));
    };
    // After a normal exit, a filter such as `tee` may still be passing on the
    // last lines, so the group gets a moment before it is killed.
    let closed = matches!(exited, Ok(true)) && closed_rx.recv_timeout(DRAIN).is_ok();
    end_group(&child);
    let _ = child.kill();
    // Before the reap, after which the group's id can belong to another process.
    signals.release();
    let status = child.wait()?;
    let ended = if exited? {
        Ended::Exited(status)
    } else {
        Ended::TimedOut
    };
    if !closed {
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

/// The lines under a sentence that introduces them.
fn quoted(lines: &[String]) -> String {
    if lines.is_empty() {
        return "It printed nothing.".to_string();
    }
    format!("Its last {} lines:\n{}", lines.len(), lines.join("\n"))
}

/// One check the worker was let stop without passing.
struct Record<'a> {
    outcome: &'static str,
    /// The outcome in words, for a reader.
    what: &'a str,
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
            "stop-check: {} {} on {} branch {} (session {}). The worker was let stop. {}",
            self.check,
            self.what,
            self.repo(),
            self.branch(),
            self.session_id,
            quoted(&self.lines)
        )
    }
}

/// Where given-up and skipped checks are recorded.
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
        let project = std::env::var_os("CLAUDE_PROJECT_DIR").map(PathBuf::from);
        let Some(Roots {
            project,
            checked: root,
        }) = worktree_roots(project, input.cwd.as_deref())?
        else {
            return Ok(CheckResult::allow());
        };
        let project_root = shell::strip_verbatim_prefix(&project.to_string_lossy());

        let (settings, script) = committed_files(&project_root)?;
        let Some(settings) = settings else {
            return Ok(CheckResult::allow());
        };
        let GitOutput::Ok(settings) =
            git_output_detailed(&project_root, &["cat-file", "blob", &settings])
        else {
            return Err(format!("git could not read the committed {SETTINGS}"));
        };
        let Some(mode) = parse_opt_in(&settings)? else {
            return Ok(CheckResult::allow());
        };
        let git_root = shell::strip_verbatim_prefix(&root.to_string_lossy());
        let script = if root == project {
            script
        } else {
            committed_files(&git_root)?.1
        };
        match (script, plain_file_in(&root, SCRIPT)?) {
            (Some(_), true) => {}
            (None, false) => return Ok(CheckResult::allow()),
            (None, true) => {
                return Err(format!("{SCRIPT} is not committed; the check did not run"));
            }
            (Some(_), false) => {
                return Err(format!(
                    "{SCRIPT} is committed but missing from the working tree; the check did not run"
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
        if facts.clean && facts.head.is_some() && facts.head == state.settled_head {
            return Ok(CheckResult::allow());
        }

        if input.has_background_task() {
            let path = record_path().ok_or("no home directory to record a skipped check in")?;
            let record = Record {
                outcome: "skipped",
                what: "was skipped",
                check: mode.label(),
                failures: state.failures,
                session_id,
                root: &root,
                facts: &facts,
                lines: vec!["a background task was still running".to_string()],
            };
            append_record(&path, &record.to_json()).map_err(|e| {
                format!(
                    "a skipped check could not be recorded in {}: {e}",
                    shown(&path)
                )
            })?;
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
        let settled_head = facts.head.clone().filter(|_| facts.clean);
        let (outcome, failures, what) = match ended {
            Ended::Exited(status) if status.success() => {
                write_state(
                    &state_path,
                    &State {
                        failures: 0,
                        settled_head,
                    },
                )?;
                return Ok(CheckResult::allow());
            }
            Ended::Exited(status) if status.code() == Some(CHECK_UNAVAILABLE) => {
                let what = format!(
                    "says a tool it needs is missing here ({status}), so its result is unknown"
                );
                ("unavailable", earlier, what)
            }
            Ended::Exited(status) => {
                let failures = earlier.saturating_add(1);
                if failures < MAX_FAILURES {
                    write_state(
                        &state_path,
                        &State {
                            failures,
                            settled_head: None,
                        },
                    )?;
                    let lines = last_lines(&(self.redact)(&output));
                    return Ok(CheckResult::block(format!(
                        "stop-check: {} failed ({status}) in {}, attempt {failures} of \
                         {MAX_FAILURES}. Fix it, then finish again; {} runs it by hand. {}",
                        mode.label(),
                        shown(&root),
                        mode.label(),
                        quoted(&lines)
                    )));
                }
                let what = format!("failed {failures} times in a row and is still red");
                ("failed", failures, what)
            }
            Ended::TimedOut => {
                let what = format!("did not finish in {limit:?}, so its result is unknown");
                ("timed out", earlier, what)
            }
        };

        let remembered = write_state(
            &state_path,
            &State {
                failures: 0,
                settled_head,
            },
        );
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
            what: &what,
            check: mode.label(),
            failures,
            session_id,
            root: &root,
            facts: &facts,
            lines,
        });
        let mut message = format!(
            "stop-check: {} in {} {what}. This worker was let stop. {notes}.",
            mode.label(),
            shown(&root)
        );
        if let Err(why) = remembered {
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
