//! Registry I/O: the `.claude/sessions/` directory, record lifecycle, and
//! peer discovery with mtime-based liveness.
//!
//! Liveness is the file's mtime, not its contents — a session that crashes or
//! is closed without ceremony simply stops heartbeating and goes stale. The
//! heartbeat rides `session persist-plan-approval` on every `PostToolUse`,
//! throttled to one write per `heartbeat::beat_interval_secs` (#902). Stale
//! files are swept on each beat and, as a baseline, on `session start`.

use crate::identity::{self, SessionRecord};
use cadence_hooks_core::gitstate::GitState;
use cadence_hooks_core::shell::git_command;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Default staleness threshold in minutes.
///
/// Liveness is mtime-only and the heartbeat fires only on tool calls, so a
/// session idle at the prompt emits no signal. 30 min keeps such a session out
/// of the sweep's reach far more reliably than the original 10.
pub const DEFAULT_STALE_MINUTES: u64 = 30;

/// The DEFAULT staleness window in seconds, ignoring any per-session override.
///
/// The shared cross-checkout registry is swept on this, never on
/// [`stale_minutes`]: an override is a statement about one repo's own lanes,
/// and applying it to a directory holding other checkouts' records lets a
/// session with a short threshold reap a peer that is alive but merely quiet.
pub fn default_stale_secs() -> u64 {
    DEFAULT_STALE_MINUTES * 60
}

/// Staleness threshold from `CADENCE_SESSION_STALE_MINUTES`, default 30.
/// Zero or unparsable values fall back to the default.
pub fn stale_minutes() -> u64 {
    std::env::var("CADENCE_SESSION_STALE_MINUTES")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&m| m > 0)
        .unwrap_or(DEFAULT_STALE_MINUTES)
}

/// Resolve the registry directory for a working directory:
/// `<repo-root>/.claude/sessions`. Returns `None` when `cwd` is not inside a
/// git repository — the registry is per-checkout by design.
pub fn sessions_dir(cwd: &str) -> Option<PathBuf> {
    Some(repo_root(cwd)?.join(".claude").join("sessions"))
}

/// The repo root for a working directory, when inside a git repository.
///
/// Read in process from [`GitState`] (canonical, as `git rev-parse
/// --show-toplevel` prints it, so the registry key is the same for a symlinked
/// cwd). Where `GitState` cannot place `cwd` the answer comes from git itself,
/// as it always did, so an unusual layout still resolves.
///
/// The string must be byte-for-byte what git prints, because every per-checkout
/// key (the registry dir, backstop files, the plan destination) is built on it
/// and a binary upgrade must keep finding what the previous one wrote. On
/// Windows `canonicalize` gives `\\?\C:\Users\…` while git gives
/// `C:/Users/…`, so the in-process root goes through [`root_as_git_prints`];
/// any shape that function does not map exactly also falls back to git.
pub fn repo_root(cwd: &str) -> Option<PathBuf> {
    let git_root = || git_command(cwd, &["rev-parse", "--show-toplevel"]).map(PathBuf::from);
    let Some(state) = GitState::resolve(Path::new(cwd)) else {
        if proven_outside_git_repo(Path::new(cwd)) {
            return None;
        }
        return git_root();
    };
    if !cfg!(windows) {
        return Some(state.repo_root);
    }
    match state.repo_root.to_str().and_then(root_as_git_prints) {
        Some(root) => Some(PathBuf::from(root)),
        None => git_root(),
    }
}

/// A canonical Windows path as `git rev-parse --show-toplevel` prints it:
/// the `\\?\` verbatim prefix dropped and every `\` turned into `/`, so
/// `\\?\C:\Users\a\repo` becomes `C:/Users/a/repo`. Only a drive-letter
/// path is mapped (with or without the prefix); a UNC share, a volume GUID or
/// anything else returns `None`, and the caller asks git instead of guessing
/// at its spelling. Pure, so the mapping is tested on every OS.
fn root_as_git_prints(path: &str) -> Option<String> {
    let rest = path.strip_prefix(r"\\?\").unwrap_or(path);
    let bytes = rest.as_bytes();
    let drive_form = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    drive_form.then(|| rest.replace('\\', "/"))
}

/// The checked-out branch for a working directory: `None` for a detached HEAD
/// or outside a repository, like `git branch --show-current`. Same in-process
/// read and git fallback as [`repo_root`].
pub fn current_branch(cwd: &str) -> Option<String> {
    match GitState::resolve(Path::new(cwd)) {
        Some(state) => state.branch,
        None if proven_outside_git_repo(Path::new(cwd)) => None,
        None => git_command(cwd, &["branch", "--show-current"]),
    }
}

/// True when git itself could not place `path` in a repository either, so
/// asking it would only spend a process: no `GIT_DIR` or `GIT_WORK_TREE`
/// redirects discovery, `path` is an existing directory, and neither it nor
/// any ancestor holds a `.git` entry. Most tool calls outside a checkout
/// (a home directory, a scratch dir) land here, and before this each one
/// paid a `git rev-parse` that could only fail.
///
/// Anything less certain returns `false` and the caller asks git as before:
/// a redirect variable, a path that does not resolve, or a `.git` entry that
/// [`GitState`] could not read.
fn proven_outside_git_repo(path: &Path) -> bool {
    if std::env::var_os("GIT_DIR").is_some() || std::env::var_os("GIT_WORK_TREE").is_some() {
        return false;
    }
    let Ok(canonical) = fs::canonicalize(path) else {
        return false;
    };
    canonical.is_dir()
        && cadence_hooks_core::paths::find_git_root(&canonical.to_string_lossy()).is_none()
}

/// The repo root a per-checkout registry directory belongs to — the inverse of
/// [`sessions_dir`], which builds `<repo>/.claude/sessions`.
///
/// Pure, and deliberately not a second `git rev-parse`: the caller that has the
/// registry directory already paid for that resolution, and re-deriving it from
/// a cwd could disagree with the directory actually being written (a worktree,
/// a session started elsewhere). Returns `None` unless the shape matches
/// exactly, so a caller cannot mistake an arbitrary directory for a repo root.
pub fn repo_root_of_registry(dir: &Path) -> Option<PathBuf> {
    if dir.file_name()? != "sessions" {
        return None;
    }
    let claude = dir.parent()?;
    if claude.file_name()? != ".claude" {
        return None;
    }
    claude
        .parent()
        // Emptiness, NOT `is_absolute()`. The intent is only to reject the
        // empty root a relative `".claude/sessions"` produces — and
        // `is_absolute()` is platform-dependent, so it also rejects `/repo` on
        // Windows, which needs a drive or UNC prefix. That broke nothing in
        // production (Windows paths arrive as `C:/...`) and everything in a
        // suite whose fixtures are Unix-style strings.
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
}

/// The CROSS-CHECKOUT registry: `<config>/cadence/live-sessions`.
///
/// [`sessions_dir`] is per-checkout by design, which is right for the questions
/// it was built to answer — peer disclosure and lane warnings are about the repo
/// you are standing in. It is wrong for anything reasoning about a resource
/// SHARED across checkouts, and the plugin cache is exactly that: one global
/// tree that every session on the machine reads, whatever repo it sits in. A
/// prune gated only on the local registry is under-protective by construction
/// (cameronsjo/cadence-hooks#634).
///
/// This is a MIRROR, not a second format. The same [`write_record`],
/// [`touch_own`], [`remove_own`], and [`sweep_stale`] operate on it, so mtime
/// stays the heartbeat and staleness stays one rule — there is no second
/// mechanism to drift. Record filenames carry the session id, which is unique
/// across repos, so two checkouts cannot collide here.
///
/// Mirroring is strictly BEST-EFFORT at every call site: if this directory
/// cannot be resolved or written, behaviour is exactly what it was before the
/// mirror existed. A guard's own bookkeeping must never break a session start
/// (ADR-0001).
pub fn global_sessions_dir() -> PathBuf {
    cadence_hooks_core::paths::claude_config_dir()
        .join("cadence")
        .join("live-sessions")
}

/// A peer session discovered in the registry.
#[derive(Debug)]
pub struct Peer {
    pub record: SessionRecord,
    /// Seconds since the peer's file was last touched (heartbeat age).
    pub idle_secs: u64,
    /// Seconds since the peer registered.
    pub age_secs: u64,
    /// True when `idle_secs` exceeds the staleness threshold.
    pub stale: bool,
}

/// Seconds since a file's mtime. `None` when metadata is unreadable **or when
/// the mtime is in the FUTURE** (`duration_since` errors), which a backward
/// clock correction, a restored backup, or a stray `touch -d` all produce.
///
/// Callers must read `None` as "assume stale", never as "assume fresh". A
/// future mtime read as age 0 is never stale and never swept: the record
/// blocks liveness-gated operations forever, naming a session that may not
/// exist, with no self-healing path. Treating it as stale is self-healing in
/// both directions — a poison record ages out, and a genuinely live session
/// simply rewrites its record on the next heartbeat.
fn mtime_age_secs(path: &Path) -> Option<u64> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    SystemTime::now()
        .duration_since(modified)
        .ok()
        .map(|d| d.as_secs())
}

/// Read all registry entries except `own_session_id`, classifying liveness.
///
/// Unparsable files are skipped (fail open) — a corrupt record must never
/// break peer discovery for everyone else.
pub fn read_peers(dir: &Path, own_session_id: &str, stale_secs: u64) -> Vec<Peer> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let now = identity::now_epoch();
    let mut peers = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        // Fail open for discovery: a corrupt record must not break peer
        // discovery for everyone else. `unreadable_records` is the fail-CLOSED
        // companion the `doctor --prune` gate consults, so the two together
        // never let such a file simply vanish.
        let Ok(record) = serde_json::from_str::<SessionRecord>(&text) else {
            continue;
        };
        // `!own.is_empty()` FIRST. Callers that want every entry listed pass
        // `""` (the CLI, and `doctor --prune`'s gate), and a record carrying no
        // `session_id` deserializes to `""` under the container-level
        // `#[serde(default)]` — so a bare `{"branch":"main"}` planted in the
        // shared registry would match `""` and be skipped as "self" by the one
        // caller whose whole job is to see everything. That is the prune gate
        // proceeding against a directory it was just told to distrust
        // (security review, cadence-hooks#899).
        if !own_session_id.is_empty() && record.session_id == own_session_id {
            continue;
        }
        // Unreadable or future mtime => maximally stale, per `mtime_age_secs`.
        // The previous `unwrap_or(0)` made such a record permanently live and
        // permanently unswept.
        let idle_secs = mtime_age_secs(&path).unwrap_or(u64::MAX);
        let age_secs = now.saturating_sub(record.started_epoch);
        peers.push(Peer {
            stale: idle_secs > stale_secs,
            record,
            idle_secs,
            age_secs,
        });
    }
    // Most recently active first — the liveliest peer is the most relevant.
    peers.sort_by_key(|p| p.idle_secs);
    peers
}

/// The base names of `.json` files in `dir` that do NOT parse as a
/// [`SessionRecord`], sanitized for display.
///
/// [`read_peers`] fails open on such a file, which is right for disclosure and
/// wrong for a liveness GATE: an unreadable record may be a live session, and a
/// gate that cannot see it proceeds with a destructive operation. `doctor
/// --prune` counts these alongside its live peers so an unreadable record
/// blocks rather than disappears, and NAMES them — `1 unreadable session
/// record` with no path leaves the operator only the blunt
/// `CADENCE_DOCTOR_PRUNE_FORCE=1`, which disables the gate for real live peers
/// too.
///
/// Each name is emitted to `registry-parse-skips.jsonl`. The telemetry lives
/// HERE rather than in [`read_peers`] deliberately: `read_peers` runs on every
/// wired Edit/Write and every heartbeat, so one persistently-fresh garbage file
/// would make every tool call in every session on the machine append a row to
/// an unrotated log. This function runs on the `doctor` path, which is bounded
/// and is exactly when the condition matters.
///
/// A missing or unreadable directory yields nothing — there is nothing there to
/// be wrong about, and the caller already handles "no registry" as "no
/// sessions".
pub fn unreadable_records(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .filter(|p| {
            fs::read_to_string(p)
                .ok()
                .and_then(|t| serde_json::from_str::<SessionRecord>(&t).ok())
                .is_none()
        })
        .map(|p| {
            let name = p
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            cadence_hooks_metrics::log_registry_parse_skip(&name);
            identity::sanitize_field(&name, identity::MAX_FIELD_DISPLAY)
        })
        .collect()
}

/// Live (non-stale) peers only.
pub fn live_peers(dir: &Path, own_session_id: &str, stale_secs: u64) -> Vec<Peer> {
    read_peers(dir, own_session_id, stale_secs)
        .into_iter()
        .filter(|p| !p.stale)
        .collect()
}

/// True when the registry file at `path` is the record for `session_id` — it
/// parses and its stored `session_id` matches exactly. Fail-open false on a read
/// or parse error: a file we cannot verify is not "ours".
///
/// The 8-char short id in the filename is ambiguous — distinct sessions whose
/// ids share a prefix (notably manual `--session-id` values) land on the same
/// `.<short-id>.json` suffix (#90). The filename is only a cheap pre-filter;
/// this exact-id check is the authority on ownership.
fn matches_own(path: &Path, session_id: &str) -> bool {
    fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str::<SessionRecord>(&t).ok())
        .is_some_and(|r| r.session_id == session_id)
}

/// Cheap filename PRE-FILTER for a session's own registry file — never the
/// authority: the canonical `<session-id>.json`.
///
/// Every caller conjoins this with [`matches_own`], which compares the FULL
/// `session_id` stored in the record — a filename is a hint, a record's
/// `session_id` is the claim. (The `<= 0.97.0` `<name>.<short-id>.json` form
/// is no longer recognised; cadence-hooks#899.)
fn is_own_candidate(file_name: &str, session_id: &str) -> bool {
    file_name == identity::filename(session_id)
}

/// Find a session's own registry file: [`is_own_candidate`] narrows the
/// candidates by name, then [`matches_own`] verifies the full `session_id`, so
/// a record planted under this session's filename but claiming another id is
/// never mistaken for it (#90). More than one verified candidate cannot occur
/// (the filename is unique in a directory); an unmatched file resolves to
/// `None`.
pub fn find_own(dir: &Path, session_id: &str) -> Option<PathBuf> {
    let path = dir.join(identity::filename(session_id));
    matches_own(&path, session_id).then_some(path)
}

/// Deregister a session: remove its own registry file so it stops appearing as
/// a live peer the moment it ends, instead of lingering until the next `session
/// start` sweeps it by age (#97). Resolves the file the same content-verified
/// way [`find_own`] does, so only the record whose stored `session_id` matches
/// exactly is removed — never a peer's lane (#90). A clean no-op (`Ok`) when the
/// session has no registered file: a SessionEnd that fires before `session
/// start` ever ran has nothing to remove.
///
/// Assumes `session_id` was validated by the caller (`End::run` filters through
/// [`identity::is_safe_session_id`]); the record's content check (`matches_own`)
/// is the second guard against deleting a file that is not this session's.
pub fn remove_own(dir: &Path, session_id: &str) -> std::io::Result<()> {
    match find_own(dir, session_id) {
        Some(path) => fs::remove_file(path),
        None => Ok(()),
    }
}

/// Write `contents` to `path` atomically: stage to a uniquely-named temp file
/// in the SAME directory, then `rename` it over `path`. A concurrent reader
/// sees either the old complete file or the new complete file — never a
/// truncated or half-written document.
///
/// Plain `fs::write` does `open(O_TRUNC)` then `write_all`, exposing a window
/// where a peer's `read_peers` lands on a 0-byte/partial file, fails to parse,
/// and silently skips the session (#79). The one-shot SessionStart disclosure
/// then misses a live peer for the whole session.
///
/// The temp name carries the target filename AND the writer's PID: separate
/// hook invocations are separate processes (distinct PIDs), and within one
/// process distinct records have distinct filenames — so two concurrent writers
/// never collide on the same temp path. `rename` is atomic only within one
/// filesystem, so the temp MUST share `path`'s parent directory.
fn atomic_write(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "record".to_string());
    let tmp = dir.join(format!(".{file_name}.{}.tmp", std::process::id()));
    // create_new (O_EXCL) refuses to follow or overwrite an existing path, so a
    // pre-planted symlink at the predictable temp name is rejected rather than
    // clobbered (the registry dir is user-owned in normal use, but defense in
    // depth is cheap here). A stale temp from a crashed same-PID process is the
    // only benign collision — remove it and retry once. `rename` then replaces
    // `path` itself (never follows a symlink at the target), so the whole write
    // is symlink-safe end to end.
    use std::io::Write;
    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            fs::remove_file(&tmp)?;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?
        }
        Err(e) => return Err(e),
    };
    if let Err(e) = file.write_all(contents) {
        // A failed write (e.g. disk full) must not leave an orphan .tmp —
        // sweep_stale only reaps .json files, so it would accumulate.
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        // Don't leak a staging file when the rename fails (e.g. read-only fs).
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Write (or overwrite) a record's file in the registry. Creates the
/// directory if needed. Writing refreshes mtime — this *is* the heartbeat.
///
/// **Refuses an unsafe `session_id`.** The filename is now the raw id, so
/// [`identity::is_safe_session_id`] is what keeps the write inside `dir`;
/// guarding it here rather than in each caller means a future call site cannot
/// forget. `InvalidInput` rather than a silent no-op: a caller that cannot
/// register wants to know, and every current caller already discards the
/// result on the mirror path.
///
pub fn write_record(dir: &Path, record: &SessionRecord) -> std::io::Result<()> {
    if !identity::is_safe_session_id(&record.session_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to write a registry record: session_id is not filename-safe \
             (expected ASCII alphanumerics, '-', or '_')",
        ));
    }
    fs::create_dir_all(dir)?;
    let canonical = identity::filename(&record.session_id);
    let path = dir.join(&canonical);
    let json = serde_json::to_string_pretty(record).unwrap_or_else(|_| "{}".to_string());
    atomic_write(&path, (json + "\n").as_bytes())
}

/// Read a session's own record, if registered.
pub fn read_own(dir: &Path, session_id: &str) -> Option<SessionRecord> {
    let path = find_own(dir, session_id)?;
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// Upsert a session's record: refresh mtime (the heartbeat), update the
/// observed `branch` when it changed, and create a minimal record if missing
/// (so a heartbeat firing before `session start` still registers the session).
///
/// `is_self_switch` is true only when the triggering command is THIS session's
/// own `git checkout`/`switch`. The drift baseline (`declared_branch`) moves
/// solely on a self-switch — a non-switch heartbeat refreshes the last-observed
/// `branch` (which may be a peer's HEAD move) but leaves the baseline alone, so
/// the divergence stays detectable at `git commit`.
pub fn touch_own(
    dir: &Path,
    global_dir: Option<&Path>,
    session_id: &str,
    branch: Option<String>,
    is_self_switch: bool,
) -> std::io::Result<()> {
    let record = match read_own(dir, session_id) {
        Some(mut existing) => {
            if branch.is_some() && existing.branch != branch {
                existing.branch = branch.clone();
            }
            if is_self_switch && branch.is_some() {
                // This session deliberately switched — re-baseline the drift
                // reference to where it now intends to commit.
                existing.declared_branch = branch;
            }
            existing
        }
        None => SessionRecord {
            session_id: session_id.to_string(),
            branch: branch.clone(),
            declared_branch: branch,
            started: identity::utc_timestamp(),
            started_epoch: identity::now_epoch(),
            ..Default::default()
        },
    };
    // Stamp the repo the same way `run_start` does — `touch_own` can CREATE a
    // record (the `None` branch above), and a session whose first write came
    // from a heartbeat would otherwise carry no repo forever, which is the
    // unactionable-refusal case the field exists to prevent.
    let mut record = record;
    record.repo = repo_root_of_registry(dir)
        .map(|p| p.to_string_lossy().into_owned())
        .or(record.repo);

    // Local FIRST, then the mirror. The heartbeat is the mtime refresh, so a
    // slow mirror write — `CLAUDE_CONFIG_DIR` on a network mount is a supported
    // configuration — would delay the local refresh behind it, ageing the local
    // record past `stale_secs` while the session is working and letting peers
    // sweep its lane. Ordering the local write first bounds that to the mirror
    // alone; the returned Result is the local one, so a mirror failure cannot
    // change the caller's outcome either (ADR-0001).
    let local = write_record(dir, &record);
    if let Some(global) = global_dir {
        let _ = write_record(global, &record);
    }
    local
}

/// Delete registry files whose mtime is older than `stale_secs`, never the
/// caller's own file.
///
/// `own_session_id` is matched the same way [`find_own`] resolves it —
/// [`is_own_candidate`] narrows candidates by filename, then the full
/// `session_id` is verified ([`matches_own`]) — and excluded from the sweep even
/// when aged. A
/// peer that merely shares the 8-char prefix is NOT spared (#90). A quiet
/// session (read/think phase, or paused) still owns its lane; callers
/// (`session start` and the PostToolUse heartbeat) refresh their own mtime
/// first, so the exclusion is defense-in-depth against a self-sweep. Pass
/// `""` to sweep everything (CLI/tests with no own session).
///
/// `trigger` names the call site (`"heartbeat"` | `"start"`) and is threaded
/// through to [`cadence_hooks_metrics::log_sweep`] for every reaped file, so
/// cross-machine/cross-session liveness sweeps become observable (#259). Each
/// reaped file is best-effort re-parsed as a [`SessionRecord`] to recover its
/// `session_id` for the log row — this parse is ONLY for telemetry and never
/// gates or blocks the delete; an unparsable file still logs (with `None`) and
/// still gets reaped.
pub fn sweep_stale(dir: &Path, stale_secs: u64, own_session_id: &str, trigger: &str) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if !own_session_id.is_empty()
            && path
                .file_name()
                .is_some_and(|n| is_own_candidate(&n.to_string_lossy(), own_session_id))
            && matches_own(&path, own_session_id)
        {
            continue;
        }
        // `unwrap_or(u64::MAX)`, not `if let Some` — an unreadable or FUTURE
        // mtime must be reapable. Skipping it (the previous behaviour) is what
        // made a future-dated record permanently unswept, and `read_peers` now
        // reads the same state as maximally stale, so the two agree: such a
        // record neither counts as live nor survives a sweep.
        let age = mtime_age_secs(&path).unwrap_or(u64::MAX);
        if age > stale_secs {
            let record = fs::read_to_string(&path)
                .ok()
                .and_then(|t| serde_json::from_str::<SessionRecord>(&t).ok());
            cadence_hooks_metrics::log_sweep(
                trigger,
                record.as_ref().map(|r| r.session_id.as_str()),
                age,
            );
            let _ = fs::remove_file(&path);
        }
    }
}

/// Ensure `.claude/sessions/` is listed in the repo's `info/exclude` so registry
/// files never appear in `git status`.
///
/// `info/exclude` is per-repo git plumbing — never committed, never shared — so
/// this keeps the user's `.gitignore` untouched while preventing registry noise
/// in every other guard that inspects untracked files.
///
/// The exclude lives in the git **common directory**, which is *shared* by the
/// primary checkout and every linked worktree. Resolving it via
/// [`cadence_hooks_core::paths::resolve_git_common_dir`] means a session running
/// inside a linked worktree still writes the exclude to the primary `.git` (#130,
/// previously an early-return no-op that left worktree registries noisy). One
/// write covers all checkouts and is idempotent with the dedupe below.
///
/// **Symlink safety.** The resolved common dir's contents are attacker-influenced:
/// a crafted `.git` *file* can redirect resolution to any directory (bounded only
/// by the resolver's HEAD-exists gate, which `exists()` satisfies *through*
/// symlinks). Without care a planted `info/exclude` symlink would make us append
/// the exclusion line to a victim-writable file. Two layers defend the write:
/// (1) a pre-check refuses when `info` or `info/exclude` is a symlink (silent
/// no-op, fail-open per ADR-0001 — a *nonexistent* exclude is the normal case and
/// gets created); (2) the write goes through [`atomic_write`]'s O_EXCL-staged
/// rename, so even a symlink re-planted at the leaf between check and write is
/// replaced, never followed.
pub fn ensure_git_excluded(repo_root: &Path) {
    const EXCLUDE_LINE: &str = ".claude/sessions/";
    let Some(common) = cadence_hooks_core::paths::resolve_git_common_dir(repo_root) else {
        return;
    };
    let info_dir = common.join("info");
    let exclude_path = info_dir.join("exclude");

    // Refuse a symlinked info dir or exclude leaf — either would redirect the
    // write to an attacker-chosen file. Fail open (no-op), never block.
    if is_symlink(&info_dir) || is_symlink(&exclude_path) {
        return;
    }

    let existing = fs::read_to_string(&exclude_path).unwrap_or_default();
    if existing.lines().any(|l| l.trim() == EXCLUDE_LINE) {
        return;
    }
    let _ = fs::create_dir_all(&info_dir);
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(EXCLUDE_LINE);
    updated.push('\n');
    // O_EXCL-staged rename (never follows a symlink at the target), so a TOCTOU
    // re-plant of the leaf between the check above and here can't be written
    // through to a victim.
    let _ = atomic_write(&exclude_path, updated.as_bytes());
}

/// True when `path` exists and is a symlink (`symlink_metadata` does not follow).
fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Shared test support for `CADENCE_METRICS_DIR`, the process-global env var
/// [`cadence_hooks_metrics::log_sweep`] reads. `sweep_stale` now fires that
/// logger on every real reap (#259), so ANY test in this crate that ages a
/// file past its staleness threshold — not just the sweep-telemetry tests
/// below — touches this var and must serialize against every other one, or
/// race and either pollute the real `~/.claude/metrics` dir or write into a
/// sibling test's tempdir. `pub(crate)` so `heartbeat` and `start`'s test
/// modules (separate files) can reuse the same lock instance — a second,
/// unrelated `Mutex` would not actually serialize anything.
#[cfg(test)]
pub(crate) mod test_metrics_env {
    use std::sync::Mutex;

    pub(crate) static METRICS_ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Run `f` with `CADENCE_METRICS_DIR` pinned to `dir` for its duration.
    pub(crate) fn with_metrics_dir<T>(dir: &std::path::Path, f: impl FnOnce() -> T) -> T {
        let _guard = METRICS_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // SAFETY: serialized against every other env-mutating test via
        // METRICS_ENV_LOCK.
        unsafe {
            std::env::set_var("CADENCE_METRICS_DIR", dir);
        }
        let result = f();
        // SAFETY: serialized against every other env-mutating test via
        // METRICS_ENV_LOCK.
        unsafe {
            std::env::remove_var("CADENCE_METRICS_DIR");
        }
        result
    }

    /// Run `f` with each `(name, value)` pinned (`None` = unset), restoring the
    /// caller's values afterward. Takes [`METRICS_ENV_LOCK`], the crate's one
    /// env lock, so these writes serialize against every `with_metrics_dir`
    /// caller instead of racing them through a second mutex (#446).
    pub(crate) fn with_env_vars<T>(vars: &[(&str, Option<&str>)], f: impl FnOnce() -> T) -> T {
        let _guard = METRICS_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let saved: Vec<(String, Option<std::ffi::OsString>)> = vars
            .iter()
            .map(|(k, _)| (k.to_string(), std::env::var_os(k)))
            .collect();
        // SAFETY: serialized against every other env-mutating test via
        // METRICS_ENV_LOCK, held until the restore below.
        unsafe {
            for (k, v) in vars {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        // SAFETY: as above; still under METRICS_ENV_LOCK.
        unsafe {
            for (k, v) in saved {
                match v {
                    Some(v) => std::env::set_var(&k, v),
                    None => std::env::remove_var(&k),
                }
            }
        }
        result.unwrap_or_else(|p| std::panic::resume_unwind(p))
    }

    /// Convenience for a test that doesn't inspect `sweeps.jsonl` itself but
    /// still reaps a real file (and so fires `log_sweep`) — a throwaway
    /// tempdir keeps the write off the real metrics dir and off the lock
    /// window without the caller needing to build its own `TempDir`.
    pub(crate) fn with_scratch_metrics_dir<T>(f: impl FnOnce() -> T) -> T {
        let tmp = tempfile::TempDir::new().unwrap();
        with_metrics_dir(tmp.path(), f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// `_name` is ignored (the record has no name field since #899); the
    /// argument stays only to keep the many call sites readable.
    fn record(_name: &str, session_id: &str) -> SessionRecord {
        SessionRecord {
            session_id: session_id.into(),
            branch: Some("main".into()),
            // Mirror the production path (run_start / touch_own set branch and
            // declared_branch together), so a test that feeds this record to
            // run_drift gets a real baseline instead of a silent None→allow.
            declared_branch: Some("main".into()),
            started: "2026-06-02T00:00:00Z".into(),
            started_epoch: identity::now_epoch(),
            ..Default::default()
        }
    }

    // --- write / read round trip ---

    #[test]
    fn write_creates_directory_and_file() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join(".claude/sessions");
        write_record(&dir, &record("e4739a12", "e4739a12-full")).unwrap();
        assert!(dir.join("e4739a12-full.json").exists());
    }

    #[test]
    fn read_own_round_trips() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let rec = record("quiet-loom", "e4739a12-full");
        write_record(&dir, &rec).unwrap();
        let back = read_own(&dir, "e4739a12-full").unwrap();
        assert_eq!(back, rec);
    }

    #[test]
    fn find_own_picks_its_own_record_among_several() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("e4739a12", "e4739a12-full")).unwrap();
        write_record(&dir, &record("7b30411a", "7b30411a-full")).unwrap();
        let own = find_own(&dir, "e4739a12-full").unwrap();
        assert_eq!(
            own.file_name().unwrap().to_string_lossy(),
            "e4739a12-full.json"
        );
    }

    // --- full-id filenames; the legacy `<name>.<short-id>.json` arm is gone (cadence-hooks#899) ---

    /// Write a legacy `<name>.<short-id>.json` file by hand — the shape a
    /// <= 0.97.0 binary produced. Nothing recognises it as anyone's own any
    /// more; it is a fixture for the negative cases.
    fn write_legacy(dir: &Path, name: &str, rec: &SessionRecord) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(format!(
            "{name}.{}.json",
            identity::short_id(&rec.session_id)
        ));
        fs::write(&path, serde_json::to_string_pretty(rec).unwrap() + "\n").unwrap();
        path
    }

    #[test]
    fn find_own_resolves_the_canonical_full_id_filename() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("ignored", "e4739a12-full")).unwrap();
        let own = find_own(&dir, "e4739a12-full").expect("canonical file resolves");
        assert_eq!(
            own.file_name().unwrap().to_string_lossy(),
            "e4739a12-full.json"
        );
    }

    #[test]
    fn write_record_refuses_an_unsafe_session_id() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("sessions");
        let err = write_record(&dir, &record("evil", "../../evil"))
            .expect_err("an unsafe session id must be refused at the sink");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            !tmp.path().join("evil.json").exists() && !tmp.path().join("../../evil.json").exists(),
            "nothing lands outside the registry dir"
        );
        assert!(
            fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0) == 0,
            "and nothing lands inside it either"
        );
    }

    #[test]
    fn sweep_spares_the_callers_canonical_file_but_not_a_legacy_named_one() {
        // A sweep spares exactly ONE session, so each case gets its own dir.
        // (own file name, is spared) — the legacy `<name>.<short-id>.json` form
        // is no longer recognised as the caller's own (#899).
        for (legacy_named, spared) in [(false, true), (true, false)] {
            let tmp = TempDir::new().unwrap();
            let dir = tmp.path().to_path_buf();
            let rec = record("x", "own-session");
            let file = if legacy_named {
                write_legacy(&dir, "quiet-loom", &rec)
            } else {
                write_record(&dir, &rec).unwrap();
                dir.join("own-session.json")
            };
            std::thread::sleep(std::time::Duration::from_millis(1100));
            test_metrics_env::with_scratch_metrics_dir(|| {
                sweep_stale(&dir, 0, "own-session", "test");
            });
            assert_eq!(file.exists(), spared, "legacy_named={legacy_named}");
        }
    }

    #[test]
    fn find_own_none_when_unregistered() {
        let tmp = TempDir::new().unwrap();
        assert!(find_own(tmp.path(), "nobody").is_none());
    }

    #[test]
    fn find_own_disambiguates_colliding_short_ids() {
        // #90: two manual --session-id values that share the first 8 chars
        // ("session-") collide on the `.session-.json` filename suffix but are
        // distinct sessions. find_own must verify the FULL session_id and return
        // each session's own file — never whichever read_dir yields first.
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("session-", "session-1")).unwrap();
        write_record(&dir, &record("session-", "session-2")).unwrap();
        // A canonical filename is exact-id, so the two records above alone
        // would let `find_own` resolve on the FILENAME and the content check
        // would never be load-bearing — the property this test names could not
        // go red. This third file makes the two disagree: its name claims
        // session-1, its record says session-2.
        let liar = dir.join("session-1.decoy.json");
        fs::write(
            &liar,
            serde_json::to_string_pretty(&record("session-", "session-2")).unwrap() + "\n",
        )
        .unwrap();

        let p1 = find_own(&dir, "session-1").expect("session-1 resolves");
        assert_eq!(
            p1.file_name().unwrap().to_string_lossy(),
            "session-1.json",
            "find_own(session-1) returned the wrong file: {p1:?}"
        );
        let p2 = find_own(&dir, "session-2").expect("session-2 resolves");
        assert_eq!(
            p2.file_name().unwrap().to_string_lossy(),
            "session-2.json",
            "find_own(session-2) resolved by filename, not by content: {p2:?}"
        );
        assert!(
            liar.exists(),
            "fixture precondition: the decoy still exists"
        );
    }

    /// The canonical-vs-canonical arm of #90. Both files carry exact-id names,
    /// so only the content check can tell them apart — plant a record whose
    /// filename claims one id and whose body claims another, and `find_own`
    /// must believe the body.
    #[test]
    fn find_own_believes_the_record_over_a_lying_canonical_filename() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("session-1.json"),
            serde_json::to_string_pretty(&record("session-", "session-2")).unwrap() + "\n",
        )
        .unwrap();
        assert!(
            find_own(&dir, "session-1").is_none(),
            "a filename claiming session-1 over a session-2 record resolves to nothing"
        );
        // And session-2 does not adopt it either: the prefilter requires a
        // plausible NAME as well as matching content, so a record is only ever
        // found under a filename that claims it. Both halves must agree.
        assert!(
            find_own(&dir, "session-2").is_none(),
            "content alone does not resolve a record under a foreign filename"
        );
    }

    #[test]
    fn find_own_ignores_legacy_named_and_mismatched_files() {
        // (file written, session asked for): a legacy `<name>.<short-id>.json`
        // is not found even for its own id, and a peer sharing the short id is
        // not resolved by suffix (#90, #899).
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_legacy(&dir, "beta-anvil", &record("beta-anvil", "session-2"));
        for id in ["session-1", "session-2"] {
            assert!(find_own(&dir, id).is_none(), "{id}");
        }
    }

    // --- atomic write (#79) ---

    #[test]
    fn atomic_write_round_trips() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("doc.json");
        atomic_write(&path, b"hello\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "hello\n");
    }

    #[test]
    fn write_record_leaves_no_temp_file() {
        // The rename staging file must not survive a successful write — only the
        // .json record remains, never a stray .tmp.
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("e4739a12", "e4739a12-full")).unwrap();
        let names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["e4739a12-full.json".to_string()]);
    }

    #[test]
    fn read_peers_skips_empty_file() {
        // A 0-byte .json is exactly what a torn (non-atomic) fs::write left
        // mid-flight. The reader must fail open and still surface the valid
        // peer — and the atomic writer guarantees new writers never create this.
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        fs::write(dir.join("torn.deadbeef.json"), "").unwrap();
        write_record(&dir, &record("forge-anvil", "peer-session")).unwrap();
        let peers = read_peers(&dir, "self", 600);
        assert_eq!(peers.len(), 1, "empty file skipped, valid peer found");
    }

    #[test]
    fn concurrent_writes_to_distinct_files_all_persist() {
        // 16 threads share one PID, so this fails under pid-only temp naming
        // (temp collision corrupts records) and passes once the temp name also
        // carries the target filename. Guards the uniqueness design.
        use std::sync::Arc;
        let tmp = TempDir::new().unwrap();
        let dir = Arc::new(tmp.path().to_path_buf());
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let dir = Arc::clone(&dir);
                std::thread::spawn(move || {
                    let sid = format!("session-{i:02}");
                    write_record(&dir, &record(&format!("peer-{i:02}"), &sid)).unwrap();
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(read_peers(&dir, "none", 600).len(), 16);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_does_not_clobber_preplanted_symlink_at_temp() {
        // A co-tenant pre-plants a symlink at the predictable temp path; the
        // O_EXCL create_new must reject/replace it without writing through to
        // the victim, and the record must still land.
        use std::os::unix::fs::symlink;
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        fs::create_dir_all(&dir).unwrap();
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, "precious\n").unwrap();

        let rec = record("quiet-loom", "e4739a12-full");
        let target_name = identity::filename(&rec.session_id);
        let temp_path = dir.join(format!(".{target_name}.{}.tmp", std::process::id()));
        symlink(&victim, &temp_path).unwrap();

        write_record(&dir, &rec).unwrap();
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "precious\n",
            "victim file must not be clobbered through the symlink"
        );
        assert!(
            read_own(&dir, "e4739a12-full").is_some(),
            "record still landed"
        );
    }

    // --- peer discovery ---

    #[test]
    fn read_peers_excludes_self() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("quiet-loom", "self-session")).unwrap();
        write_record(&dir, &record("forge-anvil", "peer-session")).unwrap();
        let peers = read_peers(&dir, "self-session", 600);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].record.session_id, "peer-session");
    }

    /// A record with no `session_id` key deserializes to `""` under the
    /// container-level serde default. `""` is exactly what a caller passes when
    /// it wants EVERY entry listed, so a self-match on it made such a record
    /// invisible to the one reader whose job is completeness — including
    /// `doctor --prune`'s liveness gate.
    #[test]
    fn read_peers_listing_everything_still_sees_a_record_with_no_session_id() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        fs::write(dir.join("planted.json"), r#"{"name":"x","branch":"main"}"#).unwrap();
        assert_eq!(
            read_peers(&dir, "", 600).len(),
            1,
            "an unidentifiable record is a peer, never silently 'self'"
        );
        // And a real session still excludes its own record.
        write_record(&dir, &record("x", "self-session")).unwrap();
        let mine = read_peers(&dir, "self-session", 600);
        assert_eq!(mine.len(), 1, "own record excluded, planted one still seen");
        assert!(mine[0].record.session_id.is_empty());
    }

    #[test]
    fn unreadable_records_names_only_the_unparsable_ones() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("x", "good-session")).unwrap();
        fs::write(dir.join("garbage.json"), "not json {{").unwrap();
        fs::write(dir.join("notes.txt"), "not a record").unwrap();
        test_metrics_env::with_scratch_metrics_dir(|| {
            assert_eq!(unreadable_records(&dir), vec!["garbage.json".to_string()]);
        });
    }

    #[test]
    fn read_peers_empty_when_no_directory() {
        let peers = read_peers(Path::new("/nonexistent/sessions"), "self", 600);
        assert!(peers.is_empty());
    }

    #[test]
    fn read_peers_skips_corrupt_files() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        fs::write(dir.join("corrupt.abcd1234.json"), "not json {{").unwrap();
        write_record(&dir, &record("forge-anvil", "peer-session")).unwrap();
        let peers = read_peers(&dir, "self", 600);
        assert_eq!(peers.len(), 1, "corrupt file skipped, valid peer found");
    }

    #[test]
    fn read_peers_skips_non_json_files() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        fs::write(dir.join("README.md"), "not a record").unwrap();
        let peers = read_peers(&dir, "self", 600);
        assert!(peers.is_empty());
    }

    /// The mirror write is the whole feature, and nothing asserted it — the
    /// three lifecycle writes were covered only by a live probe, so any
    /// refactor dropping one would leave CI fully green while the prune gate
    /// silently reverted to under-protective.
    #[test]
    fn touch_own_mirrors_into_the_global_registry() {
        let local = TempDir::new().unwrap();
        let global = TempDir::new().unwrap();
        touch_own(
            local.path(),
            Some(global.path()),
            "mirrored-session",
            Some("main".into()),
            false,
        )
        .unwrap();

        assert!(
            find_own(local.path(), "mirrored-session").is_some(),
            "the local record is the caller's contract"
        );
        assert!(
            find_own(global.path(), "mirrored-session").is_some(),
            "and the mirror carries it across checkouts"
        );
    }

    /// A heartbeat that recreates a swept record stamps `started_epoch` as now,
    /// which is not when that session loaded its plugins, so the record must
    /// not vouch for its start; one that refreshes a vouching record keeps the
    /// vouch, in both registries (cameronsjo/cadence-hooks#904).
    #[test]
    fn touch_own_never_vouches_for_a_start_it_did_not_see() {
        let local = TempDir::new().unwrap();
        let global = TempDir::new().unwrap();
        touch_own(
            local.path(),
            Some(global.path()),
            "resurrected",
            None,
            false,
        )
        .unwrap();
        assert!(
            !read_own(local.path(), "resurrected")
                .unwrap()
                .start_verified
        );
        assert!(
            !read_own(global.path(), "resurrected")
                .unwrap()
                .start_verified
        );

        let mut rec = record("", "vouched");
        rec.start_verified = true;
        write_record(local.path(), &rec).unwrap();
        touch_own(local.path(), Some(global.path()), "vouched", None, false).unwrap();
        assert!(read_own(local.path(), "vouched").unwrap().start_verified);
        assert!(read_own(global.path(), "vouched").unwrap().start_verified);
    }

    /// `None` means do not mirror — the state every test runs in, and the
    /// reason a test can no longer reach the machine's real registry.
    #[test]
    fn touch_own_without_a_global_dir_writes_only_locally() {
        let local = TempDir::new().unwrap();
        let global = TempDir::new().unwrap();
        touch_own(local.path(), None, "solo-session", None, false).unwrap();

        assert!(find_own(local.path(), "solo-session").is_some());
        assert!(
            find_own(global.path(), "solo-session").is_none(),
            "an un-passed mirror must stay untouched"
        );
    }

    /// A heartbeat can CREATE a record, so it has to stamp `repo` too — a
    /// session whose first write came from a heartbeat would otherwise carry
    /// none forever, which is the unactionable-refusal case the field exists to
    /// prevent.
    #[test]
    fn touch_own_stamps_the_repo_from_the_registry_path() {
        let repo = TempDir::new().unwrap();
        let dir = repo.path().join(".claude").join("sessions");
        touch_own(&dir, None, "stamped-session", None, false).unwrap();

        let rec = read_own(&dir, "stamped-session").expect("record written");
        assert_eq!(
            rec.repo.as_deref(),
            repo.path().to_str(),
            "the heartbeat path must name its repo, not leave it empty"
        );
    }

    /// A FUTURE mtime used to be permanently live and permanently unswept: the
    /// record blocked every liveness-gated operation forever, naming a session
    /// that need not exist, with no self-healing path. Both halves now read it
    /// as maximally stale, so it ages out and a real session simply rewrites
    /// its record on the next heartbeat.
    #[test]
    fn a_future_mtime_reads_stale_and_is_reapable() {
        let dir = TempDir::new().unwrap();
        write_record(
            dir.path(),
            &SessionRecord {
                session_id: "future-session".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let path = find_own(dir.path(), "future-session").expect("record written");
        // stdlib rather than a new dependency for one test.
        let future = SystemTime::now() + std::time::Duration::from_secs(86_400);
        let times = fs::FileTimes::new().set_modified(future);
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_times(times))
            .expect("set a future mtime");

        // Guard against a false pass: if the platform did not actually take the
        // future mtime, this test proves nothing and should say so rather than
        // report green.
        assert!(
            mtime_age_secs(&path).is_none(),
            "fixture precondition: the mtime must actually be in the future"
        );
        assert!(
            live_peers(dir.path(), "", 600).is_empty(),
            "a future-dated record must not count as live"
        );
        // The reap fires log_sweep; keep its row off the real metrics dir.
        test_metrics_env::with_scratch_metrics_dir(|| {
            sweep_stale(dir.path(), 600, "someone-else", "test");
        });
        assert!(
            find_own(dir.path(), "future-session").is_none(),
            "and must be reapable, or it blocks forever"
        );
    }

    /// The inverse of `sessions_dir`. Every `None` is the safe direction — no
    /// repo in the refusal beats a confidently wrong one.
    #[test]
    fn repo_root_of_registry_accepts_only_the_real_shape() {
        assert_eq!(
            repo_root_of_registry(Path::new("/repo/.claude/sessions")),
            Some(PathBuf::from("/repo"))
        );
        assert_eq!(
            repo_root_of_registry(Path::new("/a/b/c/.claude/sessions")),
            Some(PathBuf::from("/a/b/c"))
        );
        for bad in [
            "/repo/.claude/other",
            "/repo/notclaude/sessions",
            "/repo/sessions",
            ".claude/sessions",
        ] {
            assert_eq!(
                repo_root_of_registry(Path::new(bad)),
                None,
                "{bad} is not a registry directory"
            );
        }
    }

    #[test]
    fn fresh_peer_is_live() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("forge-anvil", "peer-session")).unwrap();
        let peers = read_peers(&dir, "self", 600);
        assert!(!peers[0].stale, "just-written file must be live");
        assert!(peers[0].idle_secs < 5);
    }

    #[test]
    fn peer_with_old_mtime_is_stale() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("forge-anvil", "peer-session")).unwrap();
        // stale_secs = 0: any measurable age is stale.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let peers = read_peers(&dir, "self", 0);
        assert!(peers[0].stale);
    }

    #[test]
    fn live_peers_filters_stale() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("forge-anvil", "peer-session")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(live_peers(&dir, "self", 0).is_empty());
        assert_eq!(live_peers(&dir, "self", 600).len(), 1);
    }

    // --- touch / upsert ---

    #[test]
    fn touch_own_updates_branch() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("quiet-loom", "self-session")).unwrap();
        touch_own(
            &dir,
            None,
            "self-session",
            Some("feat/new-branch".into()),
            false,
        )
        .unwrap();
        let back = read_own(&dir, "self-session").unwrap();
        assert_eq!(back.branch.as_deref(), Some("feat/new-branch"));
    }

    #[test]
    fn touch_own_preserves_branch_when_none_given() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("quiet-loom", "self-session")).unwrap();
        touch_own(&dir, None, "self-session", None, false).unwrap();
        let back = read_own(&dir, "self-session").unwrap();
        assert_eq!(back.branch.as_deref(), Some("main"));
    }

    #[test]
    fn touch_own_creates_record_when_missing() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("sessions");
        touch_own(&dir, None, "brand-new-session", Some("main".into()), false).unwrap();
        let back = read_own(&dir, "brand-new-session").unwrap();
        assert_eq!(back.session_id, "brand-new-session");
        // A brand-new record establishes its drift baseline from live HEAD.
        assert_eq!(back.declared_branch.as_deref(), Some("main"));
    }

    #[test]
    fn touch_own_preserves_intent_and_touching() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let mut rec = record("quiet-loom", "self-session");
        rec.intent = Some("cadence-hooks#54".into());
        rec.touching = vec!["crates/session/".into()];
        write_record(&dir, &rec).unwrap();
        touch_own(
            &dir,
            None,
            "self-session",
            Some("other-branch".into()),
            false,
        )
        .unwrap();
        let back = read_own(&dir, "self-session").unwrap();
        assert_eq!(back.intent.as_deref(), Some("cadence-hooks#54"));
        assert_eq!(back.touching, vec!["crates/session/"]);
    }

    // --- sweep ---

    #[test]
    fn sweep_removes_stale_keeps_fresh() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("old-timer", "old-session")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        write_record(&dir, &record("fresh-face", "new-session")).unwrap();
        // stale_secs = 0: the old file (age ≥ 1s) is stale, the fresh one (age 0) is not.
        // Reaping fires log_sweep (#259) — scratch-dir-scoped so this doesn't
        // race the sweep-telemetry tests below over CADENCE_METRICS_DIR.
        test_metrics_env::with_scratch_metrics_dir(|| sweep_stale(&dir, 0, "", "test"));
        assert!(find_own(&dir, "old-session").is_none(), "stale swept");
        assert!(find_own(&dir, "new-session").is_some(), "fresh kept");
    }

    #[test]
    fn sweep_never_removes_own_file_even_when_aged() {
        // Bug #69: a quiet (read/think-phase) session whose own file aged past
        // the threshold must not sweep itself; a peer that aged is still swept.
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("my-self", "own-session")).unwrap();
        write_record(&dir, &record("the-peer", "peer-session")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        // stale_secs = 0: both files have aged ≥ 1s, but own is excluded by sid.
        test_metrics_env::with_scratch_metrics_dir(|| sweep_stale(&dir, 0, "own-session", "test"));
        assert!(
            find_own(&dir, "own-session").is_some(),
            "own aged file is NOT swept"
        );
        assert!(
            find_own(&dir, "peer-session").is_none(),
            "peer aged file IS swept"
        );
    }

    #[test]
    fn sweep_keeps_own_but_sweeps_colliding_short_id_peer() {
        // #90 twin: sweep_stale inlined the same suffix-only self-exclusion the
        // old find_own used. A stale peer that shares our 8-char prefix
        // ("session-") must still be swept — only OUR exact session_id is spared.
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        // The PEER carries the legacy filename, which ends in our own
        // `.session-.json` suffix — the exact shape the prefilter alone would
        // spare, and the content check must not.
        write_record(&dir, &record("session-", "session-1")).unwrap(); // own
        let peer_file = write_legacy(&dir, "beta-anvil", &record("beta-anvil", "session-2"));
        let own_file = dir.join("session-1.json");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        // stale_secs = 0: both files have aged ≥ 1s; own is spared by session_id.
        test_metrics_env::with_scratch_metrics_dir(|| sweep_stale(&dir, 0, "session-1", "test"));
        assert!(
            own_file.exists(),
            "own file kept (spared by exact session_id)"
        );
        assert!(
            !peer_file.exists(),
            "colliding-short-id peer is swept, not wrongly spared by suffix"
        );
    }

    #[test]
    fn sweep_missing_directory_is_noop() {
        sweep_stale(Path::new("/nonexistent/sessions"), 0, "", "test");
    }

    // --- sweep telemetry (#259) ---
    //
    // `CADENCE_METRICS_DIR` is process-global. These tests use the shared
    // `test_metrics_env::with_metrics_dir` (rather than a module-local lock)
    // because it's the SAME lock every other test in this crate that reaps a
    // real file serializes against — a second, independent `Mutex` here would
    // not actually prevent a concurrent unrelated reap from racing these
    // assertions (see `test_metrics_env`'s doc comment).

    use test_metrics_env::with_metrics_dir;

    fn read_sweep_lines(metrics_dir: &std::path::Path) -> Vec<serde_json::Value> {
        let path = metrics_dir.join("sweeps.jsonl");
        match fs::read_to_string(&path) {
            Ok(contents) => contents
                .lines()
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_str(l).expect("each line is valid JSON"))
                .collect(),
            Err(_) => vec![],
        }
    }

    #[test]
    fn sweep_logs_reaped_file_identity_and_trigger() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("sessions");
        write_record(
            &dir,
            &record("old-timer", "00000000-0000-4000-8000-000000000001"),
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let metrics_dir = tmp.path().join("metrics");
        with_metrics_dir(&metrics_dir, || {
            sweep_stale(&dir, 0, "", "heartbeat");
        });

        assert!(
            find_own(&dir, "00000000-0000-4000-8000-000000000001").is_none(),
            "stale file reaped"
        );
        let rows = read_sweep_lines(&metrics_dir);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["trigger"], "heartbeat");
        assert_eq!(rows[0]["sessionId"], "00000000-0000-4000-8000-000000000001");
        assert!(rows[0].get("name").is_none(), "schema 2 drops name");
    }

    #[test]
    fn sweep_reaps_file_even_when_metrics_dir_uncreatable() {
        // A pre-existing FILE at the metrics-dir path makes `create_dir_all`
        // fail inside `log_sweep`. The reap itself must be entirely unaffected
        // by that failure — log_sweep's fail-open contract (ADR-0001).
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("sessions");
        write_record(&dir, &record("old-timer", "old-session")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let blocked_metrics_path = tmp.path().join("metrics-blocked");
        fs::write(&blocked_metrics_path, b"not a directory").unwrap();

        with_metrics_dir(&blocked_metrics_path, || {
            sweep_stale(&dir, 0, "", "heartbeat");
        });

        assert!(
            find_own(&dir, "old-session").is_none(),
            "stale file reaped even though the metrics dir write failed"
        );
    }

    #[test]
    fn sweep_reaps_and_logs_null_identity_for_unparsable_file() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("sessions");
        fs::create_dir_all(&dir).unwrap();
        let garbage_path = dir.join("garbage.deadbeef.json");
        fs::write(&garbage_path, "not json {{").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let metrics_dir = tmp.path().join("metrics");
        with_metrics_dir(&metrics_dir, || {
            sweep_stale(&dir, 0, "", "start");
        });

        assert!(!garbage_path.exists(), "unparsable file still reaped");
        let rows = read_sweep_lines(&metrics_dir);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["trigger"], "start");
        assert!(rows[0]["sessionId"].is_null());
    }

    // --- deregister (remove_own, #97) ---

    #[test]
    fn remove_own_deletes_the_session_file() {
        // SessionEnd deregister: an ended session removes its own lane so it
        // stops appearing as a live peer immediately, instead of lingering
        // until the next `session start` sweeps it by age (#97).
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("quiet-loom", "self-session")).unwrap();
        remove_own(&dir, "self-session").unwrap();
        assert!(
            find_own(&dir, "self-session").is_none(),
            "own lane removed on deregister"
        );
    }

    #[test]
    fn remove_own_leaves_peers_untouched() {
        // Deregister removes only the caller's own lane — a concurrent peer's
        // record must survive.
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("quiet-loom", "self-session")).unwrap();
        write_record(&dir, &record("forge-anvil", "peer-session")).unwrap();
        remove_own(&dir, "self-session").unwrap();
        assert!(find_own(&dir, "self-session").is_none(), "own lane removed");
        assert!(
            find_own(&dir, "peer-session").is_some(),
            "peer lane untouched"
        );
    }

    #[test]
    fn remove_own_removes_only_matching_colliding_short_id() {
        // Content-targeted delete (#90-hardened find_own): two sessions sharing
        // the 8-char prefix ("session-") must not cross-delete. Deregistering
        // session-1 leaves session-2's lane intact.
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("session-", "session-1")).unwrap();
        let legacy_peer = write_legacy(&dir, "beta-anvil", &record("beta-anvil", "session-2"));
        // A CANONICAL peer whose filename claims our id and whose record does
        // not. Without this the delete resolves by exact filename and the
        // content check is never the discriminator — the arm that matters,
        // since this is a delete on state a live peer depends on.
        let canonical_liar = dir.join("session-1.decoy.json");
        fs::write(
            &canonical_liar,
            serde_json::to_string_pretty(&record("session-", "session-2")).unwrap() + "\n",
        )
        .unwrap();

        remove_own(&dir, "session-1").unwrap();
        assert!(
            !dir.join("session-1.json").exists(),
            "session-1 lane removed"
        );
        assert!(
            legacy_peer.exists(),
            "colliding session-2 legacy lane NOT cross-deleted"
        );
        assert!(
            canonical_liar.exists(),
            "a file naming us but recording a peer is NOT cross-deleted"
        );
    }

    #[test]
    fn remove_own_noop_when_unregistered() {
        // Deregistering a session with no registered file is a clean no-op,
        // never an error — a SessionEnd before `session start` ever ran.
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_record(&dir, &record("forge-anvil", "peer-session")).unwrap();
        remove_own(&dir, "never-registered").unwrap();
        assert!(
            find_own(&dir, "peer-session").is_some(),
            "unrelated lane untouched by a no-op deregister"
        );
    }

    // --- git exclude ---

    #[test]
    fn ensure_git_excluded_appends_once() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join(".git/info")).unwrap();
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        ensure_git_excluded(root);
        ensure_git_excluded(root);
        let contents = fs::read_to_string(root.join(".git/info/exclude")).unwrap();
        let count = contents
            .lines()
            .filter(|l| l.trim() == ".claude/sessions/")
            .count();
        assert_eq!(count, 1, "idempotent append: {contents}");
    }

    #[test]
    fn ensure_git_excluded_preserves_existing_content() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join(".git/info")).unwrap();
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(root.join(".git/info/exclude"), "*.swp\n").unwrap();
        ensure_git_excluded(root);
        let contents = fs::read_to_string(root.join(".git/info/exclude")).unwrap();
        assert!(contents.contains("*.swp"));
        assert!(contents.contains(".claude/sessions/"));
    }

    #[test]
    fn ensure_git_excluded_skips_non_repo() {
        let tmp = TempDir::new().unwrap();
        ensure_git_excluded(tmp.path());
        assert!(!tmp.path().join(".git").exists(), "no .git created");
    }

    #[test]
    fn ensure_git_excluded_noop_when_gitdir_unresolvable() {
        // A linked worktree's .git file that points at a nonexistent gitdir
        // (no HEAD reachable) must resolve to no common dir → no write, no panic.
        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join(".git"),
            "gitdir: /elsewhere/.git/worktrees/x",
        )
        .unwrap();
        ensure_git_excluded(tmp.path());
        assert!(tmp.path().join(".git").is_file(), ".git file untouched");
    }

    #[cfg(unix)]
    #[test]
    fn ensure_git_excluded_refuses_symlinked_exclude() {
        // A crafted checkout: a `.git` FILE redirects to an `evil` dir with a
        // planted HEAD (passing the resolver's HEAD gate) and an `info/exclude`
        // symlinked at a victim file. Following that symlink on write would append
        // the exclusion line to the victim; ensure_git_excluded must refuse.
        use std::os::unix::fs::symlink;
        let tmp = TempDir::new().unwrap();
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, "victim-original\n").unwrap();

        let evil = tmp.path().join("evil");
        fs::create_dir_all(evil.join("info")).unwrap();
        fs::write(evil.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        symlink(&victim, evil.join("info").join("exclude")).unwrap();

        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join(".git"), format!("gitdir: {}\n", evil.display())).unwrap();

        ensure_git_excluded(&repo);

        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "victim-original\n",
            "a symlinked exclude must not be followed — victim untouched"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ensure_git_excluded_refuses_symlinked_info_dir() {
        // The dir-level variant: `info` itself is a symlink into a victim dir.
        use std::os::unix::fs::symlink;
        let tmp = TempDir::new().unwrap();
        let victim_dir = tmp.path().join("victim_dir");
        fs::create_dir_all(&victim_dir).unwrap();

        let evil = tmp.path().join("evil");
        fs::create_dir_all(&evil).unwrap();
        fs::write(evil.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        symlink(&victim_dir, evil.join("info")).unwrap();

        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join(".git"), format!("gitdir: {}\n", evil.display())).unwrap();

        ensure_git_excluded(&repo);

        assert!(
            !victim_dir.join("exclude").exists(),
            "a symlinked info dir must not be written through"
        );
    }

    #[test]
    fn ensure_git_excluded_writes_common_dir_for_linked_worktree() {
        // A linked worktree's exclude line must land in the PRIMARY checkout's
        // shared .git/info/exclude (resolved via the worktree's commondir), so a
        // session running inside the worktree still silences registry noise
        // repo-wide (#130). Pure-fs fixture — no git spawn.
        let tmp = TempDir::new().unwrap();
        let primary_git = tmp.path().join("primary").join(".git");
        fs::create_dir_all(primary_git.join("info")).unwrap();
        fs::write(primary_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let wt_admin = primary_git.join("worktrees").join("wt");
        fs::create_dir_all(&wt_admin).unwrap();
        // commondir is relative to the worktree admin dir: ../.. → primary/.git
        fs::write(wt_admin.join("commondir"), "../..\n").unwrap();
        fs::write(wt_admin.join("HEAD"), "ref: refs/heads/feat\n").unwrap();

        let linked = tmp.path().join("linked");
        fs::create_dir_all(&linked).unwrap();
        fs::write(
            linked.join(".git"),
            format!("gitdir: {}\n", wt_admin.display()),
        )
        .unwrap();

        ensure_git_excluded(&linked);

        let exclude = fs::read_to_string(primary_git.join("info").join("exclude"))
            .expect("exclude written under the primary common dir");
        assert!(
            exclude.lines().any(|l| l.trim() == ".claude/sessions/"),
            "exclude line lands in the primary .git/info/exclude: {exclude}"
        );
    }

    // --- env config ---

    #[test]
    fn stale_minutes_default() {
        // Note: tests run in parallel; avoid mutating the env var here. The
        // default path is what matters — env parsing is exercised by the
        // filter/parse chain which is simple enough to verify by reading.
        assert_eq!(DEFAULT_STALE_MINUTES, 30);
    }

    // --- in-process repo root / branch (no git spawn) ---

    fn git_ok(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?} failed in {}",
            dir.display()
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn committed_repo(dir: &Path) {
        git_ok(dir, &["init", "-q", "-b", "main"]);
        git_ok(dir, &["config", "user.email", "t@t"]);
        git_ok(dir, &["config", "user.name", "t"]);
        git_ok(dir, &["commit", "-q", "--allow-empty", "-m", "init"]);
    }

    /// The in-process answers must equal git's own, for every shape the
    /// registry key and the recorded branch depend on.
    fn assert_matches_git(cwd: &Path) {
        let cwd_str = cwd.to_string_lossy().into_owned();
        let git_root = git_ok(cwd, &["rev-parse", "--show-toplevel"]);
        assert_eq!(
            repo_root(&cwd_str),
            Some(PathBuf::from(&git_root)),
            "repo_root from {cwd_str}"
        );
        assert_eq!(
            sessions_dir(&cwd_str),
            Some(PathBuf::from(&git_root).join(".claude").join("sessions")),
            "registry dir key from {cwd_str}"
        );
        let git_branch = git_ok(cwd, &["branch", "--show-current"]);
        assert_eq!(
            current_branch(&cwd_str),
            (!git_branch.is_empty()).then_some(git_branch),
            "branch from {cwd_str}"
        );
    }

    #[test]
    fn in_process_root_and_branch_match_git_in_a_primary_checkout_subdir() {
        let tmp = TempDir::new().unwrap();
        committed_repo(tmp.path());
        let sub = tmp.path().join("a").join("b");
        fs::create_dir_all(&sub).unwrap();
        assert_matches_git(tmp.path());
        assert_matches_git(&sub);
    }

    #[test]
    fn in_process_root_and_branch_match_git_in_a_linked_worktree() {
        let tmp = TempDir::new().unwrap();
        let primary = tmp.path().join("primary");
        fs::create_dir_all(&primary).unwrap();
        committed_repo(&primary);
        let wt = tmp.path().join("wt");
        git_ok(
            &primary,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "feat/x",
                &wt.to_string_lossy(),
            ],
        );
        assert_matches_git(&wt);
        assert_eq!(
            current_branch(&wt.to_string_lossy()).as_deref(),
            Some("feat/x")
        );
        assert_ne!(
            sessions_dir(&wt.to_string_lossy()),
            sessions_dir(&primary.to_string_lossy()),
            "a linked worktree keeps its own registry"
        );
    }

    #[test]
    fn in_process_branch_is_none_on_a_detached_head() {
        let tmp = TempDir::new().unwrap();
        committed_repo(tmp.path());
        git_ok(tmp.path(), &["checkout", "-q", "--detach"]);
        assert_matches_git(tmp.path());
        assert_eq!(current_branch(&tmp.path().to_string_lossy()), None);
    }

    #[cfg(unix)]
    #[test]
    fn in_process_registry_key_is_unchanged_for_a_symlinked_cwd() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir_all(real.join("sub")).unwrap();
        committed_repo(&real);
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_matches_git(&link);
        assert_matches_git(&link.join("sub"));
        assert_eq!(
            sessions_dir(&link.to_string_lossy()),
            sessions_dir(&real.to_string_lossy()),
            "a symlinked cwd and the real path share one registry"
        );
    }

    #[test]
    fn a_verbatim_windows_root_is_spelled_as_git_prints_it() {
        // What `canonicalize` returns on Windows, and what git printed for the
        // same directory on the Windows runner.
        assert_eq!(
            root_as_git_prints(r"\\?\C:\Users\runneradmin\AppData\Local\Temp\.tmpqQYmAq"),
            Some("C:/Users/runneradmin/AppData/Local/Temp/.tmpqQYmAq".to_string())
        );
        assert_eq!(root_as_git_prints(r"\\?\C:\"), Some("C:/".to_string()));
        assert_eq!(
            root_as_git_prints(r"D:\work\repo"),
            Some("D:/work/repo".to_string())
        );
        assert_eq!(
            root_as_git_prints("C:/already/forward"),
            Some("C:/already/forward".to_string())
        );
        // The key built on it matches the one built on git's output.
        assert_eq!(
            PathBuf::from(root_as_git_prints(r"\\?\C:\r").unwrap()).join(".claude"),
            PathBuf::from("C:/r").join(".claude")
        );
        // Shapes whose git spelling is not certain go to git instead.
        for other in [
            r"\\?\UNC\server\share\repo",
            r"\\server\share\repo",
            r"\\?\Volume{0b1e2c3d-0000-0000-0000-000000000000}\repo",
            "/home/a/repo",
            "",
            "C:",
        ] {
            assert_eq!(root_as_git_prints(other), None, "{other:?}");
        }
    }

    #[test]
    fn in_process_root_is_none_outside_a_repository_like_git() {
        let tmp = TempDir::new().unwrap();
        // The tempdir can sit inside a repo on some CI layouts; only assert
        // the agreement with git, whatever git says.
        let cwd = tmp.path().to_string_lossy().into_owned();
        let git_says = git_command(&cwd, &["rev-parse", "--show-toplevel"]).map(PathBuf::from);
        assert_eq!(repo_root(&cwd), git_says);
    }

    #[cfg(unix)]
    #[test]
    fn non_repo_directory_skips_git_subprocess_spawn() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD_ENV: &str = "CADENCE_TEST_NON_REPO_NO_GIT_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "registry::tests::non_repo_directory_skips_git_subprocess_spawn",
                ])
                .env(CHILD_ENV, "1")
                .status()
                .expect("spawn child test");
            assert!(status.success(), "child test exited {status}");
            return;
        }
        let tmp = TempDir::new().unwrap();
        if cadence_hooks_core::paths::find_git_root(&tmp.path().to_string_lossy()).is_some() {
            // CI layout where %TEMP% lives inside an enclosing checkout; skip.
            return;
        }
        let bin_dir = tmp.path().join("bin");
        let work_dir = tmp.path().join("plain");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&work_dir).unwrap();
        let marker = tmp.path().join("git-spawned");
        let fake_git = bin_dir.join("git");
        fs::write(
            &fake_git,
            format!("#!/bin/sh\n: > '{}'\nexit 128\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();

        let orig_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{orig_path}", bin_dir.display());
        let cwd = work_dir.to_string_lossy().into_owned();
        test_metrics_env::with_env_vars(
            &[
                ("PATH", Some(&new_path)),
                ("GIT_DIR", None),
                ("GIT_WORK_TREE", None),
            ],
            || {
                assert_eq!(repo_root(&cwd), None);
                assert_eq!(current_branch(&cwd), None);
            },
        );
        assert!(
            !marker.exists(),
            "repo_root / current_branch must not spawn git in a proven non-repo directory"
        );
    }
}
