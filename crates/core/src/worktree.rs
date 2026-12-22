//! Shared worktree-discipline primitives for `guardrails::enforce_worktree`
//! and `session::start`'s posture disclosure (cadence-hooks#236).
//!
//! `enforce_worktree` lives in `crates/guardrails`, `session::start` in
//! `crates/session` — neither depends on the other, but both depend on this
//! crate. The block decision honored here is the composite: **primary
//! checkout, not exempted by env/repo settings, not a temp root, not
//! snoozed**. Extracted so the SessionStart posture line and the actual
//! `enforce-worktree` block can never drift apart into "the line fires but
//! the wall doesn't" (or vice versa) — see [`would_block_here`].
//!
//! `enforce_worktree::assess_dir` does NOT delegate wholesale to
//! [`would_block_here`]: it needs the decomposed booleans (is_primary,
//! snoozed, allowed_main, kill_switch) to attribute *which* exemption
//! bypassed a would-be block, and its `git commit` arm deliberately does NOT
//! apply the `.claude/`/`docs/plans/` carve-out (issue #239 F6/F7 — that
//! carve-out leaking into the commit arm punched a hole in the cross-repo
//! guard). Both call the same primitives below, so the *primitives* — not the
//! composition — are the single source of truth.

use crate::HookInput;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

/// Resolve the directory a git query should target for a hook input.
///
/// For an Edit/Write, returns the parent directory of the edited file, so
/// `git -C <dir>` (or a `GitState::resolve` walk) picks the file's *enclosing*
/// repo even when the session's cwd belongs to an outer parent repo (the
/// nested-repo case). Relative `file_path` values join against `input.cwd` — the
/// hook event's cwd, not the hook process's. For inputs with no file path (Bash),
/// falls back to `input.cwd`, then `.`.
///
/// Shared by `warn-main-branch` and `enforce-worktree` so neither guard borrows
/// the other's copy (cadence-hooks#164).
pub fn git_dir_for_input(input: &HookInput) -> PathBuf {
    let cwd = input
        .cwd
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    let Some(file_path) = input.file_path() else {
        return cwd;
    };

    let path = Path::new(&file_path);
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };

    resolved
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or(cwd)
}

/// Pure: classify a truthy env value (`1`/`true`/`yes`, trimmed,
/// case-insensitive). Mirrors `warn_main_branch::is_main_allowed_value` and
/// `warn_subagent_worktree::is_allowed_value`.
pub fn is_truthy(value: Option<&str>) -> bool {
    matches!(
        value.map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("1" | "true" | "yes")
    )
}

/// Returns true if `repo_root` is a **primary checkout** — classified by
/// resolved git identity, not by the surface form of `.git`. A conventional
/// primary has a `.git` *directory* (the fast path). But a
/// `--separate-git-dir` primary *also* has a `.git` *file* (like a linked
/// worktree does), so the file-vs-dir surface form alone can't tell them apart
/// (cadence-hooks#255): a separate-git-dir primary's `.git` file resolves to a
/// git-dir that IS the shared common dir, whereas a linked worktree's `.git`
/// file resolves to a git-dir under `.git/worktrees/<name>`, distinct from the
/// common dir. So the rule is: **primary iff the canonical git-dir equals the
/// canonical git-common-dir**, resolved the same spawn-free way
/// [`crate::gitstate::GitState::resolve`] does.
///
/// Any resolution failure returns `false` (fail-open per ADR-0001 — a broken
/// `.git` must never *newly* block).
pub fn is_primary_checkout(repo_root: &str) -> bool {
    let root = Path::new(repo_root);
    let dot_git = root.join(".git");
    // Fast path: a real `.git` directory is always a primary checkout.
    if dot_git.is_dir() {
        return true;
    }
    // `.git` is a file (or absent): resolve the worktree admin dir (git-dir),
    // then compare canonical identities against the common dir.
    let Some(git_dir) = crate::paths::read_gitdir_file(&dot_git, root) else {
        return false;
    };
    git_dir_is_common_dir(&git_dir, root)
}

/// True when an already-resolved worktree git-dir **is** the repository's
/// shared common dir — the canonical primary-vs-linked comparison, factored out
/// so [`is_primary_checkout`] and [`crate::gitstate::GitState`] cannot drift
/// apart (cadence-hooks#345). `GitState` classified by the `.git` surface form
/// alone, so a `--separate-git-dir` primary read as Linked there while reading
/// Primary here — one repository, two answers, depending on which guard asked.
///
/// The comparison is the one [`is_primary_checkout`]'s docs describe: a
/// primary's git-dir IS the common dir, a linked worktree's is
/// `…/.git/worktrees/<name>` and is not. Both sides are canonicalized so `..`
/// segments (`resolve_git_common_dir` returns an un-normalized
/// `…/worktrees/<wt>/../..` for a linked worktree) and symlinked prefixes
/// (macOS `/var` vs `/private/var`) cannot make one repository compare unequal
/// to itself.
///
/// Any resolution failure returns `false` — **not** primary. That is the
/// fail-open direction for both callers (ADR-0001): a broken `.git` must never
/// *newly* block `enforce-worktree`, nor *newly* nudge `warn-subagent-worktree`.
///
/// Callers handle the `.git`-is-a-directory fast path themselves, since they
/// already stat it to decide whether there is a git-dir file to read at all.
pub(crate) fn git_dir_is_common_dir(git_dir: &Path, repo_root: &Path) -> bool {
    let Some(common_dir) = crate::paths::resolve_git_common_dir(repo_root) else {
        return false;
    };
    match (
        std::fs::canonicalize(git_dir),
        std::fs::canonicalize(&common_dir),
    ) {
        (Ok(g), Ok(c)) => g == c && !is_linked_worktree_submodule(&g),
        _ => false,
    }
}

/// True when a canonical git-dir is a submodule's, stored under a linked
/// worktree's admin dir: `<common>/worktrees/<wt>/modules/<name>` (nested
/// submodules add more `modules/<name>` levels).
///
/// A submodule's git-dir has no `commondir`, so it reads as its own common dir
/// and would otherwise classify as a primary checkout. Inside a linked worktree
/// it is part of that worktree, so it is not primary (cadence-hooks#1937). A
/// submodule of a primary checkout (`<common>/modules/<name>`) is left alone.
///
/// The admin dir must hold both `commondir` and `gitdir` files, the layout
/// `git worktree add` writes.
pub(crate) fn is_linked_worktree_submodule(git_dir: &Path) -> bool {
    git_dir.ancestors().skip(1).any(|dir| {
        dir.file_name().is_some_and(|n| n == "modules")
            && dir.parent().is_some_and(|admin| {
                admin
                    .parent()
                    .and_then(Path::file_name)
                    .is_some_and(|n| n == "worktrees")
                    && admin.join("commondir").is_file()
                    && admin.join("gitdir").is_file()
            })
    })
}

/// Does `path` live under a temp root? `tmpdir` is the `$TMPDIR` value, when
/// set, and `home` the user's home directory, when resolvable. True when
/// `path` starts with any of [`temp_root_spellings`]: `/tmp`, `/private/tmp`,
/// and a usable `$TMPDIR` with its lexical macOS twin (`/var/folders/…` ↔
/// `/private/var/folders/…`), which is what a repo root from
/// `git rev-parse --show-toplevel` comes back as.
///
/// **`$TMPDIR` is never resolved** (cadence-hooks#1413). The session owns the
/// parent of `$TMPDIR`, so it can swap the directory for a symlink to any
/// directory it wants counted as temp; a `canonicalize` here handed that
/// directory the carve-out for `enforce-worktree`, `session start`'s posture
/// line, and `guard-git-init`. [`temp_root_spellings`] refuses a symlinked
/// `$TMPDIR`, a `.`/`..` component, and one inside or covering home.
///
/// This is the generic predicate behind [`is_temp_root`], which keeps its
/// repo-root-focused name for the enforce-worktree carve-out.
pub fn path_under_temp_root(path: &Path, tmpdir: Option<&str>, home: Option<&str>) -> bool {
    temp_root_spellings(tmpdir, home)
        .iter()
        .any(|root| path.starts_with(root))
}

/// True when `tmpdir` IS the home directory or an ancestor of it — under
/// **either** spelling, the literal one or the resolved one.
///
/// A `$TMPDIR` that wide reclassifies every path under home as disposable, and
/// the consumers of this predicate read "disposable" as ALLOW — with
/// `TMPDIR=$HOME`, `rm -rf ~/Documents` was a silent allow (cadence-hooks#569).
/// A temp root that swallows the user's whole working life is not a temp root,
/// so it is rejected outright rather than trusted.
///
/// **Both spellings, because the literal one is what the prefix test uses.**
/// [`path_under_temp_root`] matches an operand against the RAW `$TMPDIR`
/// string, so an operand spelled the same way as a symlinked or
/// case-differing `$TMPDIR` matches it — and a lexical-only check calls that
/// value acceptable, because it compares unequal to home while naming the same
/// directory. Two spellings survived a literal-only check: `TMPDIR=/scratch`
/// where `/scratch -> $HOME`, and `TMPDIR=/users/dev` against `HOME=/Users/dev`
/// on a case-insensitive volume (macOS's default, and a shipped target). Both
/// are the exact failure class #569 exists to close.
///
/// Component-wise via [`Path::starts_with`], so `/Users/devon` does not swallow
/// a home at `/Users/devon-old`. An unset or empty `home` disables the rule:
/// nothing to protect means nothing to reject, and the alternative — treating
/// an unresolvable home as "reject everything" — would disable the temp
/// carve-out wholesale. A resolution failure on either side likewise declines
/// to reject: an unreadable path is this predicate's blind spot, not evidence.
///
/// Costs up to two `realpath` chains, and only on the path where the cheap
/// comparison already said no — the common case for a normal `$TMPDIR`. Paid
/// deliberately: the callers are hooks that already spawn `git` or stat `.git`,
/// and the alternative is a hole in the one branch that grants the carve-out.
fn tmpdir_covers_home(tmpdir: &Path, home: Option<&str>) -> bool {
    let Some(home) = home.map(str::trim).filter(|h| !h.is_empty()) else {
        return false;
    };
    if Path::new(home).starts_with(tmpdir) {
        return true;
    }
    match (
        std::fs::canonicalize(tmpdir),
        std::fs::canonicalize(Path::new(home)),
    ) {
        (Ok(resolved_tmpdir), Ok(resolved_home)) => resolved_home.starts_with(&resolved_tmpdir),
        _ => false,
    }
}

/// `$TMPDIR`, trimmed, when the value is usable as a temp root at all:
/// non-empty, not the filesystem root, and not covering `home`.
///
/// The first veto [`temp_root_spellings`] applies; every temp-root caller
/// goes through that function, so none can skip it.
pub(crate) fn usable_tmpdir<'a>(tmpdir: Option<&'a str>, home: Option<&str>) -> Option<&'a str> {
    tmpdir
        .map(str::trim)
        .filter(|t| !t.is_empty() && *t != "/" && !tmpdir_covers_home(Path::new(t), home))
}

/// Every spelling of the temp roots: `/tmp`, `/private/tmp`, and a usable
/// `$TMPDIR`, plus that `$TMPDIR`'s other spelling under macOS's fixed
/// `/var` → `/private/var` and `/tmp` → `/private/tmp` mapping.
///
/// For a caller that needs equality with a temp root rather than a prefix
/// test. Matching only the raw `$TMPDIR` misses macOS's physical spelling
/// (`/var/folders/…` is `/private/var/folders/…`), so a path read through
/// symlinks never compares equal to it (cadence-hooks#1403).
///
/// **The other spelling is derived lexically, never by `canonicalize`.** The
/// session owns the parent of `$TMPDIR`, so it can swap the directory for a
/// symlink to any directory it wants counted as temp, such as the
/// scrub-marker directory's parent. Resolving the link would hand it that
/// exemption. So:
/// - only a `/var/folders/…` or `/tmp…` value (or its `/private` form) gains
///   its other spelling; anything else contributes only its raw spelling;
/// - a value with a `.` or `..` component, or one that is a symlink itself
///   (`lstat`), contributes nothing;
/// - a value inside `home` (compared ignoring ASCII case, as the volume may),
///   or covering it ([`usable_tmpdir`]), contributes nothing. Windows puts
///   its per-user temp dir under the profile, so a `TMPDIR` set to it there
///   earns no carve-out; only `TMPDIR` is read, and native Windows leaves it
///   unset;
/// - on Unix, a value that resolves anywhere other than itself or its
///   firmlink twin contributes nothing. This catches a symlink swapped in
///   for an earlier component, which the `lstat` of the last one misses.
///   `canonicalize` only ever removes a spelling here, never adds one, so a
///   value that does not exist (nothing to resolve) keeps its raw spelling.
///
/// Prefix callers ([`path_under_temp_root`]) and equality callers
/// (`guard-runbook-scrub`) both use this list, so it never holds a spelling
/// the session could have redirected. The other direction is the caller's to
/// close: a path the caller resolves itself can be pointed into temp by a
/// link the session placed above it, so a caller should treat a path as temp
/// only when every spelling it holds of that path is a temp spelling (as
/// `guard-runbook-scrub`'s `MarkerDir` does).
pub fn temp_root_spellings(tmpdir: Option<&str>, home: Option<&str>) -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/tmp"), PathBuf::from("/private/tmp")];
    let Some(t) = usable_tmpdir(tmpdir, home) else {
        return out;
    };
    let path = Path::new(t.trim_end_matches('/'));
    // Split the text: `Path::components` drops an interior `.` silently.
    let dotted = t.split(['/', '\\']).any(|s| s == "." || s == "..");
    // Compared with `/` for either separator, so a Windows `C:\Users\dev\…`
    // value is read the same as `C:/Users/dev/…`.
    let fold = |s: &str| {
        s.trim()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase()
    };
    let inside_home = home.map(fold).filter(|h| !h.is_empty()).is_some_and(|h| {
        let t = fold(t);
        t == h || t.starts_with(&format!("{h}/"))
    });
    let is_link = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
    let twin = firmlink_twin(path);
    if path.as_os_str().is_empty()
        || dotted
        || inside_home
        || is_link
        || resolves_elsewhere(path, twin.as_deref())
    {
        return out;
    }
    for p in std::iter::once(path.to_path_buf()).chain(twin) {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// True when `path` resolves to something other than itself or `twin`: some
/// component of it is a link the session could have placed. A `path` that
/// does not exist yet is read through its nearest existing ancestor, so a
/// swapped parent counts even while the last components are missing.
/// Unix only; Windows `canonicalize` returns a `\\?\` verbatim path that
/// never equals the input, and a symlinked `TMPDIR` there is already caught
/// by the `lstat` of the last component.
#[cfg(unix)]
fn resolves_elsewhere(path: &Path, twin: Option<&Path>) -> bool {
    let mut existing = path;
    let mut missing: Vec<&std::ffi::OsStr> = Vec::new();
    let real = loop {
        if let Ok(real) = std::fs::canonicalize(existing) {
            break real;
        }
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
            return false;
        };
        missing.push(name);
        existing = parent;
    };
    let real = missing.iter().rev().fold(real, |acc, name| acc.join(name));
    real != path && Some(real.as_path()) != twin
}

#[cfg(not(unix))]
fn resolves_elsewhere(_path: &Path, _twin: Option<&Path>) -> bool {
    false
}

/// `path`'s other spelling under macOS's fixed firmlinks, for the two temp
/// trees only: `/var/folders/…` ↔ `/private/var/folders/…` and `/tmp…` ↔
/// `/private/tmp…`. Pure; `None` for anything else.
///
/// Built as text so the separator stays `/` on every platform: `Path::join`
/// inserts `\` on Windows, and callers compare these as strings.
fn firmlink_twin(path: &Path) -> Option<PathBuf> {
    let text = path.to_str()?;
    let twin = match text.strip_prefix("/private") {
        Some(rest) if rest.starts_with('/') => rest.to_string(),
        Some(_) => return None,
        None => format!("/private{text}"),
    };
    let public = if twin.starts_with("/private/") {
        text
    } else {
        twin.as_str()
    };
    is_firmlinked_temp(Path::new(public)).then(|| PathBuf::from(twin))
}

/// `/tmp` or below it, or strictly below `/var/folders`.
fn is_firmlinked_temp(path: &Path) -> bool {
    path.starts_with("/tmp")
        || (path.starts_with("/var/folders") && path != Path::new("/var/folders"))
}

/// Pure: is `repo_root` inside a temp tree? Scratch/fixture repos live here;
/// enforcing worktree discipline on them would only produce noise. Delegates
/// to [`path_under_temp_root`] — kept as a named alias for the enforce-worktree
/// carve-out's readability.
pub fn is_temp_root(repo_root: &Path, tmpdir: Option<&str>, home: Option<&str>) -> bool {
    path_under_temp_root(repo_root, tmpdir, home)
}

/// Lexically normalize `dir`'s components — resolving `.` and `..` without
/// touching the filesystem — returning the surviving component `OsString`s
/// (root/prefix dropped; carve-outs match only normal segments).
fn normalized_components(dir: &Path) -> Vec<OsString> {
    let mut out: Vec<OsString> = Vec::new();
    for c in dir.components() {
        match c {
            Component::Normal(s) => out.push(s.to_os_string()),
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
        }
    }
    out
}

/// Returns true if `dir` lives inside a `.claude/` directory — Claude Code
/// tooling/state, never the branch-worthy product work these guards target.
///
/// Layer B: this lexical `.claude`-anywhere match is a coarse stand-in for "is
/// Claude-managed state", not a precise repo classification. One consequence
/// worth stating plainly — a *primary checkout* that itself lives under a
/// `.claude/` path is intentionally exempt from enforce-worktree. That coarse
/// exemption is exactly why the `#312` `Scratch` fixtures assert their roots
/// stay OUT of `.claude/` (and out of any temp root): a fixture under a
/// carve-out would silently exempt every case and make the block paths
/// untestable.
pub fn is_claude_managed_dir(dir: &Path) -> bool {
    normalized_components(dir)
        .iter()
        .any(|c| c.as_os_str() == ".claude")
}

/// Returns true if `dir` is a cadence plan-document directory
/// (`docs/plans`) — approved plans are copied there on the default branch by
/// design (cadence's plan-execution rule), so authoring one is not the
/// branch-worthy product change these guards target.
pub fn is_plan_doc_dir(dir: &Path) -> bool {
    let comps = normalized_components(dir);
    comps
        .windows(2)
        .any(|w| w[0].as_os_str() == "docs" && w[1].as_os_str() == "plans")
}

/// `dir` made canonical, plus the canonical plans folder the repo holding it
/// names in `CADENCE_PLANS_DIR`. `None` when `dir` is in no repo or the repo
/// names no folder the plan readers would accept: the value goes through
/// [`crate::plans_dir::configured_plans_dir`], the same validator the readers
/// use (cadence-hooks#1842), so the folder exempted here is the folder they
/// scan.
///
/// A `dir` that does not exist yet is resolved through its nearest existing
/// ancestor, so a new folder under the plans folder still counts. Reads small
/// settings files and resolves git state from the filesystem; it spawns
/// nothing.
pub fn configured_plans_dir(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let (base, tail) = dir.ancestors().find_map(|a| {
        let canon = std::fs::canonicalize(a).ok()?;
        Some((canon, dir.strip_prefix(a).ok()?.to_path_buf()))
    })?;
    if !tail.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    let root = crate::gitstate::GitState::resolve(&base)?.repo_root;
    let rel = crate::plans_dir::configured_plans_dir_from_env(&root)?;
    let plans = rel.split('/').fold(root, |p, c| p.join(c));
    Some((base.join(tail), plans))
}

/// Returns true if `dir` is the plans folder its repo names in
/// `CADENCE_PLANS_DIR`, or inside it: the configured-folder twin of
/// [`is_plan_doc_dir`] (cadence-hooks#1842). See [`configured_plans_dir`].
pub fn is_configured_plans_dir(dir: &Path) -> bool {
    configured_plans_dir(dir).is_some_and(|(dir, plans)| dir.starts_with(plans))
}

/// [`is_plan_doc_dir`] or [`is_configured_plans_dir`]: the lexical
/// `docs/plans` test first, so the settings read runs only when it misses.
pub fn is_any_plans_dir(dir: &Path) -> bool {
    is_plan_doc_dir(dir) || is_configured_plans_dir(dir)
}

/// Marker sub-path (relative to a git common dir) recording an active
/// `dismiss-enforce-worktree` snooze. The common dir already ends in `.git`,
/// so this resolves on disk to `.git/cadence-hooks/enforce-worktree-snoozed-until`.
const SNOOZE_DIR: &str = "cadence-hooks";
const SNOOZE_FILE: &str = "enforce-worktree-snoozed-until";

/// The enforce-worktree snooze marker path within a git common dir.
pub fn enforce_worktree_marker_path(git_common_dir: &Path) -> PathBuf {
    git_common_dir.join(SNOOZE_DIR).join(SNOOZE_FILE)
}

/// Resolve the absolute git common dir for `dir` — shared across every
/// linked worktree of one repo (#179). Uses pure-filesystem
/// [`crate::gitstate::GitState::resolve`] (canonicalized to match
/// `git rev-parse --path-format=absolute --git-common-dir`), returning `None`
/// when `dir` isn't inside a git repo.
fn git_common_dir(dir: &Path) -> Option<PathBuf> {
    crate::gitstate::GitState::resolve(dir).map(|s| s.git_common_dir)
}

/// The enforce-worktree snooze marker path for `dir`, resolving the shared
/// common dir first. `None` when `dir` isn't inside a git repo.
pub fn enforce_worktree_marker_path_for(dir: &Path) -> Option<PathBuf> {
    git_common_dir(dir).map(|c| enforce_worktree_marker_path(&c))
}

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Read the enforce-worktree snooze marker for `repo_root` and decide if it
/// is active. Resolves through the shared git common dir, so a snooze
/// written from a linked worktree is honored here at the primary checkout. A
/// missing marker, or a `repo_root` that isn't inside a git repo, yields
/// `false` (fail-open — ADR-0001).
pub fn is_snoozed_now(repo_root: &Path) -> bool {
    match git_common_dir(repo_root) {
        Some(common) => is_snoozed_in_common_dir(&common),
        None => false,
    }
}

/// Snooze check for a caller that has already resolved the git common dir —
/// pure filesystem, no git subprocess. The dismiss writer anchors the marker
/// under the same `--path-format=absolute --git-common-dir` resolution, so a
/// pre-resolved common dir from that command form reads the same marker the
/// writer armed.
pub fn is_snoozed_in_common_dir(git_common_dir: &Path) -> bool {
    let path = enforce_worktree_marker_path(git_common_dir);
    let Ok(contents) = std::fs::read_to_string(path) else {
        return false;
    };
    let now = now_epoch();
    matches!(contents.trim().parse::<u64>(), Ok(until) if until > now)
}

/// Pure decision, all environment resolved by the caller. Mirrors
/// `enforce_worktree::should_block` exactly — this IS that function, lifted
/// so both callers use one definition.
pub fn should_block(
    is_primary: bool,
    allowed_main: bool,
    kill_switch: bool,
    temp_root: bool,
    snoozed: bool,
) -> bool {
    is_primary && !allowed_main && !kill_switch && !temp_root && !snoozed
}

/// Would `enforce-worktree` block a mutation landing directly in `dir`?
/// The composite predicate — primary checkout, not exempted by
/// `CADENCE_ALLOW_MAIN` (env or repo-declared), not the kill switch, not a
/// temp root, not snoozed — honoring the same `.claude/`/`docs/plans/`
/// early-out the Edit/Write arm applies to its target file's directory.
///
/// This mirrors the Edit/Write arm's decision for a hypothetical edit
/// *directly in* `dir` (same repo, no cross-repo `-C`/`cd` redirect to
/// consider) — the exact question a SessionStart posture line answers
/// ("will my first Edit/Write here be blocked?"). It deliberately does
/// **not** cover the `git commit` arm's broader cross-repo-target scope,
/// which has no cwd-only analog.
pub fn would_block_here(dir: &Path) -> bool {
    if is_claude_managed_dir(dir) || is_any_plans_dir(dir) {
        return false;
    }
    let Some(state) = crate::gitstate::GitState::resolve(dir) else {
        return false;
    };
    let is_primary = state.is_primary();
    if !is_primary {
        return false;
    }
    let repo_root_path = state.repo_root.as_path();
    let home = crate::paths::user_home_lossy_or_default();
    let temp_root = is_temp_root(
        repo_root_path,
        std::env::var("TMPDIR").ok().as_deref(),
        Some(&home),
    );
    let snoozed = is_snoozed_in_common_dir(&state.git_common_dir);
    let allow_main_env = is_truthy(std::env::var("CADENCE_ALLOW_MAIN").ok().as_deref());
    let repo_declared = !allow_main_env
        && is_truthy(crate::config::repo_env_flag(repo_root_path, "CADENCE_ALLOW_MAIN").as_deref());
    let allowed_main = allow_main_env || repo_declared;
    let kill_switch = is_truthy(std::env::var("CADENCE_NO_ENFORCE_WORKTREE").ok().as_deref());
    should_block(is_primary, allowed_main, kill_switch, temp_root, snoozed)
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- is_truthy ---

    #[test]
    fn truthy_values() {
        assert!(is_truthy(Some("1")));
        assert!(is_truthy(Some("true")));
        assert!(is_truthy(Some("YES")));
        assert!(is_truthy(Some("  true  ")));
    }

    #[test]
    fn falsy_values() {
        assert!(!is_truthy(None));
        assert!(!is_truthy(Some("")));
        assert!(!is_truthy(Some("0")));
        assert!(!is_truthy(Some("false")));
    }

    // --- is_primary_checkout ---

    /// A superproject `super` with submodule `sub` (checked out in the primary)
    /// and a linked worktree `wt` with the submodule initialized there too.
    /// Returns `(primary_sub, linked_sub)`.
    fn superproject_with_submodule(tmp: &Path) -> (PathBuf, PathBuf) {
        use crate::git_fixtures::{git_in, init_repo};
        let upstream = tmp.join("upstream");
        let primary = tmp.join("super");
        std::fs::create_dir_all(&upstream).unwrap();
        std::fs::create_dir_all(&primary).unwrap();
        init_repo(&upstream);
        init_repo(&primary);
        let up = upstream.to_string_lossy();
        git_in(
            &primary,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                &up,
                "sub",
            ],
        );
        git_in(&primary, &["commit", "-q", "-m", "add sub"]);
        let wt = tmp.join("wt");
        let wt_s = wt.to_string_lossy();
        git_in(&primary, &["worktree", "add", "-q", &wt_s, "-b", "feat/x"]);
        git_in(
            &wt,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "update",
                "-q",
                "--init",
            ],
        );
        (primary.join("sub"), wt.join("sub"))
    }

    #[test]
    fn submodule_in_a_linked_worktree_is_not_primary() {
        // cadence-hooks#1937: the submodule's git-dir sits under
        // `.git/worktrees/wt/modules/sub` and has no `commondir`.
        let tmp = tempfile::tempdir().unwrap();
        let (primary_sub, linked_sub) = superproject_with_submodule(tmp.path());
        assert!(
            !is_primary_checkout(linked_sub.to_str().unwrap()),
            "a submodule inside a linked worktree is part of that worktree"
        );
        let state = crate::gitstate::GitState::resolve(&linked_sub).unwrap();
        assert!(!state.is_primary());
        // Control: a submodule of the primary checkout still reads as primary.
        assert!(is_primary_checkout(primary_sub.to_str().unwrap()));
        assert!(
            crate::gitstate::GitState::resolve(&primary_sub)
                .unwrap()
                .is_primary()
        );
    }

    #[test]
    fn primary_checkout_when_git_is_dir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        assert!(is_primary_checkout(dir.path().to_str().unwrap()));
    }

    #[test]
    fn not_primary_checkout_when_git_is_file() {
        // A real linked worktree: its `.git` file resolves to a git-dir under
        // `.git/worktrees/<name>`, distinct from the shared common dir — so the
        // resolved-identity check classifies it as NOT primary.
        let tmp = tempfile::tempdir().unwrap();
        let primary = tmp.path().join("repo");
        std::fs::create_dir_all(&primary).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let ok = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "git {args:?} failed");
        };
        git(&primary, &["init", "-q"]);
        git(&primary, &["config", "user.email", "t@t"]);
        git(&primary, &["config", "user.name", "t"]);
        git(&primary, &["commit", "-q", "--allow-empty", "-m", "init"]);
        let wt = tmp.path().join("wt");
        git(
            &primary,
            &[
                "worktree",
                "add",
                "-q",
                &wt.to_string_lossy(),
                "-b",
                "feat/x",
            ],
        );
        assert!(!is_primary_checkout(wt.to_str().unwrap()));
        // Control: the primary checkout itself IS primary (`.git` is a dir).
        assert!(is_primary_checkout(primary.to_str().unwrap()));
    }

    #[test]
    fn separate_git_dir_primary_is_primary() {
        // `git init --separate-git-dir` produces a `.git` *file* on a genuine
        // primary checkout — its git-dir equals the common dir, so it must be
        // classified primary despite the file surface form (cadence-hooks#255).
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let gitdir = tmp.path().join("gitdir");
        std::fs::create_dir_all(&work).unwrap();
        let ok = std::process::Command::new("git")
            .arg("init")
            .arg("-q")
            .arg(format!("--separate-git-dir={}", gitdir.display()))
            .arg(&work)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git init --separate-git-dir failed");
        assert!(work.join(".git").is_file(), "sanity: .git is a file");
        assert!(is_primary_checkout(work.to_str().unwrap()));
    }

    #[test]
    fn separate_git_dir_resolution_failure_fails_open() {
        // A dangling gitdir pointer (target does not exist) resolves to no real
        // git dir — fail open to NOT primary rather than newly blocking.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".git"),
            "gitdir: /nonexistent/dangling.git\n",
        )
        .unwrap();
        assert!(!is_primary_checkout(dir.path().to_str().unwrap()));
    }

    #[test]
    fn not_primary_checkout_when_git_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_primary_checkout(dir.path().to_str().unwrap()));
    }

    // --- is_temp_root ---

    #[test]
    fn tmp_roots_are_temp() {
        assert!(is_temp_root(Path::new("/tmp/scratch-repo"), None, None));
        assert!(is_temp_root(Path::new("/private/tmp/fixture"), None, None));
    }

    #[test]
    fn home_repo_is_not_temp() {
        assert!(!is_temp_root(
            Path::new("/Users/dev/Projects/repo"),
            None,
            None
        ));
    }

    // --- #569: a `$TMPDIR` that swallows home is not a temp root ---

    /// `TMPDIR=$HOME` reclassified the entire home directory as disposable,
    /// and the ALLOW consumers read that literally: `rm -rf ~/Documents` was a
    /// silent allow. The value is refused rather than trusted.
    #[test]
    fn tmpdir_equal_to_home_is_not_a_temp_root() {
        assert!(!is_temp_root(
            Path::new("/Users/dev/Documents"),
            Some("/Users/dev"),
            Some("/Users/dev")
        ));
    }

    /// One level up is worse, not better — `/Users` covers every home on the
    /// machine.
    #[test]
    fn tmpdir_ancestor_of_home_is_not_a_temp_root() {
        assert!(!is_temp_root(
            Path::new("/Users/dev/Documents"),
            Some("/Users"),
            Some("/Users/dev")
        ));
        // Component-wise: a sibling home with a shared string prefix is not
        // covered, so the rejection stays as narrow as it should be.
        assert!(is_temp_root(
            Path::new("/Users/dev-old/scratch"),
            Some("/Users/dev-old"),
            Some("/Users/dev")
        ));
    }

    /// A `$TMPDIR` that only *resolves* to home — the literal strings compare
    /// unequal, so a lexical-only check granted the carve-out and the raw
    /// prefix test then matched every operand spelled through the symlink.
    /// Uses real directories: the whole point is that resolution, not string
    /// comparison, is what settles it.
    #[test]
    #[cfg(unix)]
    fn symlinked_tmpdir_covering_home_is_not_a_temp_root() {
        let scratch = scratch("tmpdir-symlink-home");
        let home = scratch.path().join("home");
        let link = scratch.path().join("tmpdir-link");
        std::fs::create_dir_all(home.join("Documents")).unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&home, &link).unwrap();

        let home_str = home.to_str().unwrap();
        let link_str = link.to_str().unwrap();
        // Sanity: the two spellings really are lexically unrelated, so a
        // lexical-only check would have granted the carve-out here.
        assert!(!Path::new(home_str).starts_with(link_str));

        assert!(
            !is_temp_root(&link.join("Documents"), Some(link_str), Some(home_str)),
            "a $TMPDIR that resolves to home must not earn the temp carve-out"
        );
    }

    /// The macOS temp trees gain their other spelling lexically, in both
    /// directions; any other value keeps only its raw spelling. Pure: the
    /// paths need not exist, so this pins #1403 on every platform.
    #[test]
    fn temp_root_spellings_map_the_macos_temp_trees_lexically() {
        let fixed = [PathBuf::from("/tmp"), PathBuf::from("/private/tmp")];
        for (tmpdir, want) in [
            ("/var/folders/zz/T", Some("/private/var/folders/zz/T")),
            ("/var/folders/zz/T/", Some("/private/var/folders/zz/T")),
            ("/private/var/folders/zz/T", Some("/var/folders/zz/T")),
            ("/tmp/scratch", Some("/private/tmp/scratch")),
            ("/private/tmp/scratch", Some("/tmp/scratch")),
            ("/srv/tmp", None),
        ] {
            let got = temp_root_spellings(Some(tmpdir), None);
            let raw = PathBuf::from(tmpdir.trim_end_matches('/'));
            let mut expect = fixed.to_vec();
            expect.push(raw);
            expect.extend(want.map(PathBuf::from));
            assert_eq!(got, expect, "{tmpdir}");
        }
        // The twin is text with `/` separators on every platform: callers
        // compare strings, and `PathBuf` equality would hide a `\`.
        assert_eq!(
            firmlink_twin(Path::new("/var/folders/zz/T"))
                .and_then(|p| p.to_str().map(String::from)),
            Some("/private/var/folders/zz/T".to_string())
        );
        assert_eq!(firmlink_twin(Path::new("/privatex/tmp")), None);
        // `/var/folders` itself is not a temp dir. Checked on the twin alone:
        // the path exists on macOS, where the resolve check refuses it anyway.
        assert_eq!(firmlink_twin(Path::new("/var/folders")), None);
        assert_eq!(firmlink_twin(Path::new("/var/foldersx/T")), None);
        assert_eq!(firmlink_twin(Path::new("/private")), None);
        // No duplicates of the fixed roots.
        assert_eq!(temp_root_spellings(Some("/tmp"), None), fixed.to_vec());
        // Inside home, in any case spelling, contributes nothing.
        for tmpdir in ["/Users/Dev/tmp", "/users/dev/tmp", "/Users/Dev/"] {
            assert_eq!(
                temp_root_spellings(Some(tmpdir), Some("/Users/Dev")),
                fixed.to_vec(),
                "{tmpdir}"
            );
        }
        // Either separator: a native Windows value inside the profile.
        assert_eq!(
            temp_root_spellings(
                Some(r"C:\Users\Dev\AppData\Local\Temp"),
                Some(r"C:\Users\Dev")
            ),
            fixed.to_vec()
        );
        // A sibling that only shares the prefix text is not inside home.
        assert!(
            temp_root_spellings(Some("/Users/Devon/tmp"), Some("/Users/Dev"))
                .contains(&PathBuf::from("/Users/Devon/tmp"))
        );
    }

    /// cadence-hooks#1408 review: `$TMPDIR` never counts as temp through a
    /// symlink, a `.`/`..` component, or a spot inside home. Each would let
    /// the session nominate a directory of its choosing as temp.
    #[test]
    #[cfg(unix)]
    fn temp_root_spellings_refuse_a_tmpdir_the_session_could_redirect() {
        let fixed = vec![PathBuf::from("/tmp"), PathBuf::from("/private/tmp")];
        let scratch = scratch("tmpdir-spellings-refuse");
        let target = scratch.path().join("marker-parent");
        let link = scratch.path().join("tmp-link");
        std::fs::create_dir_all(target.join("m-x")).unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let link_str = link.to_str().unwrap();
        assert_eq!(temp_root_spellings(Some(link_str), None), fixed);
        assert_eq!(
            temp_root_spellings(Some(&format!("{link_str}/")), None),
            fixed
        );
        let dotted = format!("{}/m-x/..", target.to_str().unwrap());
        assert_eq!(temp_root_spellings(Some(&dotted), None), fixed);
        assert_eq!(
            temp_root_spellings(Some("/var/folders/zz/./T"), None),
            fixed
        );
        let home = scratch.path().to_str().unwrap();
        assert_eq!(
            temp_root_spellings(Some(target.to_str().unwrap()), Some(home)),
            fixed
        );
        // A `$TMPDIR` covering home is refused too ([`usable_tmpdir`]).
        assert_eq!(
            temp_root_spellings(Some(home), Some(target.to_str().unwrap())),
            fixed
        );
    }

    /// A `$TMPDIR` differing from home only in CASE, on a case-insensitive
    /// volume — macOS's default, and a shipped target. `Path::starts_with` is
    /// byte-exact, so the literal comparison declines to call it covering, and
    /// the raw prefix test then matches every operand spelled the same way:
    /// `TMPDIR=/users/dev` against `HOME=/Users/dev` handed the whole home tree
    /// the temp carve-out. Resolution is what closes it — `canonicalize`
    /// returns the volume's real casing, so both spellings converge.
    ///
    /// The volume, not the platform, is the question: case-insensitive mounts
    /// exist on Linux and case-sensitive APFS volumes exist on macOS, so this
    /// probes the actual filesystem and self-skips where the two spellings
    /// genuinely name different directories and there is nothing to reject.
    #[test]
    fn case_differing_tmpdir_covering_home_is_not_a_temp_root() {
        let scratch = scratch("tmpdir-case-home");
        let home = scratch.path().join("home");
        std::fs::create_dir_all(home.join("Documents")).unwrap();

        let shouted = scratch.path().join("HOME");
        if !shouted.is_dir() {
            println!("skipped: case-sensitive volume, the two spellings are different directories");
            return;
        }

        let home_str = home.to_str().unwrap();
        let shouted_str = shouted.to_str().unwrap();
        // Sanity: byte-exact comparison really does decline here, so a
        // literal-only check would have granted the carve-out.
        assert!(!Path::new(home_str).starts_with(shouted_str));

        assert!(
            !is_temp_root(
                &shouted.join("Documents"),
                Some(shouted_str),
                Some(home_str)
            ),
            "a $TMPDIR naming home in different case must not earn the temp carve-out"
        );
    }

    /// The real macOS `$TMPDIR` is nowhere near home and keeps working.
    #[test]
    fn macos_var_folders_tmpdir_still_honored() {
        assert!(is_temp_root(
            Path::new("/var/folders/xy/T/repo"),
            Some("/var/folders/xy/T"),
            Some("/Users/dev")
        ));
    }

    /// cadence-hooks#1413: a `$TMPDIR` inside home earns no carve-out, since
    /// the session owns everything there. That includes Windows' per-user
    /// temp dir under the profile; only `TMPDIR` is read, and native Windows
    /// leaves it unset.
    #[test]
    fn tmpdir_inside_home_is_not_a_temp_root() {
        assert!(!is_temp_root(
            Path::new("C:/Users/dev/AppData/Local/Temp/repo"),
            Some("C:/Users/dev/AppData/Local/Temp"),
            Some("C:/Users/dev")
        ));
        assert!(!is_temp_root(
            Path::new("/home/dev/tmp/repo"),
            Some("/home/dev/tmp"),
            Some("/home/dev")
        ));
        // Control: a value with home elsewhere is honored. A made-up root, since
        // `/home` is itself a link on macOS and resolves elsewhere.
        assert!(is_temp_root(
            Path::new("/no-such-root/dev/tmp/repo"),
            Some("/no-such-root/dev/tmp"),
            Some("/no-such-root/other")
        ));
    }

    /// cadence-hooks#1413: `path_under_temp_root` never resolves `$TMPDIR`.
    /// The session owns the parent of `$TMPDIR` and can swap it for a link,
    /// or swap an earlier component; neither the link nor its target, nor a
    /// dotted value, reads as temp.
    #[test]
    #[cfg(unix)]
    fn path_under_temp_root_refuses_a_redirected_tmpdir() {
        let scratch = scratch("tmpdir-redirect");
        let target = scratch.path().join("marker-parent");
        let link = scratch.path().join("tmp-link");
        let parent_link = scratch.path().join("parent-link");
        std::fs::create_dir_all(target.join("T")).unwrap();
        for l in [&link, &parent_link] {
            let _ = std::fs::remove_file(l);
        }
        std::os::unix::fs::symlink(&target, &link).unwrap();
        std::os::unix::fs::symlink(&target, &parent_link).unwrap();
        let real = std::fs::canonicalize(&target).unwrap();

        // The last component is the link.
        let link_str = link.to_str().unwrap();
        assert!(!path_under_temp_root(&link.join("x"), Some(link_str), None));
        assert!(!path_under_temp_root(&real.join("x"), Some(link_str), None));
        // An earlier component is the link; the last one is a real dir.
        let via_parent = parent_link.join("T");
        let via_parent_str = via_parent.to_str().unwrap();
        assert!(!path_under_temp_root(
            &via_parent.join("x"),
            Some(via_parent_str),
            None
        ));
        assert!(!path_under_temp_root(
            &real.join("T/x"),
            Some(via_parent_str),
            None
        ));
        // The last components do not exist yet: the swapped parent still counts.
        let missing = parent_link.join("T/not-yet");
        let missing_str = missing.to_str().unwrap();
        assert!(!path_under_temp_root(
            &missing.join("x"),
            Some(missing_str),
            None
        ));
        // A dot segment.
        let dotted = format!("{}/T/..", real.display());
        assert!(!path_under_temp_root(&real.join("x"), Some(&dotted), None));
        // Control: the real directory, spelled physically, is honored.
        let real_t = real.join("T");
        assert!(path_under_temp_root(
            &real_t.join("x"),
            Some(real_t.to_str().unwrap()),
            None
        ));
    }

    // --- is_claude_managed_dir / is_plan_doc_dir ---

    /// cadence-hooks#1842 review: a configured folder that is an in-repo
    /// symlink to the checkout root or to `.git` names no plans folder, so it
    /// cannot exempt the whole repo or `.git/hooks`.
    #[cfg(unix)]
    #[test]
    fn configured_plans_folder_symlinked_to_root_or_git_is_refused() {
        let scratch = scratch("configured-plans-links");
        crate::git_fixtures::init_repo(scratch.path());
        let root = scratch.path();
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::os::unix::fs::symlink(".", root.join("rootlink")).unwrap();
        std::os::unix::fs::symlink(".git", root.join("gitlink")).unwrap();
        for (value, inside) in [
            ("rootlink", root.join("src")),
            ("gitlink", root.join(".git").join("hooks")),
        ] {
            std::fs::write(
                root.join(".claude").join("settings.json"),
                format!(r#"{{"env":{{"CADENCE_PLANS_DIR":"{value}"}}}}"#),
            )
            .unwrap();
            assert!(!is_any_plans_dir(&inside), "{value}: {}", inside.display());
            assert!(!is_any_plans_dir(&root.join(value)), "{value}");
        }
        // Control: a symlink to a real in-repo folder resolves to that folder.
        std::fs::create_dir_all(root.join("Meta").join("plans")).unwrap();
        std::os::unix::fs::symlink("Meta/plans", root.join("planlink")).unwrap();
        std::fs::write(
            root.join(".claude").join("settings.json"),
            r#"{"env":{"CADENCE_PLANS_DIR":"planlink"}}"#,
        )
        .unwrap();
        assert!(is_any_plans_dir(&root.join("Meta").join("plans")));
        assert!(!is_any_plans_dir(&root.join("src")));
    }

    #[test]
    fn configured_plans_folder_is_a_plans_dir() {
        // cadence-hooks#1842: the repo's CADENCE_PLANS_DIR gets the
        // docs/plans carve-out, including a not-yet-created subfolder.
        let scratch = scratch("configured-plans");
        crate::git_fixtures::init_repo(scratch.path());
        let root = scratch.path();
        let plans = root.join("Meta").join("plans");
        std::fs::create_dir_all(&plans).unwrap();
        let other = root.join("src");
        std::fs::create_dir_all(&other).unwrap();
        assert!(!is_any_plans_dir(&plans), "no setting, no carve-out");
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::fs::write(
            root.join(".claude").join("settings.json"),
            r#"{"env":{"CADENCE_PLANS_DIR":"Meta/plans"}}"#,
        )
        .unwrap();
        assert!(is_any_plans_dir(&plans));
        assert!(is_any_plans_dir(&plans.join("new-sub")));
        assert!(!is_any_plans_dir(&other));
        assert!(!is_any_plans_dir(&root.join("Meta")));
        let long = "a".repeat(crate::plans_dir::MAX_SCAN_PLANS_DIR_BYTES + 1);
        for bad in [
            "../Meta/plans",
            "",
            ".",
            "Meta/.git",
            "/abs/plans",
            r"Meta\plans",
            long.as_str(),
        ] {
            std::fs::write(
                root.join(".claude").join("settings.json"),
                serde_json::json!({"env": {"CADENCE_PLANS_DIR": bad}}).to_string(),
            )
            .unwrap();
            assert!(!is_configured_plans_dir(&plans), "{bad:?}");
        }
    }

    #[test]
    fn claude_worktree_dir_is_managed() {
        assert!(is_claude_managed_dir(Path::new(
            "/Users/x/repo/.claude/worktrees/feat-foo"
        )));
    }

    #[test]
    fn plain_repo_dir_is_not_managed() {
        assert!(!is_claude_managed_dir(Path::new("/Users/x/repo/src")));
    }

    #[test]
    fn docs_plans_dir_is_plan_doc() {
        assert!(is_plan_doc_dir(Path::new("/Users/x/repo/docs/plans")));
    }

    #[test]
    fn plain_repo_dir_is_not_plan_doc() {
        assert!(!is_plan_doc_dir(Path::new("/Users/x/repo/src")));
    }

    // --- should_block (pure decision) ---

    #[test]
    fn primary_branch_mode_blocks() {
        assert!(should_block(true, false, false, false, false));
    }

    #[test]
    fn worktree_allows() {
        assert!(!should_block(false, false, false, false, false));
    }

    #[test]
    fn allow_main_repo_allows() {
        assert!(!should_block(true, true, false, false, false));
    }

    #[test]
    fn kill_switch_allows() {
        assert!(!should_block(true, false, true, false, false));
    }

    #[test]
    fn temp_root_allows() {
        assert!(!should_block(true, false, false, true, false));
    }

    #[test]
    fn snoozed_allows() {
        assert!(!should_block(true, false, false, false, true));
    }

    // --- is_snoozed_now ---

    fn init_repo() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let ok = std::process::Command::new("git")
            .arg("-C")
            .arg(tmp.path())
            .args(["init", "-q"])
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git init failed");
        tmp
    }

    #[test]
    fn unreadable_marker_is_not_snoozed() {
        let tmp = init_repo();
        assert!(!is_snoozed_now(tmp.path()));
    }

    #[test]
    fn non_repo_dir_is_not_snoozed() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(!is_snoozed_now(tmp.path()));
    }

    #[test]
    fn future_marker_is_snoozed() {
        let tmp = init_repo();
        let repo = tmp.path();
        let path = enforce_worktree_marker_path_for(repo).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, format!("{}\n", now_epoch() + 3600)).unwrap();
        assert!(is_snoozed_now(repo));
    }

    #[test]
    fn expired_marker_is_not_snoozed() {
        let tmp = init_repo();
        let repo = tmp.path();
        let path = enforce_worktree_marker_path_for(repo).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "100\n").unwrap();
        assert!(!is_snoozed_now(repo));
    }

    // --- would_block_here ---
    //
    // A tempdir-based fixture would trip `is_temp_root`'s own exemption and
    // false-allow every case (the documented Scratch/E2E gotcha) — these
    // fixtures live under `target/`, a non-temp root, using the same
    // `Scratch` fixture `enforce_worktree`'s own tests do (both now the one
    // promoted into this crate's own `crate::git_fixtures`).

    /// This module's own `target/`-relative scratch root — `env!` resolves at
    /// THIS call site, so `Scratch` still lands fixtures under
    /// `crates/core/../../target/core-worktree-scratch`, exactly where the
    /// pre-promotion in-module helper put them.
    fn scratch_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/core-worktree-scratch")
    }

    /// Thin wrapper binding [`crate::git_fixtures::Scratch::new`] to this
    /// module's own `scratch_root()`.
    fn scratch(tag: &str) -> crate::git_fixtures::Scratch {
        crate::git_fixtures::Scratch::new(&scratch_root(), tag)
    }

    // `would_block_here` reads real process env (`CADENCE_ALLOW_MAIN`,
    // `CADENCE_NO_ENFORCE_WORKTREE`), which a caller's own environment may
    // already set (e.g. a session-wide `CADENCE_ALLOW_MAIN=true`) — clear
    // both for the one test that asserts a block actually fires, serialized
    // against any other env-mutating test in this module.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn primary_checkout_would_block() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let scratch = scratch("would-block");
        crate::git_fixtures::init_repo(scratch.path());
        // SAFETY: serialized via ENV_LOCK; no other test in this module reads
        // these vars concurrently.
        let prev_allow = std::env::var("CADENCE_ALLOW_MAIN").ok();
        let prev_kill = std::env::var("CADENCE_NO_ENFORCE_WORKTREE").ok();
        unsafe {
            std::env::remove_var("CADENCE_ALLOW_MAIN");
            std::env::remove_var("CADENCE_NO_ENFORCE_WORKTREE");
        }
        let result = would_block_here(scratch.path());
        unsafe {
            match prev_allow {
                Some(v) => std::env::set_var("CADENCE_ALLOW_MAIN", v),
                None => std::env::remove_var("CADENCE_ALLOW_MAIN"),
            }
            match prev_kill {
                Some(v) => std::env::set_var("CADENCE_NO_ENFORCE_WORKTREE", v),
                None => std::env::remove_var("CADENCE_NO_ENFORCE_WORKTREE"),
            }
        }
        assert!(result, "primary checkout blocks with no env exemption");
    }

    #[test]
    fn configured_plans_folder_would_not_block() {
        // cadence-hooks#1842: would_block_here takes the configured plans
        // folder carve-out; another folder in the same primary still blocks.
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let scratch = scratch("would-block-configured-plans");
        crate::git_fixtures::init_repo(scratch.path());
        let plans = scratch.path().join("Meta").join("plans");
        let other = scratch.path().join("src");
        std::fs::create_dir_all(&plans).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::create_dir_all(scratch.path().join(".claude")).unwrap();
        std::fs::write(
            scratch.path().join(".claude").join("settings.json"),
            r#"{"env":{"CADENCE_PLANS_DIR":"Meta/plans"}}"#,
        )
        .unwrap();
        let prev_allow = std::env::var("CADENCE_ALLOW_MAIN").ok();
        let prev_kill = std::env::var("CADENCE_NO_ENFORCE_WORKTREE").ok();
        // SAFETY: serialized via ENV_LOCK, as in primary_checkout_would_block.
        unsafe {
            std::env::remove_var("CADENCE_ALLOW_MAIN");
            std::env::remove_var("CADENCE_NO_ENFORCE_WORKTREE");
        }
        let (in_plans, in_other) = (would_block_here(&plans), would_block_here(&other));
        unsafe {
            match prev_allow {
                Some(v) => std::env::set_var("CADENCE_ALLOW_MAIN", v),
                None => std::env::remove_var("CADENCE_ALLOW_MAIN"),
            }
            match prev_kill {
                Some(v) => std::env::set_var("CADENCE_NO_ENFORCE_WORKTREE", v),
                None => std::env::remove_var("CADENCE_NO_ENFORCE_WORKTREE"),
            }
        }
        assert!(in_other, "control: another folder in the primary blocks");
        assert!(!in_plans, "the configured plans folder does not");
    }

    #[test]
    fn linked_worktree_does_not_block() {
        let scratch = scratch("would-block-wt");
        crate::git_fixtures::init_repo(scratch.path());
        let wt = scratch.path().join("wt");
        let ok = std::process::Command::new("git")
            .arg("-C")
            .arg(scratch.path())
            .args([
                "worktree",
                "add",
                "-q",
                &wt.to_string_lossy(),
                "-b",
                "feat/x",
            ])
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git worktree add failed");
        assert!(!would_block_here(&wt));
    }

    #[test]
    fn claude_managed_subdir_does_not_block() {
        let scratch = scratch("would-block-claude");
        crate::git_fixtures::init_repo(scratch.path());
        let claude_dir = scratch.path().join(".claude").join("worktrees").join("x");
        std::fs::create_dir_all(&claude_dir).unwrap();
        assert!(!would_block_here(&claude_dir));
    }

    #[test]
    fn plan_doc_subdir_does_not_block() {
        let scratch = scratch("would-block-plans");
        crate::git_fixtures::init_repo(scratch.path());
        let plans_dir = scratch.path().join("docs").join("plans");
        std::fs::create_dir_all(&plans_dir).unwrap();
        assert!(!would_block_here(&plans_dir));
    }

    #[test]
    fn non_repo_dir_does_not_block() {
        let scratch = scratch("would-block-non-repo");
        // A bare scratch dir is NOT repo-less: it sits under the crate's own
        // `target/`, so repo resolution walks up to the enclosing checkout —
        // whose `.git` is a dir on a primary clone (CI) but a file in a
        // linked/detached worktree (local verify). Pin the dir to "no repo
        // resolvable" with a dead gitdir pointer so the None branch is what's
        // tested on every platform.
        std::fs::write(scratch.path().join(".git"), "gitdir: /nonexistent\n").unwrap();
        assert!(!would_block_here(scratch.path()));
    }
}
