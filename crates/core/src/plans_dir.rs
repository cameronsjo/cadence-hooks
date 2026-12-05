//! The repo's own plans folder, `CADENCE_PLANS_DIR` (cameronsjo/cadence#2153).
//!
//! One validator for the setting, shared by the plan readers in the session
//! crate and the plans-folder carve-outs in [`crate::worktree`] and the
//! frontmatter validator (cadence-hooks#1842), so the folder a reader scans and
//! the folder a guard exempts are the same folder, checked the same way.

use std::path::{Path, PathBuf};

/// The repo settings key naming the repo's plans folder: a path RELATIVE to the
/// checkout root, read from the repo's `.claude/settings*.json` `env` block
/// through [`crate::config::repo_env_flag`]. An empty value opts the repo out
/// of in-repo plan writes.
pub const PLANS_DIR_KEY: &str = "CADENCE_PLANS_DIR";

/// The configured plans folder of the checkout at `repo_root`, relative to it
/// and `/`-joined, or `None` when the repo names none or the value is refused.
///
/// The repo's own settings are read first, then, when they don't answer and
/// `session_root` is an absolute path in a checkout of which `repo_root` is a
/// linked worktree, that checkout's settings (an untracked
/// `settings.local.json` lives only where it was written). The value must be
/// [`is_plain_relative`] and at most [`MAX_SCAN_PLANS_DIR_BYTES`], and is
/// reported by its real path inside the checkout
/// ([`real_folder_in_checkout`]): a spelling through an in-repo symlink, or in
/// another letter case on a case-insensitive filesystem, resolves to the
/// folder git tracks, and a link to the checkout root or to `.git` is refused.
pub fn configured_plans_dir(repo_root: &Path, session_root: Option<&Path>) -> Option<String> {
    let session_root = session_root.filter(|p| p.is_absolute());
    std::iter::once(repo_root.to_path_buf())
        .chain(std::iter::from_fn({
            let mut done = false;
            move || {
                if std::mem::replace(&mut done, true) {
                    return None;
                }
                session_root
                    .and_then(|v| crate::gitstate::GitState::resolve(v).map(|s| s.repo_root))
                    .filter(|session| linked_worktree_of(repo_root, session).is_some())
            }
        }))
        .find_map(|d| crate::config::repo_env_flag(&d, PLANS_DIR_KEY))
        .filter(|rel| is_plain_relative(rel))
        .map(|rel| {
            Path::new(&rel)
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(name) => name.to_str(),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/")
        })
        .filter(|rel| rel.len() <= MAX_SCAN_PLANS_DIR_BYTES)
        .and_then(|rel| real_folder_in_checkout(repo_root, &rel))
}

/// [`configured_plans_dir`] with the session root taken from
/// `CLAUDE_PROJECT_DIR` (absolute values only), as the plan writer reads it.
pub fn configured_plans_dir_from_env(repo_root: &Path) -> Option<String> {
    let session_root = std::env::var_os("CLAUDE_PROJECT_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());
    configured_plans_dir(repo_root, session_root.as_deref())
}

/// The longest configured plans folder a reader accepts, in bytes. The name
/// is repo-authored and lands in SessionStart context, which is kept to short
/// lines, so a longer value falls back to `docs/plans` (the same 120 bytes
/// `identity::MAX_FIELD_DISPLAY` allows any other repo-authored field).
pub const MAX_SCAN_PLANS_DIR_BYTES: usize = 120;

/// Is `relative` a plain relative path, made only of ordinary components with
/// at least one of them? Absolute paths, `..`, and an empty or `.`-only value
/// are refused before anything touches the filesystem. So is any `\\`, on
/// every platform: it is a separator on Windows and a literal elsewhere, so a
/// value that means one path on one machine means another on the next. A
/// `.git` component (any case) is refused too: plans never go in git's own
/// directory. Every component is also held to [`is_plain_path_name`]'s
/// charset (cadence-hooks#1254): the value comes from a repo's committed
/// settings, the hook creates the directory, and the path is echoed into the
/// nudge, so a newline or other control byte in it is prompt injection.
pub fn is_plain_relative(relative: &str) -> bool {
    use std::path::Component;
    if relative.contains('\\') {
        return false;
    }
    let path = Path::new(relative);
    let mut normal = 0;
    for component in path.components() {
        match component {
            Component::Normal(name) if name.eq_ignore_ascii_case(".git") => return false,
            Component::Normal(name) if !name.to_str().is_some_and(is_plain_path_name) => {
                return false;
            }
            Component::Normal(_) => normal += 1,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    normal > 0
}

/// One path component a plans dir or an adopted plan file may use: non-empty
/// and made only of `[A-Za-z0-9._-]` (cadence-hooks#1254).
pub fn is_plain_path_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `<root>/<relative>` as the folder's real path relative to `root`, the
/// path the writer saves under and git tracks: the nearest existing ancestor
/// is resolved (symlinks, letter case) and the parts that don't exist yet are
/// kept as written. `None` when it resolves outside `root`, or when the real
/// path is over the length cap or uses a character other than the setting's
/// charset plus a space (a vault folder like `Second Brain` is common, and
/// the writer saves there). Nothing is created.
pub fn real_folder_in_checkout(root: &Path, relative: &str) -> Option<String> {
    let canonical_root = root.canonicalize().ok()?;
    let target = root.join(relative);
    // `symlink_metadata`, not `exists`: a broken in-repo link counts as
    // existing, so its canonicalize fails and the setting is refused rather
    // than read through the link later.
    let existing = target
        .ancestors()
        .find(|a| std::fs::symlink_metadata(a).is_ok())?;
    let missing = target.strip_prefix(existing).ok()?.to_path_buf();
    let real = existing.canonicalize().ok()?.join(missing);
    let rel = real.strip_prefix(&canonical_root).ok()?;
    let joined = rel
        .components()
        .map(|c| match c {
            std::path::Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?
        .join("/");
    let printable = joined.split('/').all(|part| {
        !part.is_empty()
            && part.trim() == part
            && part != ".."
            && !part.eq_ignore_ascii_case(".git")
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' '))
    });
    (printable && joined.len() <= MAX_SCAN_PLANS_DIR_BYTES).then_some(joined)
}

/// The checkout root of `cwd` when it is a LINKED worktree of the same
/// repository as `root_repo` (same git common dir). `None` otherwise. A `cwd`
/// in a different repository is not evidence of anything.
pub fn linked_worktree_of(cwd: &Path, root_repo: &Path) -> Option<PathBuf> {
    use crate::gitstate::GitState;
    let here = GitState::resolve(cwd)?;
    if !here.is_linked() {
        return None;
    }
    let root = GitState::resolve(root_repo)?;
    (here.git_common_dir == root.git_common_dir).then_some(here.repo_root)
}
