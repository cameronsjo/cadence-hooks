//! Facts about where content is going, kept out of the scan engine.
//!
//! Three questions the guard asks that the term list cannot answer:
//!
//! - **Can this Write leave the machine by itself?** ([`is_provably_local`],
//!   cameronsjo/cadence#1708, after cameronsjo/cadence-hooks#1013, #716, #603.)
//! - **Which repo does this command post to?** ([`post_targets`] and the two
//!   verdicts built on it: [`shared_destination`] for `destinations`-scoped
//!   allows, #630, and [`all_owned`] for the harness-vocabulary downgrade,
//!   #684.)
//! - **Does this body carry a wall of pasted output?** ([`longest_fence`],
//!   #974.)
//!
//! Every function fails toward the stricter outcome: an unreadable target is
//! `None`, and a `None` never excuses anything.

use super::is_external_post;
use cadence_hooks_core::config::{self, AllowEntry};
use cadence_hooks_core::gh_bodies::parse_gh_api;
use cadence_hooks_core::paths;
use cadence_hooks_core::shell::{
    GhRepoFlag, command_segments, command_word, executable_tokens, gh_command_path, gh_repo_flags,
    gh_selector_url_targets, git_command, host_and_repo_from_url, parse_gh_repo_value,
    peel_command_runners, skip_git_global_options, unescape_word,
};
use std::path::{Component, Path, PathBuf};

/// Is `file_path` provably local: inside a fixed local config or temp location
/// ([`in_local_location`]), and outside every version-controlled work tree,
/// every synced tree and every network mount?
///
/// Such a file cannot leave the machine by itself. For code and config the
/// caller skips the identity pass on it (cameronsjo/cadence#1708; this
/// generalizes the temp-root code exemption of #1013, #716, #603); a prose
/// draft keeps the pass ([`is_prose_draft`]) and warns ([`is_local_note`]),
/// because some posts read a file in ways the post-time scan does not follow.
///
/// All of these must hold, or the write is scanned as before:
///
/// - the path is non-empty, absolute, and carries no `..` component (an MCP
///   write has no path and is always scanned);
/// - the resolved path sits in a fixed local location: a dotfile directly in
///   the home directory, `~/.ssh/config` (that file only), `~/.config`,
///   `~/.local`, `~/.cache`, or a system temp dir. Everything else is
///   scanned, so a sync folder this code has never heard of
///   (`Dropbox (<team>)`, `Insync`, `Sync`) is scanned too
///   (cameronsjo/cadence-hooks#1429). The checks below still apply inside
///   those locations;
/// - every symlink on the way resolves: a dangling link (to the file or to a
///   directory above it) means the write lands wherever the link points, which
///   may be a work tree that does not hold the file yet;
/// - no ancestor of the resolved path holds a `.git` entry of any kind
///   (directory, linked-worktree file, or link), whether the file is tracked,
///   untracked or ignored: a file in a checkout can be committed or
///   force-added, and the post-time scan does not see commits' file content;
/// - the file, if it exists, has no second hard link, which could sit in a
///   work tree;
/// - no ancestor of the resolved path holds another version-control marker
///   (`.jj`, `.hg`, `.sl`, `.svn`, and the rest of `REPO_MARKERS`): those
///   push file content too;
/// - no component of the given or resolved path names a cloud-sync tree
///   ([`paths::cloud_sync_marker`]), no ancestor is a File Provider root, and
///   the file system is local ([`paths::syncs_or_mounts_remotely`]): a synced
///   or remote file leaves with no post;
/// - every lookup on the way answers. A permission error or any other failure
///   to read whether a `.git` is there means "cannot tell", which scans.
///
/// The residuals: a later `cp`, `git add` of a copy, or `chezmoi add` can bring
/// the text into a repo with no Edit call; a file written before a `git init`
/// in the same directory was judged with no repo there; and a repo whose work
/// tree is set elsewhere (a bare-repo dotfiles setup,
/// `--git-dir=~/.dotfiles --work-tree=~`, or any `core.worktree` repo) has no
/// `.git` above the files it tracks. An app that syncs its own settings
/// from an allowed location (an editor's settings sync under `~/.config`) is
/// a fourth. The leak-ledger scan is the net for all four.
pub(super) fn is_provably_local(file_path: Option<&str>) -> bool {
    is_provably_local_in(file_path, &LocalRoots::current())
}

/// Is this a prose draft whose write stays on this machine, so a term in it
/// warns instead of blocking? True for a draft proven local
/// ([`is_provably_local`]) with no `herdr-worker-*` folder in its given or
/// resolved path: a worker's brief can be read by another vendor's agent, and
/// its folder does not say which (cameronsjo/cadence-hooks#1875). A patch file
/// blocks too, also through a link: it exists to enter a repo, where file
/// content is not scanned.
pub(super) fn is_local_note(file_path: Option<&str>) -> bool {
    let in_worker_dir = |p: &Path| {
        p.parent().is_some_and(|dir| {
            dir.components().any(|c| {
                c.as_os_str()
                    .to_str()
                    .is_none_or(|name| name.starts_with("herdr-worker-"))
            })
        })
    };
    let is_patch = |p: &Path| {
        p.extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|e| ["patch", "diff", "mbox"].contains(&e.to_ascii_lowercase().as_str()))
    };
    is_prose_draft(file_path)
        && is_provably_local(file_path)
        && file_path.map(Path::new).is_some_and(|p| {
            let warns = |p: &Path| !in_worker_dir(p) && !is_patch(p);
            warns(p) && resolve_deepest(p).is_some_and(|r| warns(&r))
        })
}

/// Is `path` a file in a system temp dir, with every other condition
/// [`is_provably_local`] sets (resolved links, no repo, no sync or mount)?
pub(crate) fn is_local_temp_file(path: &str) -> bool {
    let roots = LocalRoots {
        home: None,
        system_temp: true,
    };
    is_provably_local_in(Some(path), &roots)
}

/// [`is_provably_local`] against explicit roots, so tests can place a home
/// directory outside the system temp dirs.
fn is_provably_local_in(file_path: Option<&str>, roots: &LocalRoots) -> bool {
    let Some(raw) = file_path.filter(|p| !p.is_empty()) else {
        return false;
    };
    let path = Path::new(raw);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    let Some(resolved) = resolve_deepest(path) else {
        return false;
    };
    if !in_local_location(&resolved, roots) {
        return false;
    }
    // Defence in depth inside the allowed locations.
    if paths::cloud_sync_marker(path).is_some() || paths::cloud_sync_marker(&resolved).is_some() {
        return false;
    }
    let Some(dir) = resolved.parent() else {
        return false;
    };
    // Cheapest first: most files are in a repo, and the walk ends there.
    dir.ancestors().all(|d| holds_no_repo(d) == Some(true))
        && has_one_name(&resolved)
        // The file itself when it exists: a file can be mounted on its own.
        && paths::syncs_or_mounts_remotely(&resolved) == Some(false)
}

/// Directories under the home directory that hold only local config, state
/// and cache (the XDG base directories).
const LOCAL_HOME_DIRS: &[&str] = &[".config", ".local", ".cache"];

/// Where [`in_local_location`] looks: the canonical home directory, and
/// whether the system temp dirs count.
struct LocalRoots {
    home: Option<PathBuf>,
    system_temp: bool,
}

impl LocalRoots {
    /// Neither root comes from the environment. A repo's settings `env` block
    /// reaches hooks, so a `HOME` or `TMPDIR` pointed at a synced folder would
    /// exempt it: the home directory comes from the account database, and the
    /// temp dirs are fixed paths. (`core::worktree`'s temp roots read
    /// `TMPDIR`, so they are not reused here.)
    fn current() -> Self {
        #[cfg(test)]
        if let Some(home) = test_seam::HOME.with(|h| h.borrow().clone()) {
            return Self {
                home: home.canonicalize().ok(),
                system_temp: test_seam::SYSTEM_TEMP.with(|t| t.get()),
            };
        }
        Self {
            home: paths::account_home().and_then(|h| h.canonicalize().ok()),
            system_temp: true,
        }
    }
}

/// A per-thread stand-in for the account home, so guard-level tests can place
/// a fake home without touching the real one.
#[cfg(test)]
pub(super) mod test_seam {
    use std::cell::{Cell, RefCell};
    #[cfg(unix)]
    use std::path::Path;
    use std::path::PathBuf;

    thread_local! {
        pub(super) static HOME: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        pub(super) static SYSTEM_TEMP: Cell<bool> = const { Cell::new(true) };
    }

    /// Run `f` with `home` as the account home on this thread.
    // Unix-only: every caller is a unix-gated test, so on Windows it is dead
    // code and `-D warnings` fails the clippy leg.
    #[cfg(unix)]
    pub(in crate::redact_external_content) fn with_home<R>(
        home: &Path,
        f: impl FnOnce() -> R,
    ) -> R {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                HOME.with(|h| *h.borrow_mut() = None);
            }
        }
        HOME.with(|h| *h.borrow_mut() = Some(home.to_path_buf()));
        let _reset = Reset;
        f()
    }

    /// [`with_home`] with the temp dirs not counted as local, as for a real
    /// home. A fake home sits in a temp dir, so without this every file in it
    /// is local by the temp rule, whichever home folder it is in.
    #[cfg(unix)]
    pub(in crate::redact_external_content) fn with_home_outside_temp<R>(
        home: &Path,
        f: impl FnOnce() -> R,
    ) -> R {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                SYSTEM_TEMP.with(|t| t.set(true));
            }
        }
        SYSTEM_TEMP.with(|t| t.set(false));
        let _reset = Reset;
        with_home(home, f)
    }
}

/// The OpenSSH client config, relative to the home directory. The one file
/// outside the [`in_local_location`] dotfile and XDG rules that is exempt
/// (cameronsjo/cadence-hooks#1431 scanned it; the operator ruled it local).
/// Only this exact path: not `~/.ssh/config.d/…`, not another file in
/// `~/.ssh`, and not the AWS or Kubernetes configs, which stay scanned.
const SSH_CLIENT_CONFIG: &str = ".ssh/config";

/// Is `file_path` the account's `~/.ssh/config`, judged on the resolved path?
///
/// The same resolution [`is_provably_local`] uses: absolute, no `..`, every
/// symlink resolved. So `~/.ssh/../.aws/config` is refused, and a
/// `~/.ssh/config` that is a link into a repo or a sync folder resolves there
/// and is not this file. It does not answer whether the file is local; the
/// caller still requires [`is_provably_local`].
pub(super) fn is_ssh_client_config(file_path: Option<&str>) -> bool {
    is_ssh_client_config_in(file_path, &LocalRoots::current())
}

fn is_ssh_client_config_in(file_path: Option<&str>, roots: &LocalRoots) -> bool {
    let (Some(raw), Some(home)) = (file_path.filter(|p| !p.is_empty()), roots.home.as_ref()) else {
        return false;
    };
    let path = Path::new(raw);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    resolve_deepest(path).is_some_and(|resolved| resolved == home.join(SSH_CLIENT_CONFIG))
}

/// Is the resolved path in one of the fixed local locations: a dotfile
/// directly in the home directory, `~/.ssh/config` ([`SSH_CLIENT_CONFIG`]), a
/// file under [`LOCAL_HOME_DIRS`], or a file under a system temp dir?
///
/// An allowlist, because a list of sync folders is never complete
/// (cameronsjo/cadence-hooks#1429).
fn in_local_location(resolved: &Path, roots: &LocalRoots) -> bool {
    let strictly_under = |root: &Path| {
        resolved
            .strip_prefix(root)
            .is_ok_and(|rest| rest.components().next().is_some())
    };
    if let Some(home) = &roots.home {
        let dotfile = resolved.parent() == Some(home.as_path())
            && resolved
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|n| n.len() > 1 && n.starts_with('.'));
        if dotfile
            || resolved == home.join(SSH_CLIENT_CONFIG)
            || LOCAL_HOME_DIRS
                .iter()
                .any(|d| strictly_under(&home.join(d)))
        {
            return true;
        }
    }
    if !roots.system_temp {
        return false;
    }
    if ["/tmp", "/private/tmp"]
        .iter()
        .any(|t| strictly_under(Path::new(t)))
    {
        return true;
    }
    // macOS per-user temp: /var/folders/<xx>/<id>/T/…, reached as /private/var.
    // Elsewhere the path means nothing, so it is not a temp dir there.
    cfg!(target_os = "macos")
        && ["/var/folders", "/private/var/folders"].iter().any(|root| {
            resolved.strip_prefix(root).is_ok_and(|rest| {
                let mut parts = rest.components();
                matches!(
                    (parts.next(), parts.next(), parts.next(), parts.next()),
                    (Some(_), Some(_), Some(t), Some(_)) if t.as_os_str() == "T"
                )
            })
        })
}

/// The writing session's canonical working directory, when `file_path` is a
/// file the term source's `scratch_cwd` allows may judge: provably local
/// ([`is_provably_local`]) AND inside the harness's per-user scratch tree
/// ([`in_harness_scratch`]). `None` otherwise, and for a `cwd` that is
/// absent, relative or does not resolve: each leaves the file judged on its
/// own path alone.
///
/// The scratch tree, not every temp location: a file in shared `/tmp` or
/// `~/.cache` can be picked up and posted by a session working somewhere
/// else, while the per-user tree is private to the account. `cwd` is the
/// payload's, which follows the session's `cd`: a session that moves into an
/// allowed directory gains its scope from then on. That is the accident
/// threat model (ADR-0003); the post that publishes the draft is scanned
/// against its own destination.
pub(super) fn scratch_draft_cwd(file_path: Option<&str>, cwd: Option<&str>) -> Option<PathBuf> {
    scratch_draft_cwd_in(file_path, cwd, &LocalRoots::current())
}

fn scratch_draft_cwd_in(
    file_path: Option<&str>,
    cwd: Option<&str>,
    roots: &LocalRoots,
) -> Option<PathBuf> {
    if !is_provably_local_in(file_path, roots) {
        return None;
    }
    let resolved = resolve_deepest(Path::new(file_path?))?;
    if !in_harness_scratch(&resolved, roots.home.as_deref()?) {
        return None;
    }
    let cwd = Path::new(cwd.filter(|c| !c.is_empty())?);
    if !cwd.is_absolute() {
        return None;
    }
    cwd.canonicalize().ok()
}

/// Is the resolved path strictly inside `/private/tmp/claude-<uid>` or
/// `/tmp/claude-<uid>`, the per-user tree Claude Code keeps its session
/// scratchpads in? `<uid>` is the owner of the account home, and the tree
/// must be a real directory that account owns with no group or other access
/// (mode `0700`): a tree another account made, or one others can enter, is
/// not private and earns nothing.
#[cfg(unix)]
fn in_harness_scratch(resolved: &Path, home: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(home_meta) = home.metadata() else {
        return false;
    };
    let uid = home_meta.uid();
    let name = format!("claude-{uid}");
    ["/private/tmp", "/tmp"].iter().any(|t| {
        let root = Path::new(t).join(&name);
        resolved
            .strip_prefix(&root)
            .is_ok_and(|rest| rest.components().next().is_some())
            && root
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_dir() && m.uid() == uid && m.mode() & 0o077 == 0)
    })
}

#[cfg(not(unix))]
fn in_harness_scratch(_resolved: &Path, _home: &Path) -> bool {
    false
}

/// The harness scratch root for this account, when it exists in the shape
/// [`in_harness_scratch`] accepts. Tests place fixtures under it, and skip
/// (saying why) where it is absent.
#[cfg(all(test, unix))]
pub(super) fn harness_scratch_root() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let home = cadence_hooks_core::paths::account_home()?
        .canonicalize()
        .ok()?;
    let uid = home.metadata().ok()?.uid();
    let root = Path::new("/tmp")
        .join(format!("claude-{uid}"))
        .canonicalize()
        .ok()?;
    in_harness_scratch(&root.join("probe"), &home).then_some(root)
}

/// Does a scratch directory count as a system temp dir? Tests that expect an
/// exemption for a `tempfile` path use this to skip, saying why, under a
/// `TMPDIR` elsewhere (`/run/user/…`, `~/tmp`).
#[cfg(test)]
pub(super) fn scratch_counts_as_system_temp(dir: &Path) -> bool {
    let roots = LocalRoots {
        home: None,
        system_temp: true,
    };
    dir.canonicalize()
        .is_ok_and(|d| in_local_location(&d.join("probe"), &roots))
}

/// Is `path` absent, or a file with no second hard link? A second link may
/// sit in a work tree, and an in-place write changes both.
fn has_one_name(path: &Path) -> bool {
    match path.symlink_metadata() {
        #[cfg(unix)]
        Ok(meta) => {
            use std::os::unix::fs::MetadataExt;
            meta.nlink() <= 1
        }
        #[cfg(not(unix))]
        Ok(_) => false,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Entries that make their parent a version-controlled work tree: git, and
/// the tools that push file content much as git does.
const REPO_MARKERS: &[&str] = &[
    ".git",
    ".jj",
    ".hg",
    ".sl",
    ".svn",
    ".bzr",
    ".pijul",
    "_darcs",
    ".fslckout",
    "_FOSSIL_",
    "CVS",
];

/// `Some(true)` when `dir` provably has no repo marker, `Some(false)` when it
/// has one, `None` when a lookup fails for any reason but absence.
///
/// `symlink_metadata`, not `exists`: `exists` reads a permission error as
/// "absent" and follows a dangling `.git` link to "absent", and either would
/// excuse a file that sits in a work tree.
fn holds_no_repo(dir: &Path) -> Option<bool> {
    for marker in REPO_MARKERS {
        match dir.join(marker).symlink_metadata() {
            Ok(_) => return Some(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    Some(true)
}

/// Is `file_path` anything but code or config? Prose is what a post reads
/// through `--body "$(cat F)"`, `git commit -m "$(cat F)"` or `cat F | …
/// --body-file -`, none of which the post-time scan follows, so it keeps the
/// Write scan outside a work tree too. Only a name this function knows as
/// code or config is exempt: a dotfile with no other dot (`.zshrc`), or a
/// code or config extension. Everything else, including `.md`, `.msg`, a bare
/// `/tmp/body`, a hidden `.pr-body.md` and a `notes.md.bak`, reads as a draft,
/// as does no path at all.
pub(super) fn is_prose_draft(file_path: Option<&str>) -> bool {
    let Some(name) = file_path
        .map(Path::new)
        .and_then(Path::file_name)
        .and_then(std::ffi::OsStr::to_str)
    else {
        return true;
    };
    let stem = name.strip_prefix('.').unwrap_or(name);
    let Some((_, ext)) = stem.rsplit_once('.') else {
        // `.zshrc` is config; a bare `body` or `draft` is prose.
        return !name.starts_with('.');
    };
    !CODE_OR_CONFIG_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
}

/// Extensions [`is_prose_draft`] reads as code or config.
const CODE_OR_CONFIG_EXTENSIONS: &[&str] = &[
    "sh", "bash", "zsh", "fish", "ps1", "py", "rb", "pl", "lua", "js", "mjs", "cjs", "ts", "mts",
    "cts", "jsx", "tsx", "go", "rs", "c", "h", "cc", "cpp", "hpp", "java", "kt", "swift", "cs",
    "php", "sql", "vim", "el", "nix", "toml", "yaml", "yml", "json", "jsonc", "json5", "ini",
    "conf", "cfg", "plist", "xml", "env", "lock", "tmpl", "service", "desktop",
];

/// Canonicalize the deepest existing ancestor of `path` and re-append the rest.
///
/// `None` when the answer is unknown: a component that is a symlink but does
/// not resolve (the write would follow it somewhere this cannot see), or any
/// lookup that fails for a reason other than the component being absent.
fn resolve_deepest(path: &Path) -> Option<PathBuf> {
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    let mut cur = path;
    loop {
        match cur.canonicalize() {
            Ok(real) => return Some(tail.iter().rev().fold(real, |acc, part| acc.join(part))),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return None,
            Err(_) => {}
        }
        match cur.symlink_metadata() {
            Ok(meta) if meta.file_type().is_symlink() => return None,
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return None,
            _ => {}
        }
        tail.push(cur.file_name()?);
        cur = cur.parent()?;
    }
}

/// Length of the longest fenced code block in `text`, in content lines.
///
/// CommonMark fences: an opener of three or more backticks or tildes indented
/// at most three spaces; a closer of the same character, at least as long, with
/// nothing else on the line. An unclosed fence runs to the end of the text.
pub(super) fn longest_fence(text: &str) -> usize {
    let mut longest = 0;
    let mut open: Option<(char, usize, usize)> = None; // (char, len, lines so far)
    for line in text.lines() {
        let indent = line.len() - line.trim_start_matches(' ').len();
        let body = line.trim_start_matches(' ');
        let fence = body
            .chars()
            .next()
            .filter(|c| (*c == '`' || *c == '~') && indent <= 3)
            .map(|c| (c, body.chars().take_while(|x| *x == c).count()))
            .filter(|(_, n)| *n >= 3);
        match (&mut open, fence) {
            (Some((c, len, lines)), Some((fc, fl)))
                if fc == *c && fl >= *len && body[fl..].trim().is_empty() =>
            {
                longest = longest.max(*lines);
                open = None;
            }
            (Some((_, _, lines)), _) => *lines += 1,
            (None, Some((fc, fl))) => {
                // A backtick fence's info string may not contain a backtick.
                if fc == '~' || !body[fl..].contains('`') {
                    open = Some((fc, fl, 0));
                }
            }
            (None, None) => {}
        }
    }
    if let Some((_, _, lines)) = open {
        longest = longest.max(lines);
    }
    longest
}

/// One resolved post target: `(host, "owner/repo")`, lowercase.
pub(super) type Target = (String, String);

/// The repo each posting segment of `command` targets, one entry per target
/// of each segment [`is_external_post`] accepts; `None` where it cannot be
/// read with certainty.
///
/// Read with certainty: a `gh pr|issue|release|discussion` verb takes any PR
/// or issue URL selector argument first (cameronsjo/cadence-hooks#1529: gh
/// ignores `-R`, `GH_REPO`, and the checkout when a URL selector is given),
/// else its `-R`/`--repo` (a single agreeing reading), else `GH_REPO`, else
/// the origin of `base_dir`; a plain `git commit` takes that origin.
/// Everything else is `None` — `gh api` (its path names the repo), gists
/// (user-level), `tea`, a `git -C …`, a command that sets `GH_REPO=` inline,
/// a value gh may or may not have used, and a checkout with an `upstream`
/// remote (`gh pr create` there posts to the upstream, not the fork's origin).
pub(super) fn post_targets(command: &str, base_dir: &str) -> Vec<Option<Target>> {
    let mut origin: Option<Option<Target>> = None;
    let mut origin_of = || -> Option<Target> {
        origin
            .get_or_insert_with(|| {
                let remotes = git_command(base_dir, &["remote"])?;
                if remotes.lines().any(|r| r.trim() == "upstream") {
                    return None;
                }
                let url = git_command(base_dir, &["remote", "get-url", "origin"])?;
                let (host, repo) = host_and_repo_from_url(&url)?;
                Some((host.to_ascii_lowercase(), repo.to_ascii_lowercase()))
            })
            .clone()
    };
    let dh = config::default_host();
    let mut out = Vec::new();
    for segment in command_segments(command) {
        if !is_external_post(&segment) {
            continue;
        }
        if segment.contains("GH_REPO") {
            out.push(None);
            continue;
        }
        let tokens = executable_tokens(&segment);
        let argv = peel_command_runners(&tokens);
        let Some(head) = argv.first() else {
            out.push(None);
            continue;
        };
        if command_word(head).as_ref() == "gh" && parse_gh_api(argv).is_none() {
            let path = gh_command_path(argv, 2);
            let group = path.first().map(|g| unescape_word(g).into_owned());
            if matches!(
                group.as_deref(),
                Some("pr" | "issue" | "release" | "discussion")
            ) {
                let url_targets = gh_selector_url_targets(argv);
                if !url_targets.is_empty() {
                    for (host, repo) in url_targets {
                        out.push(Some((host, repo.to_ascii_lowercase())));
                    }
                    // `gh issue transfer` also writes to its destination repo
                    // argument, which we do not read here: fail closed by
                    // appending an unresolved target.
                    if path == ["issue", "transfer"] {
                        out.push(None);
                    }
                    continue;
                }
                let target = match gh_repo_flags(argv).resolve() {
                    GhRepoFlag::Target(value) => parse_gh_repo_value(&value).map(|spec| {
                        (
                            spec.host.unwrap_or_else(|| dh.clone()).to_ascii_lowercase(),
                            format!("{}/{}", spec.owner, spec.name).to_ascii_lowercase(),
                        )
                    }),
                    GhRepoFlag::Absent => match std::env::var("GH_REPO") {
                        Ok(v) if !v.is_empty() => None,
                        _ => origin_of(),
                    },
                    GhRepoFlag::TargetOrAbsent(_) | GhRepoFlag::Ambiguous => None,
                };
                out.push(target);
                continue;
            }
            out.push(None);
            continue;
        }
        let target = match command_word(head).as_ref() {
            "git" => {
                let rest = &argv[1..];
                // Any global option (`-C dir`, `--git-dir`, `-c k=v`) changes
                // which repo or config commits use; leave those unresolved.
                let plain = skip_git_global_options(rest).len() == rest.len();
                let commit = rest
                    .first()
                    .is_some_and(|w| unescape_word(w).as_ref() == "commit");
                if plain && commit { origin_of() } else { None }
            }
            _ => None,
        };
        out.push(target);
    }
    out
}

/// The repo every remote of the checkout at `base_dir` points to, lowercase.
/// Empty when `base_dir` is not a checkout or has no readable remote.
pub(super) fn checkout_repos(base_dir: &str) -> Vec<Target> {
    let Some(out) = git_command(base_dir, &["config", "--get-regexp", r"^remote\..*\.url$"]) else {
        return Vec::new();
    };
    out.lines()
        .filter_map(|line| line.split_once(' '))
        .filter_map(|(_, url)| host_and_repo_from_url(url))
        .map(|(host, repo)| (host.to_ascii_lowercase(), repo.to_ascii_lowercase()))
        .collect()
}

/// The first resolved target that is none of the checkout's own repos (`own`,
/// from [`checkout_repos`]), as `owner/repo` — a post that leaves this repo
/// (cameronsjo/cadence-hooks#1245). An unresolved target is not foreign: no
/// `-R` means gh posts to this checkout.
pub(super) fn foreign_target(targets: &[Option<Target>], own: &[Target]) -> Option<String> {
    targets
        .iter()
        .flatten()
        .find(|t| !own.contains(t))
        .map(|(_, slug)| slug.clone())
}

/// The single `owner/repo` every posting segment resolves to on the default
/// host, or `None` when there is no posting segment, any segment is
/// unresolved, the segments disagree, or the host is not the default one. This
/// is what a `destinations`-scoped allow is judged against.
pub(super) fn shared_destination(targets: &[Option<Target>]) -> Option<String> {
    let dh = config::default_host();
    let mut found: Option<&str> = None;
    for t in targets {
        let (host, slug) = t.as_ref()?;
        if *host != dh {
            return None;
        }
        match found {
            Some(prev) if prev != slug => return None,
            _ => found = Some(slug),
        }
    }
    found.map(str::to_string)
}

/// Is every posting segment's target owned by an owner in
/// `CADENCE_ALLOWED_OWNERS` (the same list, host rules and extra hosts the
/// gh-write guards use)? False when there is no posting segment or any target
/// is unresolved — an unknown destination is not an owned one.
pub(super) fn all_owned(targets: &[Option<Target>]) -> bool {
    let owners: Vec<AllowEntry> = config::env_allow_entries("CADENCE_ALLOWED_OWNERS");
    all_owned_with(targets, &owners, &config::env_extra_hosts())
}

/// [`all_owned`] with the allowlist passed in.
pub(super) fn all_owned_with(
    targets: &[Option<Target>],
    owners: &[AllowEntry],
    extra_hosts: &[String],
) -> bool {
    !targets.is_empty()
        && targets.iter().all(|t| {
            t.as_ref().is_some_and(|(host, slug)| {
                slug.split_once('/').is_some_and(|(owner, repo)| {
                    config::is_allowed_with_extra_hosts(host, owner, repo, owners, &[], extra_hosts)
                })
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outside_git_tree_needs_a_plain_absolute_path() {
        let dir = tempfile::tempdir().unwrap();
        // Only macOS and Linux can prove a path local; elsewhere nothing is.
        let local = cfg!(any(target_os = "macos", target_os = "linux"))
            && scratch_counts_as_system_temp(dir.path());
        let plain = dir.path().join("notes.md");
        assert_eq!(is_provably_local(plain.to_str()), local);
        assert_eq!(
            is_provably_local(dir.path().join("a/b/c.toml").to_str()),
            local
        );
        for path in ["", "notes.md", "./tmp/notes.md"] {
            assert!(!is_provably_local(Some(path)), "path: {path:?}");
        }
        let traversal = format!("{}/../notes.md", dir.path().display());
        assert!(!is_provably_local(Some(&traversal)));
        assert!(!is_provably_local(None));
    }

    #[test]
    fn a_file_in_a_git_work_tree_is_not_outside() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        assert!(!is_provably_local(repo.join("notes.md").to_str()));
        assert!(!is_provably_local(repo.join("deep/new/x.sh").to_str()));
        assert_eq!(
            is_provably_local(root.path().join("notes.md").to_str()),
            cfg!(any(target_os = "macos", target_os = "linux"))
                && scratch_counts_as_system_temp(root.path())
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_symlink_into_a_work_tree_is_not_outside() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let link = elsewhere.path().join("link");
        std::os::unix::fs::symlink(&repo, &link).unwrap();
        assert!(!is_provably_local(link.join("notes.md").to_str()));
    }

    #[test]
    #[cfg(unix)]
    fn a_dangling_git_link_still_marks_a_work_tree() {
        // `Path::exists` follows the link and reads it as absent.
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        std::os::unix::fs::symlink(root.path().join("gone"), repo.join(".git")).unwrap();
        assert!(!is_provably_local(repo.join("config.toml").to_str()));
    }

    /// A home directory with the temp rule off, so only the home allowlist can
    /// exempt anything in it.
    fn fake_home() -> (tempfile::TempDir, LocalRoots, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let roots = LocalRoots {
            home: Some(home.clone()),
            system_temp: false,
        };
        (dir, roots, home)
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn home_config_locations_stay_exempt() {
        let (_dir, roots, home) = fake_home();
        for rel in [
            ".zshrc",
            ".config/x.toml",
            ".config/tool/deep/config.toml",
            ".local/share/tool/state.json",
            ".cache/tool/run.sh",
        ] {
            assert!(
                is_provably_local_in(home.join(rel).to_str(), &roots),
                "{rel}"
            );
        }
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn ssh_config_is_local_and_only_that_exact_file() {
        let (_dir, roots, home) = fake_home();
        let ssh_config = home.join(".ssh/config");
        assert!(in_local_location(&ssh_config, &roots));
        assert!(is_ssh_client_config_in(ssh_config.to_str(), &roots));
        assert!(is_provably_local_in(ssh_config.to_str(), &roots));
        for rel in [
            ".aws/config",
            ".kube/config",
            ".ssh/config.d/x",
            ".ssh/config.d/work.conf",
            ".ssh/config.toml",
            ".ssh/configx",
            ".ssh/config/x",
            ".ssh/known_hosts",
            ".ssh/id_ed25519.pub",
            ".SSHX/config",
        ] {
            let p = home.join(rel);
            assert!(!in_local_location(&p, &roots), "{rel}");
            assert!(!is_ssh_client_config_in(p.to_str(), &roots), "{rel}");
            assert!(!is_provably_local_in(p.to_str(), &roots), "{rel}");
        }
        // `..` is refused before any resolution, as is a relative path.
        let traversal = format!("{}/.ssh/../.aws/config", home.display());
        let dotdot_back = format!("{}/.aws/../.ssh/config", home.display());
        for raw in [traversal.as_str(), dotdot_back.as_str(), ".ssh/config", ""] {
            assert!(!is_ssh_client_config_in(Some(raw), &roots), "{raw}");
            assert!(!is_provably_local_in(Some(raw), &roots), "{raw}");
        }
        assert!(!is_ssh_client_config_in(None, &roots));
        // No home known, no exemption.
        let no_home = LocalRoots {
            home: None,
            system_temp: false,
        };
        assert!(!is_ssh_client_config_in(ssh_config.to_str(), &no_home));
    }

    #[test]
    #[cfg(unix)]
    fn an_ssh_config_link_is_judged_where_it_lands() {
        let (_dir, roots, home) = fake_home();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        // A link to another file that is itself local, under `~/.config`: the
        // resolved path is not `~/.ssh/config`, so the exact-file rule does
        // not apply (that file is judged by its own name and location).
        std::fs::create_dir_all(home.join(".config/ssh")).unwrap();
        std::fs::write(home.join(".config/ssh/config"), "x").unwrap();
        std::os::unix::fs::symlink(home.join(".config/ssh/config"), home.join(".ssh/config"))
            .unwrap();
        assert!(!is_ssh_client_config_in(
            home.join(".ssh/config").to_str(),
            &roots
        ));
        // A dangling link: the write lands wherever it points.
        std::fs::remove_file(home.join(".ssh/config")).unwrap();
        std::os::unix::fs::symlink(home.join("gone/config"), home.join(".ssh/config")).unwrap();
        assert!(!is_ssh_client_config_in(
            home.join(".ssh/config").to_str(),
            &roots
        ));
        assert!(!is_provably_local_in(
            home.join(".ssh/config").to_str(),
            &roots
        ));
    }

    #[test]
    fn every_other_home_location_is_scanned() {
        // cadence-hooks#1429: sync folders no list names, and anything else
        // outside the fixed local locations.
        let (_dir, roots, home) = fake_home();
        for rel in [
            "Dropbox (Acme)/x.toml",
            "Dropbox (Personal)/x.toml",
            "Insync/x.toml",
            "MEGAsync/x.toml",
            "Seafile/x.toml",
            "Tresorit/x.toml",
            "SynologyDrive/x.toml",
            "Yandex.Disk/x.toml",
            "kDrive/x.toml",
            "Syncthing/x.toml",
            "Sync/x.toml",
            "Creative Cloud Files/x.toml",
            "My Drive/x.toml",
            "Google Drive (a@b)/x.toml",
            "Documents/tool/config.toml",
            "Projects/tool/config.toml",
            "Library/LaunchAgents/x.plist",
            "plain.toml",
            ".claude/settings.json",
            ".configx/x.toml",
        ] {
            // The allowlist itself, on every platform; the whole check too,
            // though off macOS and Linux it refuses everything anyway.
            assert!(!in_local_location(&home.join(rel), &roots), "{rel}");
            assert!(
                !is_provably_local_in(home.join(rel).to_str(), &roots),
                "{rel}"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_symlink_out_of_home_config_is_judged_where_it_lands() {
        let (_dir, roots, home) = fake_home();
        let config = home.join(".config");
        // A repo inside the allowed location: the repo walk scans it.
        let repo = config.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::write(repo.join("tracked.toml"), "x").unwrap();
        std::os::unix::fs::symlink(repo.join("tracked.toml"), config.join("to-repo.toml")).unwrap();
        // A sync folder outside it: the allowlist scans it.
        let synced = home.join("Dropbox (Acme)");
        std::fs::create_dir_all(&synced).unwrap();
        std::os::unix::fs::symlink(synced.join("x.toml"), config.join("to-sync.toml")).unwrap();
        std::fs::write(synced.join("x.toml"), "x").unwrap();
        for name in ["to-repo.toml", "to-sync.toml"] {
            assert!(
                !is_provably_local_in(config.join(name).to_str(), &roots),
                "{name}"
            );
        }
    }

    #[test]
    fn system_temp_locations_table() {
        let roots = LocalRoots {
            home: None,
            system_temp: true,
        };
        let table = [
            ("/tmp/x.sh", true),
            ("/private/tmp/a/b.toml", true),
            ("/var/folders/ab/cd1234/T/x.sh", cfg!(target_os = "macos")),
            (
                "/private/var/folders/ab/cd1234/T/sub/x.sh",
                cfg!(target_os = "macos"),
            ),
            ("/tmp", false),
            ("/var/folders/ab/cd1234/C/x.sh", false),
            ("/var/folders/ab/cd1234/T", false),
            ("/var/tmp/x.sh", false),
            ("/tmpx/x.sh", false),
        ];
        for (path, want) in table {
            assert_eq!(in_local_location(Path::new(path), &roots), want, "{path}");
        }
    }

    #[test]
    fn longest_fence_table() {
        let block = |n: usize, fence: &str| format!("{fence}\n{}{fence}\n", "line\n".repeat(n));
        let table: Vec<(String, usize)> = vec![
            ("no fences here\njust prose".into(), 0),
            (block(3, "```"), 3),
            (block(41, "```"), 41),
            (block(41, "~~~"), 41),
            (block(5, "````"), 5),
            // Two blocks: the longest wins.
            (format!("{}\n{}", block(2, "```"), block(7, "```")), 7),
            // A shorter inner fence does not close a longer opener.
            ("````\na\n```\nb\n````\n".into(), 3),
            // A different fence character does not close.
            ("```\na\n~~~\nb\n```\n".into(), 3),
            // Unclosed runs to the end.
            ("```\na\nb\nc".into(), 3),
            // Indented four spaces is code, not a fence.
            (format!("    ```\n{}    ```\n", "line\n".repeat(50)), 0),
            // A backtick info string with a backtick is not a fence.
            ("``` a`b\nx\n```\n".into(), 0),
            // A closer carrying text is content, not a closer.
            ("```\na\n``` trailing\nb\n```\n".into(), 3),
        ];
        for (text, want) in table {
            assert_eq!(longest_fence(&text), want, "text: {text:?}");
        }
    }

    fn t(host: &str, slug: &str) -> Option<Target> {
        Some((host.to_string(), slug.to_string()))
    }

    fn owners(spec: &[&str]) -> Vec<AllowEntry> {
        spec.iter().map(|s| config::parse_allow_entry(s)).collect()
    }

    #[test]
    fn owned_verdict_table() {
        // Host matching reads `default_host()`, so an ambient `GH_HOST` must
        // not decide it.
        let guard = crate::redact_external_content::lock_terms_env();
        let _ambient = crate::redact_external_content::AmbientPostEnv::clear(&guard);
        let mine = owners(&["me"]);
        let table: Vec<(Vec<Option<Target>>, bool)> = vec![
            (vec![t("github.com", "me/tool")], true),
            (
                vec![t("github.com", "me/tool"), t("github.com", "me/other")],
                true,
            ),
            (vec![t("github.com", "them/tool")], false),
            // One unowned segment spoils the command.
            (
                vec![t("github.com", "me/tool"), t("github.com", "them/x")],
                false,
            ),
            // Unresolved is not owned.
            (vec![None], false),
            (vec![t("github.com", "me/tool"), None], false),
            // No posting segment at all.
            (vec![], false),
            // Right owner, wrong host.
            (vec![t("evil.example", "me/tool")], false),
        ];
        for (targets, want) in table {
            assert_eq!(
                all_owned_with(&targets, &mine, &[]),
                want,
                "targets: {targets:?}"
            );
        }
        // An empty allowlist owns nothing.
        assert!(!all_owned_with(&[t("github.com", "me/tool")], &[], &[]));
    }

    #[test]
    fn shared_destination_table() {
        let dh = config::default_host();
        let table: Vec<(Vec<Option<Target>>, Option<&str>)> = vec![
            (vec![t(&dh, "a/b")], Some("a/b")),
            (vec![t(&dh, "a/b"), t(&dh, "a/b")], Some("a/b")),
            (vec![t(&dh, "a/b"), t(&dh, "a/c")], None),
            (vec![t(&dh, "a/b"), None], None),
            (vec![None], None),
            (vec![], None),
            (vec![t("other.example", "a/b")], None),
        ];
        for (targets, want) in table {
            assert_eq!(shared_destination(&targets).as_deref(), want, "{targets:?}");
        }
    }

    #[test]
    fn foreign_target_table() {
        let own = vec![
            ("github.com".to_string(), "me/meta".to_string()),
            ("github.com".to_string(), "up/meta".to_string()),
        ];
        let table: Vec<(Vec<Option<Target>>, Option<&str>)> = vec![
            (vec![t("github.com", "me/meta")], None),
            (vec![t("github.com", "up/meta")], None),
            (vec![t("github.com", "me/tool")], Some("me/tool")),
            // Same slug on another host is another repo.
            (vec![t("ghe.example", "me/meta")], Some("me/meta")),
            // Unresolved targets are not foreign.
            (vec![None], None),
            (vec![], None),
            (
                vec![None, t("github.com", "me/meta"), t("github.com", "x/y")],
                Some("x/y"),
            ),
        ];
        for (targets, want) in table {
            assert_eq!(
                foreign_target(&targets, &own).as_deref(),
                want,
                "{targets:?}"
            );
        }
    }

    #[test]
    fn checkout_repos_reads_every_remote() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().to_str().unwrap();
        assert!(checkout_repos(base).is_empty(), "not a checkout");
        for args in [
            &["init", "-q"][..],
            &["remote", "add", "origin", "https://github.com/Me/Meta.git"],
            &["remote", "add", "upstream", "git@github.com:up/meta.git"],
        ] {
            let ok = std::process::Command::new("git")
                .args(args)
                .current_dir(dir.path())
                .status()
                .unwrap()
                .success();
            assert!(ok, "git {args:?}");
        }
        let mut repos = checkout_repos(base);
        repos.sort();
        assert_eq!(
            repos,
            vec![
                ("github.com".to_string(), "me/meta".to_string()),
                ("github.com".to_string(), "up/meta".to_string()),
            ]
        );
    }

    fn resolve(cmd: &str) -> Vec<Option<Target>> {
        // A base dir that is not a git checkout: origin lookups fail, so only
        // `-R` forms can resolve.
        let dir = tempfile::tempdir().unwrap();
        post_targets(cmd, dir.path().to_str().unwrap())
    }

    #[test]
    fn post_targets_reads_the_repo_flag_with_ghs_grammar() {
        let dh = config::default_host();
        let table: Vec<(&str, Vec<Option<Target>>)> = vec![
            ("gh pr create -R Me/Tool --title x", vec![t(&dh, "me/tool")]),
            (
                "gh issue comment 1 --repo me/tool -b x",
                vec![t(&dh, "me/tool")],
            ),
            ("gh -R me/tool pr create --title x", vec![t(&dh, "me/tool")]),
            // pflag is last-wins for certain readings; a reading another flag
            // may have taken as its value is not trusted.
            ("gh pr create -R a/b -R c/d --title x", vec![t(&dh, "c/d")]),
            ("gh pr create -R a/b --title -Rc/d", vec![None]),
            ("gh pr create --title -Ra/b", vec![None]),
            // No -R and no origin to read: unresolved, never guessed.
            ("gh pr create --title x", vec![None]),
            // gh api names its repo in the path; gists are user-level.
            ("gh api -X POST repos/me/tool/issues -f title=x", vec![None]),
            ("gh gist create f.txt", vec![None]),
            // Inline GH_REPO overrides everything.
            ("GH_REPO=a/b gh pr create -R me/tool --title x", vec![None]),
            // git with a global option changes which repo commits land in.
            ("git -C /elsewhere commit -m x", vec![None]),
            // Not a posting command.
            ("ls -la", vec![]),
        ];
        for (cmd, want) in table {
            assert_eq!(resolve(cmd), want, "cmd: {cmd}");
        }
    }

    #[test]
    fn post_targets_reads_selector_url_before_repo_flag() {
        let dh = config::default_host();
        let table: Vec<(&str, Vec<Option<Target>>)> = vec![
            // PR URL selector wins over -R (cadence-hooks#1529).
            (
                "gh pr review https://github.com/Them/Other/pull/1 --body x -R me/tool --comment",
                vec![t("github.com", "them/other")],
            ),
            (
                "gh pr review https://github.com/me/tool/pull/1 --body x -R them/other --comment",
                vec![t("github.com", "me/tool")],
            ),
            // Issue URL selector wins over -R and works with no -R at all.
            (
                "gh issue comment https://github.com/them/other/issues/7 -R me/tool --body x",
                vec![t("github.com", "them/other")],
            ),
            (
                "gh issue comment https://github.com/them/other/issues/7 --body x",
                vec![t("github.com", "them/other")],
            ),
            // Non-default host preserves its host (normalized, www. stripped).
            (
                "gh pr comment https://www.ghe.example.com/me/tool/pull/4 --body x -R me/tool",
                vec![t("ghe.example.com", "me/tool")],
            ),
            // Multi-URL gh issue edit emits every URL target so mixed targets
            // fail closed on shared_destination/all_owned and trigger foreign_target.
            (
                "gh issue edit https://github.com/me/tool/issues/1 https://github.com/them/other/issues/2 --body x",
                vec![t("github.com", "me/tool"), t("github.com", "them/other")],
            ),
            // URL passed as a flag value is NOT a selector: -R still wins.
            (
                "gh pr comment 1 -R me/tool --body https://github.com/them/other/pull/1",
                vec![t(&dh, "me/tool")],
            ),
        ];
        for (cmd, want) in table {
            assert_eq!(resolve(cmd), want, "cmd: {cmd}");
        }
    }
}
