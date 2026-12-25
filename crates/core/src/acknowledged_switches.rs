//! The operator's list of folders where `CADENCE_ALLOW_MAIN` is set on purpose
//! (cadence-hooks#2053).
//!
//! `enforcement-status` names every armed switch at session start, because a
//! repository's checked-in settings can set one. In a repository that works on
//! `main` by design that line repeats every session. The operator can list the
//! folder in `~/.config/cadence/acknowledged-switches`, one entry per line:
//!
//! ```text
//! # blank lines and # comments are ignored
//! /Users/me/Projects/notes CADENCE_ALLOW_MAIN
//! ```
//!
//! # What keeps a repository from acknowledging itself
//!
//! - The file is found through [`paths::account_home`], never `HOME` or another
//!   variable a settings `env` block can set. There is no variable that moves it.
//! - An entry matches one folder exactly, compared with the session folder after
//!   symlinks are resolved. A parent, a nested folder or a linked worktree does
//!   not match.
//! - `CADENCE_ALLOW_MAIN` is the only switch an entry can name.
//! - A file that is a symlink, not a regular file, over the size cap, not UTF-8,
//!   owned by someone else, writable by group or others, or malformed on any
//!   line acknowledges nothing at all. So does any file on a platform with no
//!   unix owner and mode to check.
//!
//! These checks are on the file itself. Its parent folders are not checked: a
//! symlinked `~/.config` or `~/.config/cadence` is followed, whoever owns it
//! or can write to it.
//!
//! Every doubt leaves the switch reported. `doctor` prints the [`Refusal`].

use crate::paths::{self, CappedReadError};
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// The file, relative to the account home.
pub const ACKNOWLEDGED_SWITCHES_REL: &str = ".config/cadence/acknowledged-switches";

/// The one switch an entry can acknowledge.
pub const ACKNOWLEDGEABLE_SWITCH: &str = "CADENCE_ALLOW_MAIN";

/// Size cap: hundreds of entries, and nothing a hook would be slow to read.
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// Why a file that exists acknowledges nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Symlink,
    NotRegular,
    Unreadable,
    TooLarge,
    NotUtf8,
    NotOwned,
    WritableByOthers,
    /// The 1-based line that is not `<absolute path> CADENCE_ALLOW_MAIN`.
    Malformed(usize),
    /// This platform has no unix owner and mode to check.
    Unsupported,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symlink => f.write_str("it is a symlink"),
            Self::NotRegular => f.write_str("it is not a regular file"),
            Self::Unreadable => f.write_str("it cannot be read"),
            Self::TooLarge => write!(f, "it is larger than {MAX_FILE_BYTES} bytes"),
            Self::NotUtf8 => f.write_str("it is not UTF-8 text"),
            Self::NotOwned => f.write_str("it is owned by another user"),
            Self::WritableByOthers => f.write_str("its group or others can write to it"),
            Self::Malformed(line) => write!(
                f,
                "line {line} is not `<absolute path> {ACKNOWLEDGEABLE_SWITCH}`"
            ),
            Self::Unsupported => {
                f.write_str("its owner and mode cannot be checked on this platform")
            }
        }
    }
}

impl From<CappedReadError> for Refusal {
    fn from(error: CappedReadError) -> Self {
        match error {
            CappedReadError::Unreadable => Self::Unreadable,
            CappedReadError::NotRegular => Self::NotRegular,
            CappedReadError::NotUtf8 => Self::NotUtf8,
            CappedReadError::OverCap => Self::TooLarge,
        }
    }
}

/// Where the operator's file lives, or `None` when the account has no home.
#[must_use]
pub fn default_file() -> Option<PathBuf> {
    paths::account_home().map(|home| home.join(ACKNOWLEDGED_SWITCHES_REL))
}

/// The folders `file` lists, empty when there is no such file.
///
/// # Errors
///
/// A [`Refusal`] when the file exists and cannot be trusted or parsed whole.
pub fn read_folders(file: &Path) -> Result<Vec<PathBuf>, Refusal> {
    let Some(text) = read_trusted(file)? else {
        return Ok(Vec::new());
    };
    parse(&text)
}

/// Does `file` list exactly the folder `folder` resolves to?
#[must_use]
pub fn acknowledges(file: &Path, folder: &Path) -> bool {
    // A relative folder would resolve against this process, not the session.
    folder.is_absolute()
        && folder
            .canonicalize()
            .is_ok_and(|real| read_folders(file).is_ok_and(|folders| folders.contains(&real)))
}

/// Every check is on the opened handle, so the file cannot be swapped between
/// the check and the read.
#[cfg(unix)]
fn read_trusted(file: &Path) -> Result<Option<String>, Refusal> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    /// Write permission for group or others.
    const SHARED_WRITE_BITS: u32 = 0o022;

    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(file);
    let handle = match opened {
        Ok(handle) => handle,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Err(Refusal::Symlink),
        Err(_) => return Err(Refusal::Unreadable),
    };
    let meta = handle.metadata().map_err(|_| Refusal::Unreadable)?;
    if !meta.is_file() {
        return Err(Refusal::NotRegular);
    }
    // SAFETY: `getuid` takes no arguments, touches no memory and cannot fail.
    if !owned_by(meta.uid(), unsafe { libc::getuid() }) {
        return Err(Refusal::NotOwned);
    }
    if meta.mode() & SHARED_WRITE_BITS != 0 {
        return Err(Refusal::WritableByOthers);
    }
    Ok(Some(paths::read_opened_capped(handle, MAX_FILE_BYTES)?))
}

/// Split out because a test cannot create a file another user owns.
#[cfg(unix)]
fn owned_by(owner: u32, user: u32) -> bool {
    owner == user
}

#[cfg(not(unix))]
fn read_trusted(file: &Path) -> Result<Option<String>, Refusal> {
    match std::fs::symlink_metadata(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(Refusal::Unsupported),
    }
}

/// One bad line refuses the whole text: a file that is not what the operator
/// meant to write is not evidence for the lines that happen to parse.
fn parse(text: &str) -> Result<Vec<PathBuf>, Refusal> {
    text.lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(number, line)| parse_entry(line).ok_or(Refusal::Malformed(number)))
        .collect()
}

/// `<absolute path> CADENCE_ALLOW_MAIN`; the path may contain spaces.
fn parse_entry(line: &str) -> Option<PathBuf> {
    let (folder, switch) = line.rsplit_once([' ', '\t'])?;
    let folder = folder.trim_end();
    if switch != ACKNOWLEDGEABLE_SWITCH || folder.chars().any(char::is_control) {
        return None;
    }
    let path = Path::new(folder);
    let climbs = path.components().any(|c| c == Component::ParentDir);
    // Rebuilding drops `.`, `//` and a trailing slash, so a spelling that
    // could never equal a resolved path is named instead of never matching.
    let plain = path.components().collect::<PathBuf>().as_os_str() == path.as_os_str();
    (path.is_absolute() && !climbs && plain).then(|| path.to_path_buf())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::git_fixtures::{git_in, init_repo};
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// A scratch directory with its symlinks resolved (macOS `/var`).
    struct Scratch {
        _dir: tempfile::TempDir,
        root: PathBuf,
    }

    impl Scratch {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            Self { _dir: dir, root }
        }

        fn folder(&self, name: &str) -> PathBuf {
            let folder = self.root.join(name);
            std::fs::create_dir_all(&folder).unwrap();
            folder
        }

        /// The list, private to its owner, with `text` in it.
        fn list(&self, text: &str) -> PathBuf {
            let file = self.root.join("acknowledged-switches");
            std::fs::write(&file, text).unwrap();
            chmod(&file, 0o600);
            file
        }
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn entry(folder: &Path) -> String {
        format!("{} CADENCE_ALLOW_MAIN\n", folder.display())
    }

    #[test]
    fn the_listed_folder_is_acknowledged() {
        let s = Scratch::new();
        let repo = s.folder("my repo");
        let file = s.list(&format!("# mine\n\n{}", entry(&repo)));
        assert_eq!(read_folders(&file), Ok(vec![repo.clone()]));
        assert!(acknowledges(&file, &repo));
        // The session folder is resolved before it is compared.
        let link = s.root.join("link");
        symlink(&repo, &link).unwrap();
        assert!(acknowledges(&file, &link));
        chmod(&file, 0o644);
        assert!(acknowledges(&file, &repo), "readable by others is fine");
    }

    #[test]
    fn no_other_folder_is_acknowledged() {
        let s = Scratch::new();
        let repo = s.folder("repo");
        init_repo(&repo);
        git_in(&repo, &["commit", "--allow-empty", "-m", "x"]);
        let worktree = repo.join(".claude/worktrees/w");
        git_in(
            &repo,
            &["worktree", "add", "-b", "w", &worktree.to_string_lossy()],
        );
        assert!(worktree.join(".git").is_file(), "a linked worktree");
        let nested = s.folder("repo/nested");
        let file = s.list(&entry(&repo));
        assert!(acknowledges(&file, &repo));
        for other in [
            s.folder("other"),
            s.folder("repo2"),
            s.root.clone(),
            nested,
            worktree,
            s.root.join("missing"),
            PathBuf::from("repo"),
            PathBuf::new(),
        ] {
            assert!(!acknowledges(&file, &other), "{}", other.display());
        }
    }

    #[test]
    fn an_entry_that_is_itself_a_symlink_matches_nothing() {
        let s = Scratch::new();
        let repo = s.folder("repo");
        let link = s.root.join("link");
        symlink(&repo, &link).unwrap();
        let file = s.list(&entry(&link));
        assert!(!acknowledges(&file, &link));
        assert!(!acknowledges(&file, &repo));
    }

    #[test]
    fn one_malformed_line_refuses_the_whole_file() {
        let s = Scratch::new();
        let repo = s.folder("repo");
        let r = repo.display();
        for bad in [
            format!("{r}"),
            "CADENCE_ALLOW_MAIN".to_string(),
            "repo CADENCE_ALLOW_MAIN".to_string(),
            "~/repo CADENCE_ALLOW_MAIN".to_string(),
            format!("{r}/ CADENCE_ALLOW_MAIN"),
            format!("{r}/../repo CADENCE_ALLOW_MAIN"),
            format!("{r}/./x CADENCE_ALLOW_MAIN"),
            format!("{r}\u{1b}[0m CADENCE_ALLOW_MAIN"),
            format!("{r} cadence_allow_main"),
            format!("{r} CADENCE_ALLOW_MAIN=1"),
            format!("{r} CADENCE_ALLOW_MAIN # mine"),
            format!("{r} CADENCE_BYPASS"),
            format!("{r} CADENCE_DISABLE"),
            format!("{r} CADENCE_NO_ENFORCE_WORKTREE"),
            format!("{r} *"),
        ] {
            let file = s.list(&format!("{}{bad}\n", entry(&repo)));
            assert_eq!(read_folders(&file), Err(Refusal::Malformed(2)), "{bad:?}");
            assert!(!acknowledges(&file, &repo), "{bad:?}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_trusted_acknowledges_nothing() {
        let s = Scratch::new();
        let repo = s.folder("repo");
        let refused = |file: &Path, want: Refusal| {
            assert_eq!(read_folders(file), Err(want));
            assert!(!acknowledges(file, &repo), "{want}");
        };

        for mode in [0o620, 0o602, 0o666] {
            let file = s.list(&entry(&repo));
            chmod(&file, mode);
            refused(&file, Refusal::WritableByOthers);
        }

        let file = s.list(&entry(&repo));
        let link = s.root.join("list-link");
        symlink(&file, &link).unwrap();
        refused(&link, Refusal::Symlink);

        refused(&s.folder("a-directory"), Refusal::NotRegular);

        let padding = "#".repeat(usize::try_from(MAX_FILE_BYTES).unwrap());
        refused(
            &s.list(&format!("{}{padding}\n", entry(&repo))),
            Refusal::TooLarge,
        );

        let mut bytes = entry(&repo).into_bytes();
        bytes.extend(b"# \xff\n");
        std::fs::write(&file, bytes).unwrap();
        refused(&file, Refusal::NotUtf8);

        let missing = s.root.join("missing");
        assert_eq!(read_folders(&missing), Ok(Vec::new()));
        assert!(!acknowledges(&missing, &repo));
    }

    /// The owner rule itself; the file rows above cannot change an owner. The
    /// system file is one another user owns, when the tests do not run as root.
    #[test]
    fn a_file_another_user_owns_is_refused() {
        assert!(owned_by(501, 501));
        assert!(!owned_by(0, 501));
        assert!(!owned_by(501, 0));
        // SAFETY: `getuid` takes no arguments, touches no memory, cannot fail.
        if unsafe { libc::getuid() } != 0 {
            assert_eq!(
                read_folders(Path::new("/etc/hosts")),
                Err(Refusal::NotOwned)
            );
        }
    }

    #[test]
    fn the_file_is_under_the_account_home() {
        let home = paths::account_home().expect("account database entry");
        assert_eq!(
            default_file(),
            Some(home.join(".config/cadence/acknowledged-switches"))
        );
    }
}
