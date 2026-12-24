//! The repository's list of reviewed non-secret `<stem>.env` paths,
//! `.cadence/secret-name-exceptions`, and the rules for which names it can
//! spare.
//!
//! `prevent-secret-push` reads the list from each outbound commit's tree.
//! `prevent-secret-leaks` reads it from the remote default branch
//! ([`published_listing`]), so an entry the agent adds and has not pushed
//! spares nothing: the push that publishes it asks the operator first
//! (cameronsjo/cadence-hooks#1905). It also allows a read only while the file
//! matches its published blob, so the read shows nothing not already public.
//! `prevent-secret-writes` reads the same entry ([`listed_for_edit`]) without
//! that match: a version bump is a local edit.

use crate::secret_patterns::{
    BLOCKED_FILENAMES, BLOCKED_PATH_FRAGMENTS, Filename, is_env_family_secret_at,
    is_key_material_name,
};
use cadence_hooks_core::paths::find_git_root;
use cadence_hooks_core::shell::{GitOutput, GitSpawn, git_output_detailed, run_git_bounded};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The repository's list of reviewed non-secret paths, at the repo root of
/// each outbound commit's tree.
pub(crate) const EXCEPTIONS_FILE: &str = ".cadence/secret-name-exceptions";
/// Most bytes of one exceptions list read.
pub(crate) const MAX_EXCEPTIONS_BYTES: usize = 64 << 10;
/// Unambiguous fragments that, anywhere in a `<stem>.env` stem, say the file
/// may hold a secret. Matched as substrings so `apikey`, `dbpassword`, and
/// `aws-creds` are caught; a benign stem that happens to contain one
/// (`keycloak-pins`) stays blocked, which is the safe direction.
const SECRET_STEM_SUBSTRINGS: &[&str] = &[
    "key",
    "secret",
    "token",
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pwd",
    "cred",
    "private",
    "auth",
    "signing",
    "jwt",
    "cert",
];

/// Benign English words ending in `pass` that are not password stems. Any other
/// `<prefix>pass` token (such as `dbpass`, `pgpass`, `rootpass`) stays
/// unlistable (fail-closed).
const BENIGN_PASS_TOKENS: &[&str] = &[
    "compass",
    "bypass",
    "overpass",
    "underpass",
    "surpass",
    "encompass",
];

/// Does a lowercased `<stem>.env` stem name a secret?
///
/// Unambiguous fragments match as substrings; shorter fragments (`pass`, `pw`,
/// `salt`, `dsn`) match on alphanumeric tokens (with trailing digits stripped)
/// so benign names like `compass.env`, `pwa-pins.env`, `passthrough.env`, and
/// `basalt.env` can be listed while genuine secret stems (`dbpass.env`,
/// `dbpassword.env`, `user_pw.env`, `dbpw.env`, `auth-salt.env`, `pg_dsn.env`,
/// `dbdsn.env`) remain unlistable.
pub(crate) fn has_secret_stem(stem: &str) -> bool {
    if SECRET_STEM_SUBSTRINGS.iter().any(|f| stem.contains(f)) {
        return true;
    }
    stem.split(|c: char| !c.is_ascii_alphanumeric())
        .map(|tok| tok.trim_end_matches(|c: char| c.is_ascii_digit()))
        .filter(|tok| !tok.is_empty())
        .any(|tok| {
            tok == "pass"
                || (tok.ends_with("pass") && !BENIGN_PASS_TOKENS.contains(&tok))
                || tok == "pw"
                || tok.ends_with("pw")
                || tok == "salt"
                || tok == "salts"
                || tok == "dsn"
                || tok.ends_with("dsn")
        })
}

/// Stems that name only an environment (`production.env`). Such a file can be
/// listed, but a push carrying it asks the operator instead of going ahead:
/// an environment's settings file is where real secrets usually sit, often as
/// passwords or hex keys the token scan cannot recognize.
pub(crate) const BARE_ENV_STEMS: &[&str] = &[
    "production",
    "prod",
    "staging",
    "stage",
    "development",
    "dev",
    "local",
    "test",
    "qa",
    "uat",
];
/// Is this a `<stem>.env` name whose stem is only an environment name?
pub(crate) fn bare_env_stem(name: &str) -> bool {
    name.to_lowercase()
        .strip_suffix(".env")
        .is_some_and(|stem| BARE_ENV_STEMS.contains(&stem))
}

/// May [`EXCEPTIONS_FILE`] spare this blocked name? Only a `<stem>.env` file
/// whose stem names no secret, such as `deploy-pins.env`. The canonical
/// dotenv files (`.env`, `.env.local`, `.env.keys`, `.envrc`, …) hold
/// secrets by convention, often as hex or base64 the token scan cannot
/// recognize, and key material and credential stores are binary or base64;
/// sparing any of those names would leave the file effectively unchecked.
pub(crate) fn listable(name: &str, path: &str) -> bool {
    let (name, path) = (name.to_lowercase(), path.to_lowercase());
    let Some(stem) = name.strip_suffix(".env") else {
        return false;
    };
    !stem.is_empty()
        && !has_secret_stem(stem)
        && is_env_family_secret_at(&name, Filename::Known)
        && !BLOCKED_FILENAMES.contains(&name.as_str())
        && !is_key_material_name(&name, Filename::Known)
        && !BLOCKED_PATH_FRAGMENTS.iter().any(|f| path.contains(f))
}

/// The entries of an exceptions list: one repo-relative path per line, leading
/// UTF-8 BOM stripped, whole-line `#` comments and blank lines ignored (inline
/// comments are not stripped), one leading `./` tolerated. An entry that is
/// absolute, holds a `..` or empty component, a backslash or a glob character
/// (`* ? [ ] { }`) is dropped, so nothing matches more than the one path it
/// spells.
pub(crate) fn parse_exceptions(body: &str) -> std::collections::HashSet<String> {
    body.strip_prefix('\u{feff}')
        .unwrap_or(body)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.strip_prefix("./").unwrap_or(l))
        .filter(|l| {
            !l.starts_with('/')
                && !l.contains(['*', '?', '[', ']', '{', '}', '\\'])
                && l.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
        })
        .map(str::to_string)
        .collect()
}

/// The line a secret-name block adds for a name the list could spare, so the
/// way out is in the message (#1905). Empty for any other name.
pub(crate) fn listing_hint(name: &str) -> String {
    let name = name.to_lowercase();
    if listable(&name, &name) && !bare_env_stem(&name) {
        format!(
            "\nIf this file holds only public values (versions, digests), add its \
             repo-relative path to `{EXCEPTIONS_FILE}` on the default branch. An existing \
             listed file can be changed with the Edit tool (not a shell command) when the change \
             adds no secret, and read while it matches the pushed copy: after a local edit, push \
             it first."
        )
    } else {
        String::new()
    }
}

/// The refs that can stand for the remote default branch; the first that exists
/// is the only one read. The default branch as the clone recorded it, then the
/// usual names. Spelled in full: a short `origin/main` resolves a LOCAL branch
/// of that name first, so one `git checkout -b origin/main` would make an
/// unpushed list look published.
const DEFAULT_BRANCH_REFS: &[&str] = &[
    "refs/remotes/origin/HEAD",
    "refs/remotes/origin/main",
    "refs/remotes/origin/master",
];

/// Largest listed file compared with its published blob.
const MAX_LISTED_FILE_BYTES: u64 = 1 << 20;

/// A file the published exceptions list names.
struct Listed {
    /// The file itself, links resolved.
    real: PathBuf,
    /// Its checkout's root.
    root: String,
    /// `<commit>:<repo-relative path>` on the remote default branch.
    blob: String,
}

/// The published list's entry for `path`. All of these must hold:
///
/// - the name is [`listable`] and its stem is not only an environment name
///   ([`bare_env_stem`]: `production.env` keeps blocking);
/// - the file sits inside a git checkout, and its canonical path is that
///   checkout's root joined with the repo-relative path (no symlink out);
/// - the list on the remote default branch ([`DEFAULT_BRANCH_REFS`]) names
///   that repo-relative path. A working-tree or unpushed entry counts for
///   nothing, and an entry removed there stops counting even if an old branch
///   still has it.
///
/// Any failure (no checkout, git unavailable) answers `None`, which keeps the
/// block the name already earned.
fn published_entry(path: &Path) -> Option<Listed> {
    let real = path.canonicalize().ok()?;
    // The name of the file itself, not of a link to it: a `pins.env` link to
    // `production.env` is judged as `production.env`.
    let name = real.file_name()?.to_str()?.to_lowercase();
    if bare_env_stem(&name) {
        return None;
    }
    let root = find_git_root(path.parent()?.to_str()?)?;
    let rel = real
        .strip_prefix(root.canonicalize().ok()?)
        .ok()?
        .to_str()?
        .replace(std::path::MAIN_SEPARATOR, "/");
    if !listable(&name, &rel) {
        return None;
    }
    let root = root.to_str()?.to_string();
    let commit = default_branch_commit(&root)?;
    let list = match git_output_detailed(
        &root,
        // A local replace ref (`refs/replace/*`) must not stand in for what was
        // pushed.
        &[
            "--no-replace-objects",
            "cat-file",
            "blob",
            &format!("{commit}:{EXCEPTIONS_FILE}"),
        ],
    ) {
        GitOutput::Ok(body) if body.len() <= MAX_EXCEPTIONS_BYTES => body,
        _ => return None,
    };
    parse_exceptions(&list).contains(&rel).then(|| Listed {
        real,
        root,
        blob: format!("{commit}:{rel}"),
    })
}

/// The commit of the first of [`DEFAULT_BRANCH_REFS`] that exists. A git that
/// did not answer is not a missing ref, so it stops the search.
fn default_branch_commit(root: &str) -> Option<String> {
    for r in DEFAULT_BRANCH_REFS {
        let commit = format!("{r}^{{commit}}");
        match git_output_detailed(root, &["rev-parse", "--verify", "--quiet", &commit]) {
            GitOutput::Ok(sha) => return Some(sha),
            GitOutput::Failed => {}
            _ => return None,
        }
    }
    None
}

/// May a read of `path` go ahead because the repository lists it as a
/// reviewed non-secret file ([`published_entry`])?
///
/// The file must also still hold what the remote default branch holds at that
/// path, so what the read shows is already published. A local edit, even a
/// version bump, blocks until it is pushed; a secret typed into the file
/// locally (a password, a hex key no token scan knows) never reaches the
/// context. Line endings do not count: a Windows checkout turns LF into CRLF.
/// Nothing else a git filter does is undone, so a file git stores encrypted
/// never matches its decrypted copy.
pub(crate) fn published_listing(path: &Path) -> bool {
    published_entry(path).is_some_and(|listed| matches_published_blob(&listed))
}

/// May `path` be edited because the repository lists it as a reviewed
/// non-secret file ([`published_entry`])? The file must exist. Its content is
/// not compared, or a second edit would block until the first was pushed.
pub(crate) fn listed_for_edit(path: &Path) -> bool {
    published_entry(path).is_some()
}

/// The file a tool call names: `raw` as given, or joined to the call's `cwd`
/// when relative. `None` when it is relative and there is no `cwd`.
pub(crate) fn resolve(raw: &str, cwd: Option<&str>) -> Option<PathBuf> {
    let path = Path::new(raw);
    if path.is_absolute() {
        return Some(path.to_path_buf());
    }
    Some(Path::new(cwd?).join(path))
}

/// Does the file on disk hold its published blob, line endings aside?
fn matches_published_blob(listed: &Listed) -> bool {
    // Only a regular file: opening a FIFO waits for a writer.
    if !std::fs::metadata(&listed.real)
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_LISTED_FILE_BYTES)
    {
        return false;
    }
    let Ok(local) = std::fs::read(&listed.real) else {
        return false;
    };
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(&listed.root).args([
        "--no-replace-objects",
        "cat-file",
        "blob",
        &listed.blob,
    ]);
    match run_git_bounded(&mut cmd) {
        GitSpawn::Completed(out) if out.status.success() => {
            local == out.stdout || crlf_to_lf(&local) == crlf_to_lf(&out.stdout)
        }
        _ => false,
    }
}

fn crlf_to_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for (i, b) in bytes.iter().enumerate() {
        if *b != b'\r' || bytes.get(i + 1) != Some(&b'\n') {
            out.push(*b);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! A clone of a bare `origin`, for tests of [`super::published_listing`] and its callers.
    use super::Path;
    use std::process::Command;

    pub(crate) const PINS: &str = "deploy/pins.env";
    pub(crate) const PINS_BODY: &str = "CHART_VERSION=1.0.0\nIMAGE_DIGEST=sha256:0123abcd\n";

    pub(crate) fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
                "-c",
                "maintenance.auto=false",
                "-c",
                "gc.auto=0",
            ])
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A clone of a bare `origin`, holding `files` committed and pushed.
    pub(crate) struct Fixture {
        pub(crate) _tmp: tempfile::TempDir,
        pub(crate) work: std::path::PathBuf,
    }

    pub(crate) fn fixture(files: &[(&str, &str)]) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp.path().join("origin.git");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "--bare", "-q"]);
        git(
            tmp.path(),
            &["clone", "-q", origin.to_str().unwrap(), "work"],
        );
        write(&work, files);
        git(&work, &["add", "-A"]);
        git(&work, &["commit", "-qm", "init"]);
        git(&work, &["push", "-q", "origin", "HEAD:main"]);
        git(&work, &["remote", "set-head", "origin", "main"]);
        Fixture { _tmp: tmp, work }
    }

    pub(crate) fn write(work: &Path, files: &[(&str, &str)]) {
        for (rel, body) in files {
            let p = work.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    #[test]
    fn a_published_entry_spares_a_clean_pins_file() {
        let fx = fixture(&[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        assert!(published_listing(&fx.work.join(PINS)));
    }

    #[test]
    fn an_unpushed_entry_spares_nothing() {
        let fx = fixture(&[(PINS, PINS_BODY)]);
        // In the working tree and committed, but not on the remote.
        write(&fx.work, &[(EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        git(&fx.work, &["add", "-A"]);
        git(&fx.work, &["commit", "-qm", "list"]);
        assert!(!published_listing(&fx.work.join(PINS)));
    }

    #[test]
    fn a_local_branch_named_like_the_remote_is_not_published() {
        let fx = fixture(&[(PINS, PINS_BODY)]);
        write(&fx.work, &[(EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        git(&fx.work, &["add", "-A"]);
        git(&fx.work, &["commit", "-qm", "list"]);
        git(&fx.work, &["branch", "origin/main"]);
        git(&fx.work, &["branch", "origin/HEAD"]);
        assert!(!published_listing(&fx.work.join(PINS)));
    }

    #[test]
    fn a_local_edit_blocks_until_pushed() {
        let fx = fixture(&[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        write(
            &fx.work,
            &[(PINS, "CHART_VERSION=1.1.0\nDB_PASSWORD=hunter2\n")],
        );
        assert!(!published_listing(&fx.work.join(PINS)));
    }

    #[test]
    fn a_checkout_with_windows_line_endings_matches() {
        let fx = fixture(&[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        write(&fx.work, &[(PINS, &PINS_BODY.replace('\n', "\r\n"))]);
        assert!(published_listing(&fx.work.join(PINS)));
        // A bare CR is content, not a line ending.
        write(&fx.work, &[(PINS, &format!("{PINS_BODY}\r"))]);
        assert!(!published_listing(&fx.work.join(PINS)));
    }

    #[test]
    fn a_file_published_with_windows_line_endings_matches_a_plain_checkout() {
        let crlf = PINS_BODY.replace('\n', "\r\n");
        let fx = fixture(&[(PINS, &crlf), (EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        write(&fx.work, &[(PINS, PINS_BODY)]);
        assert!(published_listing(&fx.work.join(PINS)));
    }

    #[test]
    fn a_local_replace_ref_does_not_stand_in_for_the_published_copy() {
        let fx = fixture(&[
            (PINS, PINS_BODY),
            ("local.txt", "DB_PASSWORD=hunter2\n"),
            (EXCEPTIONS_FILE, &format!("{PINS}\n")),
        ]);
        let published = format!("HEAD:{PINS}");
        git(&fx.work, &["replace", &published, "HEAD:local.txt"]);
        write(&fx.work, &[(PINS, "DB_PASSWORD=hunter2\n")]);
        assert!(!published_listing(&fx.work.join(PINS)));
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_in_place_of_the_file_is_not_opened() {
        let fx = fixture(&[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        let pins = fx.work.join(PINS);
        std::fs::remove_file(&pins).unwrap();
        let made = Command::new("mkfifo").arg(&pins).status().unwrap();
        assert!(made.success());
        assert!(!published_listing(&pins));
    }

    #[test]
    fn a_list_removed_from_the_default_branch_stops_counting() {
        let fx = fixture(&[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        // An old branch keeps the list the default branch drops.
        git(&fx.work, &["push", "-q", "origin", "HEAD:master"]);
        git(&fx.work, &["rm", "-q", EXCEPTIONS_FILE]);
        git(&fx.work, &["commit", "-qm", "drop"]);
        git(&fx.work, &["push", "-q", "origin", "HEAD:main"]);
        assert!(!published_listing(&fx.work.join(PINS)));
    }

    #[test]
    fn the_usual_names_stand_in_for_an_unrecorded_default_branch() {
        let fx = fixture(&[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        git(&fx.work, &["remote", "set-head", "origin", "-d"]);
        assert!(published_listing(&fx.work.join(PINS)));
        git(&fx.work, &["push", "-q", "origin", "HEAD:master"]);
        git(&fx.work, &["update-ref", "-d", "refs/remotes/origin/main"]);
        assert!(published_listing(&fx.work.join(PINS)));
    }

    #[test]
    fn a_linked_worktree_reads_the_same_list() {
        let fx = fixture(&[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        git(&fx.work, &["worktree", "add", "-q", "../linked"]);
        assert!(published_listing(&fx._tmp.path().join("linked").join(PINS)));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_judged_by_the_name_it_points_at() {
        let fx = fixture(&[
            ("production.env", "A=1\n"),
            (EXCEPTIONS_FILE, "production.env\n"),
        ]);
        std::os::unix::fs::symlink("production.env", fx.work.join("pins.env")).unwrap();
        assert!(!published_listing(&fx.work.join("pins.env")));
    }

    #[test]
    fn a_token_added_locally_keeps_the_block() {
        let fx = fixture(&[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        let token = format!("ghp_{}", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5");
        write(&fx.work, &[(PINS, &format!("{PINS_BODY}GH={token}\n"))]);
        assert!(!published_listing(&fx.work.join(PINS)));
    }

    #[test]
    fn unlistable_and_environment_names_stay_blocked() {
        for name in [".env", "production.env", "api-keys.env", "db-password.env"] {
            let fx = fixture(&[(name, "A=1\n"), (EXCEPTIONS_FILE, &format!("{name}\n"))]);
            assert!(!published_listing(&fx.work.join(name)), "{name}");
        }
    }

    #[test]
    fn unlisted_file_and_no_checkout_stay_blocked() {
        let fx = fixture(&[(PINS, PINS_BODY), (EXCEPTIONS_FILE, "other.env\n")]);
        assert!(!published_listing(&fx.work.join(PINS)));
        let loose = tempfile::tempdir().unwrap();
        std::fs::write(loose.path().join("pins.env"), PINS_BODY).unwrap();
        assert!(!published_listing(&loose.path().join("pins.env")));
    }

    #[cfg(unix)]
    #[test]
    fn a_listed_path_that_links_out_of_the_checkout_stays_blocked() {
        let fx = fixture(&[(EXCEPTIONS_FILE, &format!("{PINS}\n"))]);
        let outside = fx._tmp.path().join("outside.env");
        std::fs::write(&outside, PINS_BODY).unwrap();
        std::fs::create_dir_all(fx.work.join("deploy")).unwrap();
        std::os::unix::fs::symlink(&outside, fx.work.join(PINS)).unwrap();
        assert!(!published_listing(&fx.work.join(PINS)));
    }
}
