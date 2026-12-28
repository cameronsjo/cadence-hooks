//! Block a `git push` that would publish a secret (cameronsjo/cadence-hooks#890,
//! the guard half of #237).
//!
//! The entry posture makes push a default, unprompted action, which removes the
//! last informal checkpoint between a committed secret and public history.
//! This guard is the mechanical replacement: it scans what a push would
//! publish and refuses when a commit adds a secret-named file or a credential
//! token, or a commit or tag message carries one. A push it cannot fully read
//! goes ahead with a warning naming why: only a secret it found blocks
//! (cameronsjo/cadence-hooks#1373).
//!
//! **Trigger and range come from core.** [`push_invocations`] finds every push
//! the command runs (wrappers, `-C`, substitutions, refspecs). This module owns
//! the range and the scan. The range for a named source is
//! `git rev-list <src> --not --remotes` (positive ref BEFORE `--not`: the other
//! order negates the ref too and scans nothing): a commit reachable from ANY
//! remote-tracking ref reads as published, so a fork flow (a branch based on
//! `upstream/main` pushed to `origin`) does not re-scan upstream's history.
//! `--all`/`--branches` widen to every branch, `--mirror` (flag or
//! `remote.<dest>.mirror`) to every ref, `--tags` adds every tag. `tag <name>`
//! reads as `refs/tags/<name>`, `@` as `HEAD`.
//!
//! **Scan.** One `git log -p -U0 --cc --root` over the outbound range, so a
//! secret added and then removed inside the range is still seen (a net diff
//! misses it). Merge commits use `--cc`, which shows exactly the content a merge
//! introduces that no parent had. Content goes through
//! [`crate::credential_scan`] (the #1022 token shapes) and
//! [`scan_secret_values`]; names go through [`is_blocked`]. A second pass reads
//! the same commits as RAW objects (`git cat-file --batch`, header and
//! message, never re-encoded by an `encoding` header or
//! `i18n.logOutputEncoding`) through the same text scanner. Every named source
//! is read by its UNPEELED object, whatever its ref path or a raw sha: a tag
//! object is scanned raw and must tag a commit. Annotated tags `--tags`,
//! `--mirror` and `--follow-tags`/`push.followTags` publish are read the same
//! way, and every ref name the push writes (both sides of each refspec, the
//! current branch of a bare push, every ref a widening flag enumerates) goes
//! through the text scanner too. The block message carries short sha, path
//! and pattern name, never the value; a ref name carrying one is withheld.
//!
//! **Every spawn reads the objects the push sends.** Replace refs are off
//! (`--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS`), and the patch pass pins
//! the config that can hide content: `--root` (`log.showRoot`), `--no-relative`
//! (`diff.relative`), `--no-ext-diff`, `--no-textconv`, `--text`,
//! `--no-renames`, forced `a/`/`b/` prefixes and `core.quotePath=false`.
//!
//! **Warns, never blocks, on what it cannot read.** This guard never reads
//! "git said nothing useful" as "nothing to push", but it does not refuse
//! either (cameronsjo/cadence-hooks#1373): an unresolved invocation, an
//! unreadable or unsafe source, a source or tag that is not a commit (a tree
//! or blob publishes content no patch shows), a nested tag, a submodule push
//! (`--recurse-submodules=on-demand|only`, the same in
//! `push.recurseSubmodules`, or `submodule.recurse`) in a repository that has
//! submodules (a top-level `.gitmodules` or a gitlink in the index), a failed,
//! unavailable or timed-out git spawn, a range over [`MAX_COMMITS`], a patch
//! over [`MAX_LOG_BYTES`], too many refspecs, an unparseable diff header — each
//! lets the push go ahead with a warning that says which, and the fix when
//! there is one. `git send-pack`, `git http-push` and the remote helpers
//! (`git remote-<transport>`, never the builtin `git remote`), with their
//! `git-<name>` executables, publish without `git push` and warn; so do a
//! dashed `git-push` executable and an `exec -a` naming a `git`-prefixed
//! argv[0] (git dispatches on it), which this does not model. So do a named
//! source spelled as a full-length object id that a ref is also named like
//! (git pushes the ref, `rev-parse` would read the object) and an outbound
//! commit whose `encoding` header is not UTF-8, US-ASCII or ISO-8859-* (a
//! token in it need not be ASCII bytes). A warning never ends the scan: the
//! parts of the push that could be read are still scanned, and a later push
//! in the same command still is, so a secret found anywhere blocks.
//!
//! **Aliases are not followed.** A `git <sub>` the config defines as an alias
//! that pushes reaches git unread and goes ahead with no warning. The alias
//! probe that used to refuse every subcommand it could not prove a builtin
//! (a directory or config it could not see, `help.autocorrect`, a wrapper's
//! `"$@"`) blocked ordinary commands far more often than it found a push, and
//! an alias that publishes is a deliberate setup, not the slip this guard is
//! for.
//!
//! **Bounded.** Every git spawn goes through `run_bounded_capped_input`
//! (process-group kill, stdout cap, shared hook deadline, stdin written from
//! its own thread). The commit cap is applied to git itself (`rev-list -n`),
//! so an entire first-push history is never buffered.
//!
//! **Deliberately allowed** (each documented, none silent):
//! - `--dry-run`/`-n` pushes and pure deletions (nothing is published);
//! - commits already reachable from ANY remote-tracking ref. That trusts,
//!   as published: a commit that is only on ANOTHER remote (a private
//!   upstream's history pushed to a public fork reads as already out); a
//!   remote-tracking ref that is stale, or was fabricated or moved by an
//!   EARLIER command (`git update-ref refs/remotes/...`, a fetch refspec
//!   writing another remote's refs) — only this command's own text is read;
//!   and a push whose real destination differs from its name
//!   (`remote.<name>.pushurl`, `url.<base>.pushInsteadOf`);
//! - **every file of a repository whose top-level path has a
//!   `cadence-hooks` component** — a whole-repo exemption from the content
//!   scan (the `prevent-secret-writes` one), because this repository's
//!   sources hold hundreds of fake tokens in unit tests. It keys on the
//!   repository's own location only: a `cadence-hooks/` directory inside any
//!   other repository is scanned. A known residual: any other checkout under
//!   such a component is content-exempt. Names and messages are still
//!   checked;
//! - a secret-*named* check skipped for a safe-template name (a
//!   [`crate::secret_patterns::SAFE_SUFFIXES`] suffix: `.example`,
//!   `.template`, `.sample`, `.defaults`, `.test`, `.ci`, `.pub`). Their
//!   CONTENT is still scanned;
//! - a secret-*named* check skipped for a path the repository vouches for:
//!   one exact repo-relative path per line of `.cadence/secret-name-exceptions`
//!   ([`EXCEPTIONS_FILE`]), leading UTF-8 BOM stripped, whole-line `#` comments
//!   and blank lines ignored (no inline comments), read from
//!   the tree of the commit that carries the file (so the entry must be
//!   committed with it or before it; a working-tree edit counts for nothing).
//!   Entries are literals: absolute, `..`, backslash and glob entries (`* ? [ ] { }`) are
//!   dropped. Only a `<stem>.env` name whose stem names no secret
//!   (`deploy-pins.env`) can be listed: the canonical dotenv files (`.env`,
//!   `.env.local`, `.env.keys`, `.envrc`) hold secrets by convention, and key
//!   material and credential stores are binary or base64, neither of which
//!   the token scan can judge. The CONTENT of a listed path is still scanned, and in a
//!   content-exempt repository the list is ignored, so no path skips both
//!   checks. The list is read only when a name check would block (at most
//!   [`MAX_EXCEPTION_COMMITS`] commits), so pushes without one pay nothing.
//!   A listed name whose stem is only an environment (`production.env`,
//!   `dev.env`; [`BARE_ENV_STEMS`]) asks the operator instead of going
//!   ahead, since that is where real secrets usually sit.
//!   An entry no remote has yet ([`NEW_ENTRY_WHAT`]) asks too: the list is
//!   the one allow source here the agent can write, so the push that adds an
//!   entry is confirmed by the operator, and only entries already published
//!   (in a boundary commit's list) go ahead silently — recording a bypass
//!   provenance row naming [`EXCEPTIONS_FILE`] (cadence-ecosystem
//!   ADR-0046 rule 2);
//! - deleting a secret-named file (removal publishes no content);
//! - a submodule-recursing push in a repository with no submodules;
//! - secrets outside the corpus (no entropy scan; token *grammar* only), and
//!   Git LFS content: only the pointer file is in the commit, so the object
//!   the LFS pre-push hook uploads is never scanned.
//!
//! **Over-blocks on purpose:** `--tags` re-reads every tag and `--mirror`
//! every ref, published or not; `--follow-tags` re-reads every annotated tag
//! reachable from what is pushed, including tags the remote already has. A
//! submodule-recursing push in a repository whose index is too large to list
//! (over ~300k entries) warns as too large to check for submodules.
//! A git command that sets, on its own command line, a value git runs as a
//! command (`-c core.sshCommand=…`, `-c core.pager=…`, `-c credential.helper=…`,
//! a `GIT_SSH_COMMAND=`/`GIT_PAGER=` prefix, …) reads as a push core cannot
//! resolve and warns whatever its subcommand, `GIT_SSH_COMMAND='ssh -i
//! key' git push` included; the value is not parsed. An empty value and a
//! pager of `cat` are not counted (cameronsjo/cadence-hooks#1231), and neither
//! is a prefix that sets both an empty `GIT_CONFIG_PARAMETERS` and a
//! `GIT_CONFIG_COUNT` of `0` or empty, which gives git no config
//! (cameronsjo/cadence-hooks#1378); one of the two alone still counts. A push under
//! any `GIT_CONFIG*` prefix still warns.
//!
//! **Not covered:** pushes core does not detect — `gh repo create --push`,
//! `git subtree push`, a `git-<name>` executable on `PATH` other than
//! `send-pack`/`http-push`/`push`/`remote-*`, and a push inside a script file;
//! a git config key written by the same command through anything but
//! `git config`/`git remote` (an editor, a redirect into `.git/config`); a
//! pushed commit on another branch that adds a submodule the index and
//! top-level `.gitmodules` do not show; a push through an alias; and a push
//! hidden behind a brace word the parser could not expand (cadence-ecosystem
//! ADR-0046: guards judge what they read).
//!
//! The one escape is [`ESCAPE_ENV`], read from the hook's environment, which
//! allows a found secret AND records a bypass row. A warning needs no escape.

use crate::credential_scan::{self, CredHit};
use crate::secret_patterns::{
    BLOCKED_FILENAMES, BLOCKED_PATH_FRAGMENTS, Filename, PRIVATE_KEY_VALUE, is_blocked,
    is_env_family_secret_at, is_key_material_name, is_safe_template, is_secret_scan_exempt,
    scan_secret_values,
};
use cadence_hooks_core::deadline::{self, BudgetState};
use cadence_hooks_core::push::{PushInvocation, is_safe_ref, push_invocations};
use cadence_hooks_core::shell::{
    GitSpawn, LocatedSegment, command_segments_with_dirs, command_word,
    contains_ignoring_ascii_case, executable_tokens, peel_command_runners,
    run_bounded_capped_input, segment_work_dirs, skip_git_global_options, strip_group_wrappers,
    unescape_word,
};
use cadence_hooks_core::worktree::is_truthy;
use cadence_hooks_core::{BypassProvenance, Check, CheckResult, HookInput};
use regex::Regex;
use std::process::Command;
use std::sync::LazyLock;
use std::time::Duration;

/// The per-invocation acknowledgement: set truthy in the hook's environment.
const ESCAPE_ENV: &str = "CADENCE_ALLOW_SECRET_PUSH";

/// Most outbound commits scanned; a larger range blocks.
const MAX_COMMITS: usize = 2000;
/// Most patch bytes read; a larger patch blocks.
const MAX_LOG_BYTES: usize = 32 << 20;
/// Most commit-message bytes read.
const MAX_MESSAGE_BYTES: usize = 8 << 20;
/// Most refspec sources one push may name before the guard refuses to model it.
const MAX_SOURCES: usize = 16;
/// Most bytes of tag-object text read.
const MAX_TAG_BYTES: usize = 8 << 20;
/// Most bytes of config read.
const MAX_CONFIG_BYTES: usize = 1 << 20;
/// Most findings named in one message.
const MAX_HITS: usize = 5;
/// Ceiling for one small spawn, under the shared hook deadline.
#[cfg(not(test))]
const SPAWN_CAP: Duration = Duration::from_millis(2000);
/// Unit tests run the guard against real git fixtures with no hook deadline
/// armed, so this cap alone bounds each probe there (see [`git_bytes`]). On a
/// loaded Windows runner a healthy `git config` probe passed 2 s, and the timed-out probe
/// turned an expected allow into a fail-closed block
/// (cameronsjo/cadence-hooks#1319). No test depends on a probe timing out;
/// the production cap above is unchanged, and an armed deadline still bounds
/// every spawn.
#[cfg(test)]
const SPAWN_CAP: Duration = Duration::from_secs(30);
/// Ceiling for a scan spawn when the deadline is disabled
/// (`CADENCE_HOOK_DEADLINE_MS=0`). Under an armed deadline a scan spawn takes
/// whatever the shared budget has left.
const LONG_CAP: Duration = Duration::from_secs(20);

/// Decides, from the ABSOLUTE path, whether the content scan is skipped.
type Exempt = fn(&str) -> bool;

/// The repository's list of reviewed non-secret paths, at the repo root of
/// each outbound commit's tree.
const EXCEPTIONS_FILE: &str = ".cadence/secret-name-exceptions";
/// Most bytes of one exceptions list read.
const MAX_EXCEPTIONS_BYTES: usize = 64 << 10;
/// Most distinct commits whose exceptions list is read; past this, every
/// secret-named hit stands.
const MAX_EXCEPTION_COMMITS: usize = 32;

/// Per outbound commit (full SHA), the paths its own tree lists in
/// [`EXCEPTIONS_FILE`].
type Exceptions = std::collections::HashMap<String, std::collections::HashSet<String>>;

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
fn has_secret_stem(stem: &str) -> bool {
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
const BARE_ENV_STEMS: &[&str] = &[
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
/// The `what` of a listed environment-named file: its push asks, never blocks.
const LISTED_ENV_WHAT: &str = "listed environment-named file";
/// The `what` of a listed path whose entry no remote has yet: the push that
/// adds the entry asks, so an agent's own edit to the list is never a silent
/// allow (cadence-ecosystem ADR-0046 rule 2).
const NEW_ENTRY_WHAT: &str = "list entry not yet on a remote";

/// Does this hit ask the operator rather than block?
fn is_ask(h: &Hit) -> bool {
    h.what == LISTED_ENV_WHAT || h.what == NEW_ENTRY_WHAT
}

/// Is this a `<stem>.env` name whose stem is only an environment name?
fn bare_env_stem(name: &str) -> bool {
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
fn listable(name: &str, path: &str) -> bool {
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
fn parse_exceptions(body: &str) -> std::collections::HashSet<String> {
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

/// Read [`EXCEPTIONS_FILE`] from each commit's own tree. A commit whose tree
/// has no list gets none; a list git cannot read (too large, git down) also
/// gets none, so its hits stand.
fn read_exceptions(work_dir: &str, shas: &[String]) -> Exceptions {
    let mut out = Exceptions::new();
    if shas.len() > MAX_EXCEPTION_COMMITS {
        return out;
    }
    for sha in shas {
        let spec = format!("{sha}:{EXCEPTIONS_FILE}");
        if let Git::Ok(body) = git(
            work_dir,
            &["cat-file", "blob", &spec],
            MAX_EXCEPTIONS_BYTES,
            Budget::Probe,
        ) {
            out.insert(sha.clone(), parse_exceptions(&body));
        }
    }
    out
}

/// Entries some remote already has: the union of the lists in the range's
/// boundary commits, the published parents of the outbound commits. A first
/// push has no boundary, so nothing is published and every listed path asks.
/// A boundary git cannot read, or one past [`MAX_EXCEPTION_COMMITS`], also
/// publishes nothing: the fail direction is an ask, never a silent allow.
fn published_exceptions(work_dir: &str, range: &Range) -> std::collections::HashSet<String> {
    let mut args = vec!["rev-list", "--boundary"];
    args.extend(range_args(range));
    args.push("--");
    let Git::Ok(out) = git(work_dir, &args, MAX_LOG_BYTES, Budget::Probe) else {
        return std::collections::HashSet::new();
    };
    let boundary: Vec<String> = out
        .lines()
        .filter_map(|l| l.strip_prefix('-'))
        .map(str::to_string)
        .collect();
    read_exceptions(work_dir, &boundary)
        .into_values()
        .flatten()
        .collect()
}

/// One git answer, with the four outcomes kept apart.
enum Git<T = String> {
    Ok(T),
    /// The stdout cap was reached.
    Capped,
    /// git ran and exited non-zero (the code, when it had one).
    Failed(Option<i32>),
    /// Could not spawn, or the deadline expired.
    Down,
}

/// How much of the shared deadline a spawn may take.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Budget {
    /// A probe: at most [`SPAWN_CAP`].
    Probe,
    /// A scan (the patch and message passes): whatever the shared hook budget
    /// has left, so a large but honest range is not refused at 2 s.
    Scan,
}

fn git(work_dir: &str, args: &[&str], max_stdout: usize, budget: Budget) -> Git {
    match git_bytes(work_dir, args, max_stdout, budget, None) {
        Git::Ok(bytes) => Git::Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Git::Capped => Git::Capped,
        Git::Failed(code) => Git::Failed(code),
        Git::Down => Git::Down,
    }
}

/// [`git`] with raw stdout and optional stdin (`cat-file --batch`).
fn git_bytes(
    work_dir: &str,
    args: &[&str],
    max_stdout: usize,
    budget: Budget,
    input: Option<Vec<u8>>,
) -> Git<Vec<u8>> {
    let cap = |full: Duration| match budget {
        Budget::Probe => full.min(SPAWN_CAP),
        Budget::Scan => full,
    };
    let timeout = match deadline::state() {
        BudgetState::Armed(left) if left.is_zero() => {
            deadline::note_hit();
            return Git::Down;
        }
        BudgetState::Armed(left) => cap(left),
        #[cfg(not(test))]
        BudgetState::Unarmed(total) => cap(total),
        // A unit test arms no deadline: it takes the caps of a disabled one
        // (the generous test `SPAWN_CAP`, and `LONG_CAP` for a scan) rather
        // than the CLI's 3 s per-spawn budget.
        #[cfg(test)]
        BudgetState::Unarmed(_) => match budget {
            Budget::Probe => SPAWN_CAP,
            Budget::Scan => LONG_CAP,
        },
        BudgetState::Disabled => match budget {
            Budget::Probe => SPAWN_CAP,
            Budget::Scan => LONG_CAP,
        },
    };
    let mut cmd = Command::new("git");
    // Replace refs would make every read here see other objects than the ones
    // the push sends (`refs/replace/*` is honoured by log, not pack-objects).
    cmd.env("GIT_NO_REPLACE_OBJECTS", "1")
        .arg("--no-replace-objects")
        .arg("-C")
        .arg(work_dir)
        .args(args);
    match run_bounded_capped_input(&mut cmd, timeout, Some(max_stdout), input) {
        GitSpawn::Completed(out) if out.status.success() => Git::Ok(out.stdout),
        GitSpawn::Completed(out) => Git::Failed(out.status.code()),
        // The stdout cap kills the child, so its status says nothing; the
        // length says whether the cap was the reason.
        GitSpawn::Truncated(out) if out.stdout.len() >= max_stdout => Git::Capped,
        GitSpawn::Truncated(_) | GitSpawn::SpawnFailed | GitSpawn::TimedOut => Git::Down,
    }
}

/// Why the push cannot be allowed.
enum Stop {
    /// The range could not be fully scanned.
    Refused(String),
    /// The same, with a cause-specific fix that replaces the generic "narrow
    /// the push" advice (cameronsjo/cadence-hooks#1381, #1384, #1386).
    Advised { why: String, fix: String },
    /// Findings, newest commit first.
    Found(Vec<Hit>),
}

struct Hit {
    sha: String,
    path: String,
    what: String,
}

/// Printable, bounded rendering of attacker-controlled text.
fn sane(text: &str) -> String {
    text.chars()
        .take(120)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// What else the command does that changes what a push publishes, read from
/// its text: config it writes with `git config`/`git remote` (before the push
/// runs, so the repository probe cannot see it) and `-c` globals. A mention
/// only ever makes the judgment stricter.
#[derive(Default)]
struct CommandHints {
    follow_tags: bool,
    mirror: bool,
    recurse_submodules: bool,
}

/// One `git` invocation the command runs: the words from its subcommand on.
struct GitCall {
    globals: Vec<String>,
    rest: Vec<String>,
    /// git runs under a name that picks its subcommand: a dashed `git-push`
    /// executable, or `exec -a <name>` (git dispatches on argv[0]).
    renamed: bool,
}

/// Plumbing that publishes objects without `git push`.
const RAW_PUSH_COMMANDS: &[&str] = &["send-pack", "http-push"];

/// A subcommand that publishes objects this guard cannot scan: raw push
/// plumbing, or a remote helper (`remote-https`, `remote-ext`, ...), which
/// takes `push` commands on stdin. The builtin `git remote` is not one.
fn unscannable_push(sub: &str) -> bool {
    RAW_PUSH_COMMANDS.contains(&sub) || sub.starts_with("remote-")
}

/// Does `exec`'s own option list (`-a NAME`, `-aNAME`, `-ca NAME`) set argv[0]
/// to a `git`-prefixed name, or to one this cannot read? git dispatches on
/// argv[0], so `exec -a git-push git origin b` pushes.
fn exec_renames_git(args: &[String]) -> bool {
    let mut words = args.iter().map(|w| unescape_word(w));
    while let Some(word) = words.next() {
        let Some(flags) = word
            .strip_prefix('-')
            .filter(|f| !f.is_empty() && *f != "-")
        else {
            return false;
        };
        if let Some(at) = flags.find('a') {
            let name = match &flags[at + 1..] {
                "" => match words.next() {
                    Some(name) => name.into_owned(),
                    None => return false,
                },
                attached => attached.to_string(),
            };
            return name.contains(['$', '`']) || command_word(&name).starts_with("git");
        }
    }
    false
}

fn git_calls(command: &str, cwd: &str) -> Vec<GitCall> {
    if !contains_ignoring_ascii_case(command, "git") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (segment, _dir) in command_segments_with_dirs(command, cwd) {
        let tokens = executable_tokens(&segment);
        let argv = peel_command_runners(&tokens);
        let Some(first) = argv.first() else { continue };
        let word = command_word(first);
        // `git-send-pack` or `git-push` run as its own executable is the same
        // push.
        let dashed = word
            .strip_prefix("git-")
            .filter(|sub| *sub == "push" || unscannable_push(sub));
        let exec_renamed = word == "exec" && exec_renames_git(&argv[1..]);
        if word != "git" && dashed.is_none() && !exec_renamed {
            continue;
        }
        if exec_renamed {
            out.push(GitCall {
                globals: Vec::new(),
                rest: vec!["exec -a".to_string()],
                renamed: true,
            });
            continue;
        }
        if let Some(sub) = dashed {
            out.push(GitCall {
                globals: Vec::new(),
                rest: std::iter::once(sub.to_string())
                    .chain(argv[1..].iter().map(|w| unescape_word(w).into_owned()))
                    .collect(),
                renamed: sub == "push",
            });
            continue;
        }
        let rest = skip_git_global_options(&argv[1..]);
        let globals = &argv[1..argv.len() - rest.len()];
        out.push(GitCall {
            globals: globals
                .iter()
                .map(|w| unescape_word(w).into_owned())
                .collect(),
            rest: rest.iter().map(|w| unescape_word(w).into_owned()).collect(),
            renamed: false,
        });
    }
    out
}

fn command_hints(calls: &[GitCall]) -> CommandHints {
    let mut hints = CommandHints::default();
    for call in calls {
        let sub = call.rest.first().map(|s| s.to_ascii_lowercase());
        let config_words: Vec<&String> = match sub.as_deref() {
            Some("config") | Some("remote") => call.rest[1..].iter().collect(),
            _ => Vec::new(),
        };
        for word in call.globals.iter().chain(config_words.iter().copied()) {
            let lower = word.to_ascii_lowercase();
            hints.follow_tags |= lower.contains("push.followtags");
            hints.recurse_submodules |=
                lower.contains("push.recursesubmodules") || lower.contains("submodule.recurse");
            hints.mirror |= lower.contains(".mirror") || lower.starts_with("--mirror");
        }
    }
    hints
}

/// Read `git config -z --get-regexp <regex>` as `(key, value)` pairs. A key
/// with no value reads as `true`, which is what git's boolean parser does.
fn read_config(dir: &str, regex: &str) -> Result<Vec<(String, String)>, Stop> {
    match git(
        dir,
        &["config", "-z", "--get-regexp", regex],
        MAX_CONFIG_BYTES,
        Budget::Probe,
    ) {
        Git::Ok(text) => Ok(text
            .split('\0')
            .filter(|r| !r.is_empty())
            .map(|r| match r.split_once('\n') {
                Some((k, v)) => (k.to_string(), v.to_string()),
                None => (r.to_string(), "true".to_string()),
            })
            .collect()),
        // `--get-regexp` exits 1 when nothing matches.
        Git::Failed(Some(1)) => Ok(Vec::new()),
        Git::Capped => Err(Stop::Refused("the git config is too large to read".into())),
        Git::Failed(_) => Err(Stop::Refused("git could not read the config".into())),
        Git::Down => Err(Stop::Refused(
            "git was unavailable or timed out reading the config".into(),
        )),
    }
}

/// Why a `git` call the command makes publishes objects without a `git push`
/// this guard can read, if one does: raw push plumbing or a remote helper,
/// or git run under a name that picks its subcommand. Read from the text
/// only; it warns, never blocks.
fn unscannable_publisher(calls: &[GitCall]) -> Option<String> {
    for call in calls {
        let Some(sub) = call.rest.first() else {
            continue;
        };
        let sub = sub.to_ascii_lowercase();
        if call.renamed {
            return Some(format!(
                "`{}` runs git under a name that picks its subcommand (a dashed `git-push`, or \
                 `exec -a`), a push this guard cannot scan",
                if sub == "push" { "git-push" } else { "exec -a" }
            ));
        }
        if unscannable_push(&sub) {
            return Some(format!(
                "`git {}` publishes objects without `git push`, which this guard cannot scan",
                sane(&sub)
            ));
        }
    }
    None
}

/// The first directory the command changes to through a word only the shell
/// can resolve (`cd "$D"`, `pushd $(…)`, `git -C "$W"`, `env -C "$D"`), as
/// written less its quotes, for a message that names the real cause of a
/// block. Reads text only; it never decides a verdict.
fn unreadable_directory_token(command: &str) -> Option<String> {
    let unreadable = |word: &str| word.contains(['$', '`']);
    for segment in cadence_hooks_core::shell::command_segments(command) {
        let tokens = executable_tokens(cadence_hooks_core::shell::strip_group_wrappers(&segment));
        let mut words = tokens.iter().map(|w| unescape_word(w));
        if tokens
            .first()
            .is_some_and(|first| matches!(unescape_word(first).as_ref(), "cd" | "pushd"))
        {
            if let Some(target) = words.skip(1).find(|w| !w.starts_with('-') || unreadable(w))
                && unreadable(&target)
            {
                return Some(target.into_owned());
            }
            continue;
        }
        while let Some(word) = words.next() {
            if let Some(value) = word.strip_prefix("--chdir=")
                && unreadable(value)
            {
                return Some(value.to_string());
            }
            if matches!(word.as_ref(), "-C" | "--chdir")
                && let Some(value) = words.next()
                && unreadable(&value)
            {
                return Some(value.into_owned());
            }
        }
    }
    None
}

/// The ref names a push's sources resolve through, plus what else widens it.
struct Range {
    /// Refspec sources, each vetted by [`is_safe_ref`].
    sources: Vec<String>,
    /// `--all`: every branch.
    branches: bool,
    /// `--mirror` or `remote.<dest>.mirror`: every ref.
    mirror: bool,
    /// `--tags`.
    tags: bool,
    /// `--follow-tags`/`push.followTags`.
    follow_tags: bool,
    /// The ref names the refspecs write, for the name scan.
    names: Vec<String>,
}

/// The local sides the push names, vetted and normalized: `tag <name>` →
/// `refs/tags/<name>`, `tags/<name>` → `refs/tags/<name>`, `@` → `HEAD`.
fn sources_of(inv: &PushInvocation) -> Result<Vec<String>, Stop> {
    let mut sources: Vec<String> = Vec::new();
    let specs: Vec<_> = inv.refspecs.iter().filter(|s| !s.is_delete).collect();
    let mut i = 0;
    while i < specs.len() {
        let spec = specs[i];
        i += 1;
        let Some(source) = spec.source.as_deref() else {
            return Err(Stop::Refused(format!(
                "could not read the source of refspec `{}`",
                sane(&spec.raw)
            )));
        };
        let source = if !spec.implicit && spec.raw == "tag" {
            // `git push origin tag v1`: the keyword and its name are one ref.
            let Some(name) = specs.get(i).and_then(|s| s.source.as_deref()) else {
                return Err(Stop::Refused("`tag` with no tag name after it".to_string()));
            };
            i += 1;
            format!("refs/tags/{name}")
        } else if source == "@" {
            "HEAD".to_string()
        } else if let Some(name) = source.strip_prefix("tags/") {
            format!("refs/tags/{name}")
        } else {
            source.to_string()
        };
        if !is_safe_ref(&source) {
            let why = format!(
                "refspec source `{}` is not a plain ref name (revision expressions and globs \
                 cannot be scanned safely)",
                sane(&source)
            );
            // A variable source (`"$SHA:refs/heads/b"`) is usually the pinned
            // form the git-workflow rules recommend; its literal spelling is
            // scanned like a branch (cameronsjo/cadence-hooks#1386).
            if source.contains(['$', '`']) {
                return Err(Stop::Advised {
                    why,
                    fix: "Spell the source literally: for a pinned commit, run `git rev-parse \
                          HEAD` in one call, then push the literal SHA it prints in the next \
                          (`git push origin <40-hex sha>:refs/heads/<branch>`)"
                        .into(),
                });
            }
            return Err(Stop::Refused(why));
        }
        if !sources.contains(&source) {
            sources.push(source);
        }
    }
    if sources.len() > MAX_SOURCES {
        return Err(Stop::Refused(format!(
            "the push names {} refs, over the {MAX_SOURCES} this guard will model",
            sources.len()
        )));
    }
    Ok(sources)
}

/// git's boolean reading of a config value: `false`/`no`/`off`, an empty
/// value and any integer equal to zero are false; everything else — `true`,
/// `yes`, `on`, any other integer, and values git would reject — reads true,
/// the stricter side for every key this guard reads.
fn truthy(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    if matches!(value.as_str(), "false" | "no" | "off" | "") {
        return false;
    }
    value.parse::<i64>() != Ok(0)
}

/// Config keys the range depends on, read in one spawn.
const RANGE_CONFIG: &str = "^(push\\.(followtags|recursesubmodules)|submodule\\.recurse|\
    remote\\..*\\.mirror|remote\\.pushdefault|branch\\..*\\.(remote|pushremote))$";

/// The branch `HEAD` names, when it names one.
fn current_branch(work_dir: &str) -> Option<String> {
    match git(
        work_dir,
        &["symbolic-ref", "-q", "--short", "HEAD"],
        4096,
        Budget::Probe,
    ) {
        Git::Ok(b) if !b.trim().is_empty() => Some(b.trim().to_string()),
        _ => None,
    }
}

/// The configured remote this push goes to, for `remote.<dest>.mirror`: the
/// push's repository argument, or for a bare push `branch.<b>.pushRemote` /
/// `remote.pushDefault` / `branch.<b>.remote` / `origin`.
fn destination_remote(
    inv: &PushInvocation,
    cfg: &[(String, String)],
    branch: Option<&str>,
) -> String {
    let get = |key: &str| {
        cfg.iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };
    if let Some(repo) = &inv.repository {
        return repo.clone();
    }
    let per_branch = |key: &str| branch.and_then(|b| get(&format!("branch.{b}.{key}")));
    per_branch("pushremote")
        .or_else(|| get("remote.pushdefault"))
        .or_else(|| per_branch("remote"))
        .unwrap_or_else(|| "origin".to_string())
}

/// Does the repository have submodules a recursive push could publish: a
/// `.gitmodules` at the top, or a gitlink (mode 160000) in the index?
fn has_submodules(work_dir: &str) -> Result<bool, Stop> {
    let top = repository_root(work_dir)?;
    if std::path::Path::new(&top).join(".gitmodules").exists() {
        return Ok(true);
    }
    match git(
        work_dir,
        &["ls-files", "-s", "-z"],
        MAX_LOG_BYTES,
        Budget::Scan,
    ) {
        Git::Ok(text) => Ok(text.split('\0').any(|entry| entry.starts_with("160000 "))),
        Git::Capped => Err(Stop::Refused(
            "the index is too large to check for submodules".into(),
        )),
        Git::Failed(_) => Err(Stop::Refused(
            "git could not read the index to check for submodules".into(),
        )),
        Git::Down => Err(Stop::Refused(
            "git was unavailable or timed out checking for submodules".into(),
        )),
    }
}

fn range_of(inv: &PushInvocation, hints: &CommandHints) -> Result<Option<Range>, Stop> {
    let sources = sources_of(inv)?;
    let cfg = read_config(&inv.work_dir, RANGE_CONFIG)?;
    let get_bool = |key: &str| {
        cfg.iter()
            .rev()
            .find(|(k, _)| k == key)
            .is_some_and(|(_, v)| truthy(v))
    };

    // Submodule commits live in other repositories: nothing here can scan them.
    // The flag overrides config; among config sources any one is enough. Only
    // a repository that has submodules can recurse into one.
    let unscannable = |v: &str| {
        !matches!(
            v.to_ascii_lowercase().as_str(),
            "check" | "no" | "false" | "off"
        )
    };
    let recurse: Option<String> = match inv.recurse_submodules.as_deref() {
        Some(value) => unscannable(value).then(|| value.to_string()),
        None => cfg
            .iter()
            .find(|(k, v)| k == "push.recursesubmodules" && unscannable(v))
            .map(|(_, v)| v.clone())
            .or_else(|| get_bool("submodule.recurse").then(|| "submodule.recurse".to_string()))
            .or_else(|| {
                hints
                    .recurse_submodules
                    .then(|| "set by this command".to_string())
            }),
    };
    if let Some(value) = recurse
        && has_submodules(&inv.work_dir)?
    {
        return Err(Stop::Refused(format!(
            "the push recurses into submodules (`{}`), whose commits this guard cannot scan",
            sane(&value)
        )));
    }

    let implicit = inv.refspecs.iter().all(|r| r.implicit);
    let branch = if inv.repository.is_none() || implicit {
        current_branch(&inv.work_dir)
    } else {
        None
    };
    let dest = destination_remote(inv, &cfg, branch.as_deref());
    let mirror = inv.mirror || get_bool(&format!("remote.{dest}.mirror")) || hints.mirror;
    let follow_tags = inv
        .follow_tags
        .unwrap_or_else(|| get_bool("push.followtags") || hints.follow_tags);

    let widened = inv.all_or_mirror || mirror || inv.tags;
    // The implicit `HEAD` is not published by a push that widens: `--tags`
    // pushes only tags, `--all`/`--mirror` their own ref sets.
    let sources: Vec<String> = if widened && implicit {
        Vec::new()
    } else {
        sources
    };
    if sources.is_empty() && !widened {
        return Ok(None); // nothing but deletions: nothing is published
    }
    // Every ref name the push writes on the remote, for the name scan: both
    // sides of each refspec, and the current branch for a bare push.
    let mut names: Vec<String> = inv
        .refspecs
        .iter()
        .filter(|r| !r.is_delete && !r.implicit)
        .flat_map(|r| [r.source.clone(), r.destination.clone()])
        .flatten()
        .collect();
    if implicit && !widened {
        names.extend(branch);
    }
    Ok(Some(Range {
        sources,
        branches: inv.all_or_mirror && !inv.mirror,
        mirror,
        tags: inv.tags,
        follow_tags,
        names,
    }))
}

/// The range as `git rev-list`/`git log` arguments (no `--`).
fn range_args(range: &Range) -> Vec<&str> {
    let mut args: Vec<&str> = Vec::new();
    if range.mirror {
        args.push("--all");
    } else {
        if range.branches {
            args.push("--branches");
        }
        args.extend(range.sources.iter().map(String::as_str));
        if range.tags {
            args.push("--tags");
        }
    }
    // Reachable from ANY remote-tracking ref reads as published — see the
    // module docs for what that trusts.
    args.extend(["--not", "--remotes"]);
    args
}

fn describe(range: &Range) -> String {
    if range.mirror {
        "--mirror".to_string()
    } else if range.branches {
        "--all".to_string()
    } else if range.sources.is_empty() {
        "--tags".to_string()
    } else {
        format!(
            "`{}`",
            range
                .sources
                .iter()
                .map(|s| shown(s))
                .collect::<Vec<_>>()
                .join("`, `")
        )
    }
}

/// Every named source must peel to a commit: a ref or tag naming a tree or a
/// blob publishes content no commit patch shows.
fn sources_are_commits(work_dir: &str, range: &Range) -> Result<(), Stop> {
    let peeled: Vec<String> = range
        .sources
        .iter()
        .filter(|s| *s != "HEAD")
        .map(|s| format!("{s}^{{commit}}"))
        .collect();
    if peeled.is_empty() {
        return Ok(());
    }
    // One spawn for all of them: rev-parse exits non-zero on any name that
    // does not peel to a commit, or does not resolve at all.
    let mut args = vec!["rev-parse"];
    args.extend(peeled.iter().map(String::as_str));
    args.push("--");
    match git(work_dir, &args, 64 * 1024, Budget::Probe) {
        Git::Ok(_) => Ok(()),
        Git::Down => Err(Stop::Refused(
            "git was unavailable or timed out resolving the pushed refs".into(),
        )),
        _ => Err(Stop::Refused(format!(
            "{UNRESOLVED_RANGE} {} to a commit (a missing ref, or a ref or tag naming a \
             tree or blob, whose content this guard cannot scan)",
            describe(range)
        ))),
    }
}

/// Does `source` peel to a commit? A failed or timed-out probe reads as no.
fn peels_to_commit(work_dir: &str, source: &str) -> bool {
    let peeled = format!("{source}^{{commit}}");
    matches!(
        git(
            work_dir,
            &["rev-parse", "-q", "--verify", &peeled],
            4096,
            Budget::Probe
        ),
        Git::Ok(_)
    )
}

/// git push matches a refspec source against ref NAMES before reading it as
/// an object id, while `rev-parse` and `cat-file` take a full-length hex name
/// as the object: a ref named like one (`refs/heads/<hex>`, `refs/tags/<hex>`,
/// `refs/remotes/<hex>/HEAD`) makes the scan read a different commit than the
/// push sends. One bounded `for-each-ref` over every such name; any match, or
/// no answer, refuses.
fn hex_sources_are_not_ref_names(work_dir: &str, range: &Range) -> Result<(), Stop> {
    let hex: Vec<&String> = range
        .sources
        .iter()
        .filter(|s| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    let Some(first) = hex.first() else {
        return Ok(());
    };
    let patterns: Vec<String> = hex
        .iter()
        .flat_map(|h| {
            [
                format!("refs/{h}"),
                format!("refs/*/{h}"),
                format!("refs/*/*/{h}"),
                format!("refs/remotes/{h}/HEAD"),
            ]
        })
        .collect();
    let mut args = vec!["for-each-ref", "--count=1", "--format=%(refname)"];
    args.extend(patterns.iter().map(String::as_str));
    match git(work_dir, &args, 64 * 1024, Budget::Probe) {
        Git::Ok(out) if out.trim().is_empty() => Ok(()),
        Git::Ok(_) | Git::Capped => Err(Stop::Refused(format!(
            "a ref is named like an object id the push names (`{}`): git pushes the ref, \
             while this guard would read the object",
            sane(first)
        ))),
        Git::Failed(_) => Err(Stop::Refused(
            "git could not list the refs named like an object id the push names".into(),
        )),
        Git::Down => Err(Stop::Refused(
            "git was unavailable or timed out listing refs named like an object id".into(),
        )),
    }
}

/// The outbound commits, newest first, capped at [`MAX_COMMITS`]. Second
/// value: the range held more than that.
fn outbound(work_dir: &str, range: &Range) -> Result<(Vec<String>, bool), Stop> {
    let limit = (MAX_COMMITS + 1).to_string();
    let mut args: Vec<&str> = vec!["rev-list", "-n", &limit];
    args.extend(range_args(range));
    args.push("--");
    match git(work_dir, &args, (MAX_COMMITS + 2) * 66, Budget::Probe) {
        Git::Ok(text) => {
            let mut shas: Vec<String> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect();
            let over = shas.len() > MAX_COMMITS;
            shas.truncate(MAX_COMMITS);
            Ok((shas, over))
        }
        Git::Capped => Err(Stop::Refused(format!(
            "the range is too large to fully scan (over {MAX_COMMITS} commits)"
        ))),
        Git::Failed(_) => Err(Stop::Refused(format!(
            "{UNRESOLVED_RANGE} the outbound range for {}",
            describe(range)
        ))),
        Git::Down => Err(Stop::Refused(
            "git was unavailable or timed out while resolving the outbound range".into(),
        )),
    }
}

/// How far past a private-key header its body may start, in characters: room
/// for the `Proc-Type`/`DEK-Info` lines of an encrypted key.
const KEY_BODY_WINDOW: usize = 600;

/// Shortest unbroken base64 run read as key material. A PEM body line holds
/// 64 characters, longer than any word near a header in code or prose.
const KEY_BODY_RUN: usize = 40;

/// Does key material follow the private-key header at `offset`? A header with
/// none is a pattern that finds keys, a parser's constant, or a doc's sample.
fn key_body_follows(text: &str, offset: usize) -> bool {
    // Past the header's own dashes, so the next marker is another block's.
    let after = text.get(offset..).unwrap_or("").trim_start_matches('-');
    let window = after
        .char_indices()
        .nth(KEY_BODY_WINDOW)
        .map_or(after, |(end, _)| &after[..end]);
    let end = ["-----END", "-----BEGIN"]
        .iter()
        .filter_map(|marker| window.find(marker))
        .min()
        .unwrap_or(window.len());
    let mut run = 0;
    for c in window[..end].chars() {
        match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '/' | '=' => run += 1,
            // JSON may write `/` as `\/`.
            '\\' => {}
            _ => run = 0,
        }
        if run >= KEY_BODY_RUN {
            return true;
        }
    }
    false
}

/// The first line of an unencrypted private key's body: RSA (PKCS#1 and
/// PKCS#8), EC (SEC 1 and PKCS#8, P-256, P-384, P-521 and secp256k1),
/// Ed25519, Ed448, X25519, X448 and OpenSSH. A certificate, request or public
/// key starts differently. A push can add this
/// line alone, when a real key replaces the placeholder under a header that is
/// already there.
static KEY_BODY_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:^|[^A-Za-z0-9+/]|\\n)(?:MII[A-Za-z0-9+/]{3}IBA[AD]|MH[Qc]CAQEE|MIGkAgEBBD|MIHcAgEBBEI",
        // Any EC key in PKCS#8, long and short lengths.
        r"|MI[GH][A-Za-z0-9+/]AgEAMB[MA]GByqGSM49|M[A-H][A-Za-z0-9+/]CAQAwE[wA]YHKoZIzj0",
        r"|M(?:C4|EY|Ec)CAQAwBQYDK2V[uvwx]|b3BlbnNzaC1rZXktdjE)",
        r"[A-Za-z0-9+/\\]{30}"
    ))
    .expect("key body pattern compiles")
});

/// Does `text` hold the start of a key body ([`KEY_BODY_START`]) that is not a
/// published test key? Go's tests label theirs `TESTING KEY` so that secret
/// scanners pass over them.
fn holds_bare_key_body(text: &str) -> bool {
    KEY_BODY_START.find_iter(text).any(|m| {
        !text[..m.end()]
            .rsplit_once("-----")
            .is_some_and(|(label, body)| {
                // Only a `BEGIN` line vouches for what follows it; an `END`
                // line is followed by something else.
                let label = label.rsplit("-----").next().unwrap_or("");
                label.starts_with("BEGIN ")
                    && label.ends_with("TESTING KEY")
                    && body
                        .trim_start_matches(['\n', '\r', '\\', 'n', ' ', '\t'])
                        .len()
                        < 64
            })
    })
}

/// Scan text with both corpora; the first pattern name, never the value. A
/// private-key header counts only when a key body follows it, and the start of
/// a key body counts on its own ([`KEY_BODY_START`]).
fn scan_text(text: &str) -> Option<String> {
    let hits = credential_scan::scan(text);
    let is_header = |hit: &CredHit| hit.kind == credential_scan::PEM_KIND;
    let found = hits
        .iter()
        .find(|hit| !is_header(hit) || key_body_follows(text, hit.offset))
        // The scan stopped at its cap, so what follows was not read.
        .or_else(|| {
            hits.last()
                .filter(|_| hits.len() >= credential_scan::MAX_HITS)
        });
    if let Some(hit) = found {
        return Some(hit.kind.to_string());
    }
    // This corpus names a private key only when nothing else matched.
    scan_secret_values(text)
        .filter(|&kind| {
            kind != PRIVATE_KEY_VALUE
                || text.match_indices("-----BEGIN").any(|(offset, begin)| {
                    let label = text[offset + begin.len()..].split("-----").next();
                    label.is_some_and(|label| label.contains("PRIVATE"))
                        && key_body_follows(text, offset)
                })
        })
        .or_else(|| holds_bare_key_body(text).then_some(PRIVATE_KEY_VALUE))
        .map(str::to_string)
}

/// The path git printed in a `diff --git a/P b/P` header (no-renames, forced
/// `a/`/`b/` prefixes, so both sides are the same path). `None` when it cannot
/// be read: the caller warns, and still scans the content under it.
fn header_path(rest: &str) -> Option<String> {
    if let Some(quoted) = rest.strip_prefix('"') {
        let mut end = None;
        let mut escaped = false;
        for (i, c) in quoted.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => {
                    end = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let inner = &quoted[..end?];
        return inner.strip_prefix("a/").map(unquote);
    }
    let len = rest.len().checked_sub(5)?;
    if len == 0 || len % 2 != 0 {
        return None;
    }
    let path = rest.get(2..2 + len / 2)?;
    (rest.starts_with("a/") && rest.get(2 + len / 2..)? == format!(" b/{path}"))
        .then(|| path.to_string())
}

/// Undo git's C-style path quoting: `\"`, `\\`, `\a \b \t \n \v \f \r`, and
/// `\NNN` octal bytes (which may spell UTF-8 together).
fn unquote(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' || i + 1 >= bytes.len() {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let c = bytes[i + 1];
        let simple = match c {
            b'a' => Some(0x07),
            b'b' => Some(0x08),
            b't' => Some(b'\t'),
            b'n' => Some(b'\n'),
            b'v' => Some(0x0b),
            b'f' => Some(0x0c),
            b'r' => Some(b'\r'),
            b'"' => Some(b'"'),
            b'\\' => Some(b'\\'),
            _ => None,
        };
        if let Some(b) = simple {
            out.push(b);
            i += 2;
            continue;
        }
        let octal = bytes
            .get(i + 1..i + 4)
            .filter(|d| d.iter().all(|b| (b'0'..=b'7').contains(b)) && d[0] <= b'3');
        match octal {
            Some(d) => {
                out.push((d[0] - b'0') * 64 + (d[1] - b'0') * 8 + (d[2] - b'0'));
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Path of a combined-diff header (`diff --cc P`), quotes stripped.
fn combined_path(rest: &str) -> String {
    match rest.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        Some(inner) => unquote(inner),
        None => rest.to_string(),
    }
}

/// The path shown for a finding in a file whose diff header could not be read.
const UNREAD_HEADER_PATH: &str = "(unreadable diff header)";

#[derive(Default)]
struct FileState {
    path: Option<String>,
    deleted: bool,
    added: String,
}

/// Judge one commit's patch text (the output of the `git log -p` pass).
/// `exempt_repo` skips the content scan (names are still judged). A path the
/// commit's own tree lists in `exceptions` skips only the name check, and only
/// while the content scan runs; the full SHA of every commit that held a
/// secret-named hit goes to `named`. Returns the short sha of the first commit
/// holding a `diff --git` header [`header_path`] could not read: that file's
/// name went unjudged, which warns, while its content is scanned like any
/// other (cameronsjo/cadence-hooks#1761).
fn scan_patch(
    output: &str,
    exempt_repo: bool,
    exceptions: &Exceptions,
    published: &std::collections::HashSet<String>,
    hits: &mut Vec<Hit>,
    named: &mut Vec<String>,
    spared: &mut bool,
) -> Option<String> {
    let mut unread_header: Option<String> = None;
    let mut sha = String::new();
    let mut full = String::new();
    let mut file = FileState::default();
    let mut cols = 0usize;
    let mut in_hunk = false;

    let flush = |sha: &str,
                 full: &str,
                 file: &mut FileState,
                 hits: &mut Vec<Hit>,
                 named: &mut Vec<String>,
                 spared: &mut bool| {
        let f = std::mem::take(file);
        // Past the cap no hit is recorded, but a listable name still notes its
        // commit: the second pass judges past this point once the listed hits
        // free the budget, and needs those commits' lists in hand.
        // Only blocking hits count: a capped push always has blocks to show,
        // so an ask can never stand in for a block the cap dropped.
        let capped = hits.iter().filter(|h| !is_ask(h)).count() > MAX_HITS;
        let Some(path) = f.path else { return };
        if f.deleted {
            return;
        }
        let name = path.rsplit('/').next().unwrap_or(&path);
        // A safe-template NAME is not a secret name; its content still is
        // scanned below. So is a path the commit's own tree vouches for, but
        // never in a repository whose content scan is off: a listed path
        // must not skip both checks.
        if !is_safe_template(name) && is_blocked(name, &path) {
            let can_list = !exempt_repo && listable(name, &path);
            let listed = can_list && exceptions.get(full).is_some_and(|l| l.contains(&path));
            if !listed {
                if can_list && !named.iter().any(|s| s == full) {
                    named.push(full.to_string());
                }
                if capped {
                    return;
                }
                hits.push(Hit {
                    sha: sha.to_string(),
                    path,
                    what: "secret-named file".into(),
                });
                return;
            }
            // Recorded past the cap too: a listed name that asks must never go
            // ahead unasked. Its content is still scanned below.
            let ask = if !published.contains(&path) {
                Some(NEW_ENTRY_WHAT)
            } else if bare_env_stem(name) {
                Some(LISTED_ENV_WHAT)
            } else {
                None
            };
            if let Some(what) = ask {
                hits.push(Hit {
                    sha: sha.to_string(),
                    path: path.clone(),
                    what: what.into(),
                });
            } else {
                *spared = true;
            }
        }
        if capped || f.added.is_empty() || exempt_repo {
            return;
        }
        if let Some(what) = scan_text(&f.added) {
            hits.push(Hit {
                sha: sha.to_string(),
                path,
                what,
            });
        }
    };

    for line in output.split('\n') {
        if let Some(rest) = line.strip_prefix('\u{1}') {
            flush(&sha, &full, &mut file, hits, named, spared);
            full = rest.trim().to_string();
            sha = full.chars().take(8).collect();
            in_hunk = false;
        } else if let Some(rest) = line.strip_prefix("diff --git ") {
            flush(&sha, &full, &mut file, hits, named, spared);
            in_hunk = false;
            match header_path(rest) {
                Some(p) => file.path = Some(p),
                None => {
                    unread_header.get_or_insert_with(|| sha.clone());
                    // Names nothing on the deny set, so only the content is
                    // judged.
                    file.path = Some(UNREAD_HEADER_PATH.into());
                }
            }
        } else if let Some(rest) = line
            .strip_prefix("diff --cc ")
            .or_else(|| line.strip_prefix("diff --combined "))
        {
            flush(&sha, &full, &mut file, hits, named, spared);
            in_hunk = false;
            file.path = Some(combined_path(rest));
        } else if !in_hunk && line.starts_with("deleted file mode") {
            file.deleted = true;
        } else if line.starts_with("@@") {
            in_hunk = true;
            cols = line
                .bytes()
                .take_while(|&b| b == b'@')
                .count()
                .saturating_sub(1)
                .max(1);
        } else if in_hunk && !line.starts_with('\\') {
            let Some(marks) = line.get(..cols) else {
                continue;
            };
            if marks.contains('+') {
                file.added.push_str(line.get(cols..).unwrap_or(""));
                file.added.push('\n');
            }
        }
    }
    flush(&sha, &full, &mut file, hits, named, spared);
    unread_header
}

/// The directory paths are joined to for the exemption: the work tree's top,
/// or the git dir of a bare repository.
fn repository_root(work_dir: &str) -> Result<String, Stop> {
    let first = git(
        work_dir,
        &["rev-parse", "--show-toplevel"],
        4096,
        Budget::Probe,
    );
    let answer = match first {
        Git::Ok(t) if !t.trim().is_empty() => return Ok(t.trim().to_string()),
        Git::Failed(_) => git(
            work_dir,
            &["rev-parse", "--absolute-git-dir"],
            4096,
            Budget::Probe,
        ),
        other => other,
    };
    match answer {
        Git::Ok(t) if !t.trim().is_empty() => Ok(t.trim().to_string()),
        Git::Down => Err(Stop::Refused(
            "git was unavailable or timed out locating the repository".into(),
        )),
        _ => Err(Stop::Refused(
            "git could not locate the repository root".into(),
        )),
    }
}

/// The outbound patches' findings, and the warning for a file whose diff
/// header could not be read, if there was one.
fn scan_commits(
    work_dir: &str,
    range: &Range,
    exempt: Exempt,
    spared: &mut bool,
) -> Result<(Vec<Hit>, Option<Stop>), Stop> {
    let toplevel = repository_root(work_dir)?;
    let limit = MAX_COMMITS.to_string();
    let mut args: Vec<&str> = vec![
        "-c",
        "core.quotePath=false",
        "log",
        "-n",
        &limit,
        "-p",
        "-U0",
        "--cc",
        "--root",
        "--no-relative",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--text",
        "--no-notes",
        "--no-show-signature",
        "--encoding=UTF-8",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--format=%x01%H",
    ];
    args.extend(range_args(range));
    args.push("--");
    match git(work_dir, &args, MAX_LOG_BYTES, Budget::Scan) {
        Git::Ok(text) => {
            let mut hits = Vec::new();
            let mut named = Vec::new();
            // The exemption keys on the repository's own location, never on a
            // path inside it: a `cadence-hooks/` directory in any other
            // repository is scanned like the rest.
            let exempt_repo = exempt(&toplevel);
            // The second pass reads the same headers, so the first one's
            // answer stands for both.
            let unread_header = scan_patch(
                &text,
                exempt_repo,
                &Exceptions::new(),
                &std::collections::HashSet::new(),
                &mut hits,
                &mut named,
                spared,
            );
            // Only a push with a secret-named hit pays for reading the lists;
            // the second pass re-judges every file with them in hand.
            if !named.is_empty() && !exempt_repo {
                let exceptions = read_exceptions(work_dir, &named);
                if !exceptions.is_empty() {
                    let published = published_exceptions(work_dir, range);
                    hits.clear();
                    named.clear();
                    scan_patch(
                        &text,
                        exempt_repo,
                        &exceptions,
                        &published,
                        &mut hits,
                        &mut named,
                        spared,
                    );
                }
            }
            let unscanned = unread_header.map(|sha| {
                Stop::Refused(format!(
                    "a `diff --git` header in commit {sha} could not be read, so that file's \
                     name was not checked"
                ))
            });
            Ok((hits, unscanned))
        }
        Git::Capped => Err(Stop::Refused(format!(
            "the outbound patches are too large to scan (over {} MiB)",
            MAX_LOG_BYTES >> 20
        ))),
        Git::Failed(_) => Err(Stop::Refused(
            "git could not read the outbound patches".into(),
        )),
        Git::Down => Err(Stop::Refused(
            "git was unavailable or timed out reading the outbound patches".into(),
        )),
    }
}

/// One object read raw through `git cat-file --batch`.
struct RawObject {
    sha: String,
    kind: String,
    body: String,
}

/// Read `names` (object names or ref names, one per line) raw, in order, in
/// ONE `git cat-file --batch`. Raw means what the push sends: no encoding
/// header or `i18n.logOutputEncoding` re-encodes a message on this path.
/// Size-framed, so object content cannot pose as a record boundary. A name
/// that does not resolve, and any output this cannot frame, refuses.
fn read_objects(work_dir: &str, names: &[String], what: &str) -> Result<Vec<RawObject>, Stop> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let mut input = names.join("\n").into_bytes();
    input.push(b'\n');
    let out = match git_bytes(
        work_dir,
        &["cat-file", "--batch"],
        MAX_MESSAGE_BYTES,
        Budget::Scan,
        Some(input),
    ) {
        Git::Ok(out) => out,
        Git::Capped => return Err(Stop::Refused(format!("the {what} are too large to scan"))),
        Git::Failed(_) => return Err(Stop::Refused(format!("git could not read the {what}"))),
        Git::Down => {
            return Err(Stop::Refused(format!(
                "git was unavailable or timed out reading the {what}"
            )));
        }
    };
    let unreadable = || Stop::Refused(format!("git's answer for the {what} could not be read"));
    let mut objects = Vec::with_capacity(names.len());
    let mut at = 0;
    while at < out.len() {
        let end = out[at..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| at + i)
            .ok_or_else(unreadable)?;
        let header = String::from_utf8_lossy(&out[at..end]).into_owned();
        let parts: Vec<&str> = header.split(' ').collect();
        let [sha, kind, size] = parts.as_slice() else {
            return Err(Stop::Refused(format!(
                "git could not resolve one of the {what} (`{}`)",
                sane(&header)
            )));
        };
        let size: usize = size.parse().map_err(|_| unreadable())?;
        let body_end = end
            .checked_add(1 + size)
            .filter(|&e| e < out.len())
            .ok_or_else(unreadable)?;
        objects.push(RawObject {
            sha: sha.to_string(),
            kind: kind.to_string(),
            body: String::from_utf8_lossy(&out[end + 1..body_end]).into_owned(),
        });
        // Each object is followed by one LF.
        at = body_end + 1;
    }
    if objects.len() != names.len() {
        return Err(unreadable());
    }
    Ok(objects)
}

/// The outbound commits' raw objects — header and message — through the
/// same text scanner. Kept apart from the patch parse: a message is free
/// text that could otherwise pose as patch structure.
fn scan_messages(work_dir: &str, shas: &[String]) -> Result<Vec<Hit>, Stop> {
    let mut hits = Vec::new();
    let mut unreadable: Option<String> = None;
    for object in read_objects(work_dir, shas, "outbound commit messages")? {
        if let Some(what) = scan_text(&object.body) {
            hits.push(Hit {
                sha: object.sha.chars().take(8).collect(),
                path: "(commit message)".into(),
                what,
            });
        } else if unreadable.is_none() {
            unreadable = unscannable_encoding(&object.body);
        }
    }
    match unreadable {
        Some(encoding) if hits.is_empty() => Err(Stop::Refused(format!(
            "a commit message in encoding `{}` cannot be scanned (its token bytes need not be \
             ASCII)",
            sane(&encoding)
        ))),
        _ => Ok(hits),
    }
}

/// A raw commit's `encoding` header, when it names one whose bytes the text
/// scanner cannot read as-is: anything but UTF-8, US-ASCII or ISO-8859-*
/// (all ASCII-compatible, so a token keeps its bytes).
fn unscannable_encoding(body: &str) -> Option<String> {
    let header = body.split("\n\n").next().unwrap_or(body);
    let encoding = header
        .lines()
        .find_map(|line| line.strip_prefix("encoding "))?
        .trim();
    let lower = encoding.to_ascii_lowercase();
    let readable = matches!(
        lower.as_str(),
        "utf-8" | "utf8" | "us-ascii" | "ascii" | "latin1" | "latin-1"
    ) || lower.starts_with("iso-8859-");
    (!readable).then(|| encoding.to_string())
}

/// A ref name as shown in a finding: withheld when it carries the secret.
fn shown(name: &str) -> String {
    if scan_text(name).is_some() {
        "(ref name withheld)".to_string()
    } else {
        sane(name)
    }
}

/// One ref the push publishes, as `for-each-ref` or `cat-file` resolved it.
struct PublishedRef {
    name: String,
    sha: String,
    kind: String,
}

/// Enumerate refs matching `patterns` (every ref when empty), after
/// `filters`. Ref names hold no space or newline, so the line format needs
/// no delimiter.
fn list_refs(
    work_dir: &str,
    patterns: &[String],
    filters: &[String],
) -> Result<Vec<PublishedRef>, Stop> {
    let mut args: Vec<&str> = vec![
        "for-each-ref",
        "--format=%(objectname) %(objecttype) %(refname)",
    ];
    args.extend(filters.iter().map(String::as_str));
    args.extend(patterns.iter().map(String::as_str));
    let text = match git(work_dir, &args, MAX_TAG_BYTES, Budget::Scan) {
        Git::Ok(t) => t,
        Git::Capped => return Err(Stop::Refused("there are too many refs to scan".into())),
        Git::Failed(_) => return Err(Stop::Refused("git could not list the refs".into())),
        Git::Down => {
            return Err(Stop::Refused(
                "git was unavailable or timed out listing the refs".into(),
            ));
        }
    };
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let mut parts = line.splitn(3, ' ');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(sha), Some(kind), Some(name)) => Ok(PublishedRef {
                    name: name.to_string(),
                    sha: sha.to_string(),
                    kind: kind.to_string(),
                }),
                _ => Err(Stop::Refused("git's ref listing could not be read".into())),
            }
        })
        .collect()
}

/// Every ref and tag object the push publishes beyond its commits, and every
/// ref name it writes: each tag object is read raw (header and message) and
/// must peel straight to a commit; a ref naming anything but a commit or a
/// tag warns; each name goes through the text scanner.
fn scan_refs_and_tags(work_dir: &str, range: &Range) -> Result<Vec<Hit>, Stop> {
    // A listing or read that fails still leaves the written ref names to
    // read, so a secret in one blocks rather than warns.
    scan_refs_and_tags_listed(work_dir, range).or_else(|stop| {
        let hits: Vec<Hit> = range
            .names
            .iter()
            .filter_map(|name| scan_text(name))
            .map(|what| Hit {
                sha: "ref".into(),
                path: "(pushed ref name)".into(),
                what,
            })
            .collect();
        if hits.is_empty() { Err(stop) } else { Ok(hits) }
    })
}

fn scan_refs_and_tags_listed(work_dir: &str, range: &Range) -> Result<Vec<Hit>, Stop> {
    let mut refs: Vec<PublishedRef> = Vec::new();
    // Named sources, by the object each one resolves to — whatever the ref's
    // path, or a raw sha: its UNPEELED type decides.
    let named: Vec<String> = range
        .sources
        .iter()
        .filter(|s| *s != "HEAD")
        .cloned()
        .collect();
    for (name, object) in named
        .iter()
        .zip(read_objects(work_dir, &named, "pushed refs")?)
    {
        refs.push(PublishedRef {
            name: name.clone(),
            sha: object.sha,
            kind: object.kind,
        });
    }
    let covers_tags = range.mirror || range.tags;
    if range.mirror {
        refs.extend(list_refs(work_dir, &[], &[])?);
    } else {
        let mut patterns: Vec<String> = Vec::new();
        if range.branches {
            patterns.push("refs/heads".into());
        }
        if range.tags {
            patterns.push("refs/tags".into());
        }
        if !patterns.is_empty() {
            refs.extend(list_refs(work_dir, &patterns, &[])?);
        }
    }
    // `--follow-tags`: annotated tags reachable from what is pushed, whether
    // or not their commit is new — the tag object itself is. A lightweight
    // tag is not followed.
    if range.follow_tags && !covers_tags {
        let merged: Vec<String> = if range.branches {
            Vec::new() // every branch: every tag is a candidate
        } else {
            range
                .sources
                .iter()
                .map(|s| format!("--merged={s}"))
                .collect()
        };
        if range.branches || !merged.is_empty() {
            refs.extend(
                list_refs(work_dir, &["refs/tags".to_string()], &merged)?
                    .into_iter()
                    .filter(|r| r.kind == "tag"),
            );
        }
    }

    let mut hits = Vec::new();
    let mut names: Vec<&str> = range.names.iter().map(String::as_str).collect();
    names.extend(refs.iter().map(|r| r.name.as_str()));
    for name in names {
        if let Some(what) = scan_text(name) {
            hits.push(Hit {
                sha: "ref".into(),
                path: "(pushed ref name)".into(),
                what,
            });
        }
    }
    // A ref or tag this cannot scan warns, unless a secret was found too.
    let mut unscannable: Option<String> = None;
    let mut tags: Vec<(String, String)> = Vec::new();
    for r in &refs {
        match r.kind.as_str() {
            "commit" => {}
            "tag" => {
                if !tags.iter().any(|(_, sha)| *sha == r.sha) {
                    tags.push((r.name.clone(), r.sha.clone()));
                }
            }
            other => {
                unscannable.get_or_insert_with(|| {
                    format!(
                        "the ref `{}` points at a {}, which this guard cannot scan",
                        shown(&r.name),
                        sane(other)
                    )
                });
            }
        }
    }
    let shas: Vec<String> = tags.iter().map(|(_, sha)| sha.clone()).collect();
    let objects = match read_objects(work_dir, &shas, "tag objects") {
        Ok(objects) => objects,
        Err(stop) if hits.is_empty() => return Err(stop),
        Err(_) => return Ok(hits),
    };
    for ((name, _), object) in tags.iter().zip(objects) {
        // The header's `type` line: a tag of a tag carries a second message
        // this read never sees, a tag of a tree or blob publishes content no
        // patch shows.
        let target = object
            .body
            .lines()
            .take_while(|l| !l.is_empty())
            .find_map(|l| l.strip_prefix("type "));
        if target != Some("commit") {
            unscannable.get_or_insert_with(|| {
                format!(
                    "the tag `{}` tags a {}, which this guard cannot scan",
                    shown(name),
                    sane(target.unwrap_or("unreadable object"))
                )
            });
        }
        if let Some(what) = scan_text(&object.body) {
            hits.push(Hit {
                sha: "tag".into(),
                path: shown(name),
                what,
            });
        }
    }
    match unscannable {
        Some(why) if hits.is_empty() => Err(Stop::Refused(why)),
        _ => Ok(hits),
    }
}

/// Every reason the command's pushes stop short of a clean scan: a
/// [`Stop::Found`] for each push that carries a secret, and a warning for
/// each it could not fully read. Also reports whether any secret-named path
/// was spared silently by [`EXCEPTIONS_FILE`]. A warning never ends the walk,
/// so a later push still has its secrets found.
fn judge(command: &str, cwd: &str, exempt: Exempt) -> (Vec<Stop>, bool) {
    let mut stops = Vec::new();
    let mut spared = false;
    let calls = git_calls(command, cwd);
    let hints = command_hints(&calls);
    let writer = ref_writer_before_push(&calls);
    if let Some(why) = unscannable_publisher(&calls) {
        stops.push(Stop::Refused(why));
    }
    for inv in push_invocations_every_dir(command, cwd) {
        if inv.dry_run {
            continue;
        }
        if inv.unresolved {
            // An unreadable directory change is the cause the message can
            // name: say which token, not "which repository"
            // (cameronsjo/cadence-hooks#1337).
            //
            // The token is named whenever the command has one, even beside a
            // which-repository doubt: a literal path is the usual fix, and
            // the generic advice hid it (cameronsjo/cadence-hooks#1384).
            let token = inv
                .directory_unverified
                .then(|| unreadable_directory_token(command))
                .flatten();
            if let Some(token) = token {
                let token = sane(&token);
                let fix = format!(
                    "Use a literal path in place of `{token}`, or run the push from the \
                     repository's own directory"
                );
                if !inv.repository_unresolved {
                    stops.push(Stop::Advised {
                        why: format!(
                            "the push runs in a directory named by `{token}`, which this guard \
                             cannot resolve, so what it publishes could not be read"
                        ),
                        fix,
                    });
                    continue;
                }
                stops.push(Stop::Advised {
                    why: format!(
                        "could not resolve which repository or refs this push publishes: it runs \
                         in a directory named by `{token}`, which this guard cannot resolve, and \
                         under a config override or environment it cannot follow"
                    ),
                    fix: format!(
                        "{fix}, and drop any `GIT_DIR`, `GIT_CONFIG*` or `-c` override from the \
                         push"
                    ),
                });
                continue;
            }
            stops.push(Stop::Refused(
                "could not resolve which repository or refs this push publishes (a directory \
                 change, config override or environment it cannot follow)"
                    .into(),
            ));
            continue;
        }
        let mut beside = None;
        let Err(stop) = judge_invocation(
            &inv,
            &hints,
            writer.as_deref(),
            exempt,
            &mut spared,
            &mut beside,
        ) else {
            continue;
        };
        stops.push(match stop {
            // A directory an earlier command in the same line creates (`git
            // worktree add <p> … && git -C <p> push`) does not exist yet, so
            // every probe there fails: say so rather than blame whatever
            // probe failed first (cameronsjo/cadence-hooks#1336). The verdict
            // is unchanged.
            Stop::Refused(_) | Stop::Advised { .. }
                if !std::path::Path::new(&inv.work_dir).exists() =>
            {
                Stop::Refused(missing_directory(&inv.work_dir))
            }
            stop => stop,
        });
        stops.extend(beside);
    }
    (stops, spared)
}

/// Every push [`push_invocations`] finds, plus every push it places nowhere
/// the per-segment reading does ([`segment_work_dirs`]): each top-level
/// segment that mentions a push, walked on its own in each directory that
/// segment may run in.
///
/// The push walk keeps one directory and takes every `cd` it reads as run.
/// Where a command has a span bash and zsh read apart, quoted text can read
/// as a `cd` (`echo "a⏎cd ../clean⏎b"`), and the per-segment walk judges
/// the segments after such a `cd` where the shell was before it as well
/// (cameronsjo/cadence-hooks#1393 review). A push both readings place alike
/// is judged once; one they place apart is judged in each, and any finding
/// blocks — this can add a verdict, never remove one. A directory the walk
/// cannot say is `UNRESOLVABLE_DIR`, where every probe fails and the push
/// goes ahead with a warning.
fn push_invocations_every_dir(command: &str, cwd: &str) -> Vec<PushInvocation> {
    if !cadence_hooks_core::shell::may_spell_word(command, "git") {
        return Vec::new();
    }
    let mut pushes = push_invocations(command, cwd);
    if !contains_ignoring_ascii_case(command, "push") {
        return pushes;
    }
    let mut placed: std::collections::HashSet<(String, Option<String>)> = pushes
        .iter()
        .map(|push| (push.work_dir.clone(), push.repository.clone()))
        .collect();
    // A flood repeats one segment: each (text, directory) pair is walked once.
    let mut walked: std::collections::HashSet<(String, std::rc::Rc<str>)> =
        std::collections::HashSet::new();
    for LocatedSegment { raw, dir } in segment_work_dirs(command, cwd) {
        if !contains_ignoring_ascii_case(&raw, "push") {
            continue;
        }
        if !walked.insert((raw.clone(), dir.clone())) {
            continue;
        }
        for push in push_invocations(strip_group_wrappers(&raw), &dir) {
            if placed.insert((push.work_dir.clone(), push.repository.clone())) {
                pushes.push(push);
            }
        }
    }
    pushes
}

/// Why a push or git call in `dir` cannot be judged when `dir` does not
/// exist when the guard runs.
fn missing_directory(dir: &str) -> String {
    format!(
        "the push runs in `{}`, which does not exist yet (an earlier command in the same line, \
         such as `git worktree add`, creates it), so what it publishes cannot be read. Run the \
         push as its own command once the directory exists",
        sane(dir)
    )
}

/// Subcommands that make commits or move refs. One of them earlier in the
/// same call has not run when the guard reads the repository.
/// `branch` counts only when it names a new ref (its list and query forms
/// open with an option), `tag` only when [`tag_creates_a_ref`] says so, and
/// `reset`/`stash` not at all: their everyday forms do not make the ref a
/// push names.
const REF_WRITERS: &[&str] = &[
    "am",
    "checkout",
    "cherry-pick",
    "commit",
    "merge",
    "pull",
    "revert",
    "switch",
    "symbolic-ref",
    "update-ref",
];

/// How a refusal that git could not resolve a source or range starts; only
/// such a refusal gets [`explain_unresolved_range`]'s advice, never a cap or
/// a timeout.
const UNRESOLVED_RANGE: &str = "git could not resolve";

/// The first ref-writing subcommand the command runs before its first push,
/// for a message only; it never changes a verdict.
fn ref_writer_before_push(calls: &[GitCall]) -> Option<String> {
    let writes = |rest: &[String]| match rest {
        [sub, ..] if REF_WRITERS.contains(&sub.as_str()) => true,
        [sub, args @ ..] if sub == "tag" => tag_creates_a_ref(args),
        [sub, name, ..] if sub == "branch" => !name.starts_with('-'),
        _ => false,
    };
    calls
        .iter()
        .take_while(|call| !call.renamed && call.rest.first().is_none_or(|sub| sub != "push"))
        .find(|call| writes(&call.rest))
        .and_then(|call| call.rest.first().cloned())
}

/// Whether `git tag ARGS` creates a tag: a tag name follows its creation
/// options (`-s`, `-a`, `-f`, `-m MSG`, `-u KEY`). An option of the list,
/// delete or verify form makes it none, and so does no name at all.
fn tag_creates_a_ref(args: &[String]) -> bool {
    let mut words = args.iter();
    while let Some(word) = words.next() {
        if word == "--" {
            return words.next().is_some();
        }
        if let Some(long) = word.strip_prefix("--") {
            let (name, glued) = long
                .split_once('=')
                .map_or((long, false), |(n, _)| (n, true));
            if TAG_OTHER_FORM_LONG.contains(&name) {
                return false;
            }
            if !glued && TAG_VALUE_LONG.contains(&name) {
                words.next();
            }
            continue;
        }
        let Some(cluster) = word.strip_prefix('-').filter(|c| !c.is_empty()) else {
            return true;
        };
        for (at, c) in cluster.char_indices() {
            if TAG_OTHER_FORM_SHORT.contains(c) {
                return false;
            }
            if TAG_VALUE_SHORT.contains(c) {
                if at + c.len_utf8() == cluster.len() {
                    words.next();
                }
                break;
            }
        }
    }
    false
}

/// `git tag`'s options that take a value, glued or as the next word.
const TAG_VALUE_SHORT: &str = "mFu";
const TAG_VALUE_LONG: &[&str] = &["message", "file", "local-user", "cleanup", "trailer"];
/// `git tag`'s options that select its list, delete or verify form.
const TAG_OTHER_FORM_SHORT: &str = "ldvni";
const TAG_OTHER_FORM_LONG: &[&str] = &[
    "list",
    "delete",
    "verify",
    "contains",
    "no-contains",
    "merged",
    "no-merged",
    "points-at",
    "sort",
    "format",
    "column",
    "no-column",
    "ignore-case",
    "omit-empty",
    "color",
    "no-color",
];

/// Name the likely cause of a range that did not resolve, when there is one
/// the reader can act on (cameronsjo/cadence-hooks#1381): a ref-writing git
/// command earlier in the same call, which has not run yet when this guard
/// reads the repository, or an unborn branch. The push still blocks.
fn explain_unresolved_range(
    work_dir: &str,
    range: &Range,
    writer: Option<&str>,
    stop: Stop,
) -> Stop {
    let Stop::Refused(why) = stop else {
        return stop;
    };
    if !why.starts_with(UNRESOLVED_RANGE) {
        return Stop::Refused(why);
    }
    if let Some(sub) = writer {
        return Stop::Advised {
            why: format!(
                "{why}. This call runs `git {}` before the push, and that has not run yet when \
                 this guard reads the repository, so the commits or branch it makes cannot be \
                 read",
                sane(sub)
            ),
            fix: format!(
                "Run `git {}` in one call and the push in the next call, so the push is scanned \
                 against what it made",
                sane(sub)
            ),
        };
    }
    let names_head = range.sources.iter().any(|s| s == "HEAD")
        || current_branch(work_dir).is_some_and(|b| range.sources.contains(&b));
    let unborn = names_head
        && matches!(
            git(
                work_dir,
                &["rev-parse", "-q", "--verify", "HEAD^{commit}"],
                4096,
                Budget::Probe
            ),
            Git::Failed(_)
        );
    if unborn {
        return Stop::Advised {
            why: format!(
                "{why}: `HEAD` has no commit yet (an unborn branch), so there is nothing to push"
            ),
            fix: "Make the commit first, then push in a separate call".into(),
        };
    }
    Stop::Refused(why)
}

/// [`judge`] for one push that is neither a dry run nor unresolved.
/// `writer` is [`ref_writer_before_push`] of the whole command. `beside` gets
/// the reason part of the push was not scanned when it also has findings.
fn judge_invocation(
    inv: &PushInvocation,
    hints: &CommandHints,
    writer: Option<&str>,
    exempt: Exempt,
    spared: &mut bool,
    beside: &mut Option<Stop>,
) -> Result<(), Stop> {
    let Some(mut range) = range_of(inv, hints)? else {
        return Ok(());
    };
    // A part that cannot be scanned does not stop the others: a secret found
    // anywhere still blocks, and only an otherwise clean push is let through
    // with the warning.
    let mut unscanned: Option<Stop> = None;
    let mut early: Vec<Hit> = Vec::new();
    if let Err(stop) = sources_are_commits(&inv.work_dir, &range) {
        // A source that does not peel to a commit (a tree or blob tag, a
        // missing ref) warns, and the sources that do are still scanned, so
        // `git push origin main treetag` still finds a secret on `main`.
        unscanned = Some(explain_unresolved_range(
            &inv.work_dir,
            &range,
            writer,
            stop,
        ));
        let (kept, dropped): (Vec<String>, Vec<String>) = std::mem::take(&mut range.sources)
            .into_iter()
            .partition(|s| s == "HEAD" || peels_to_commit(&inv.work_dir, s));
        range.sources = kept;
        // A dropped source that is a tag object (a tag of a tree or blob)
        // still has a readable message.
        for name in &dropped {
            let Ok(objects) = read_objects(&inv.work_dir, std::slice::from_ref(name), "tag") else {
                continue;
            };
            for object in objects.into_iter().filter(|o| o.kind == "tag") {
                if let Some(what) = scan_text(&object.body) {
                    early.push(Hit {
                        sha: "tag".into(),
                        path: shown(name),
                        what,
                    });
                }
            }
        }
    }
    if let Err(stop) = hex_sources_are_not_ref_names(&inv.work_dir, &range) {
        // The object-id-looking sources warn; the others are still scanned.
        unscanned.get_or_insert(stop);
        range
            .sources
            .retain(|s| !(matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())));
    }
    let (shas, over) = match outbound(&inv.work_dir, &range) {
        Ok(found) => found,
        Err(stop) => {
            let stop = explain_unresolved_range(&inv.work_dir, &range, writer, stop);
            // Nothing to walk, but the ref names the push writes are still
            // read for a secret.
            if let Some(what) = range.names.iter().find_map(|n| scan_text(n)) {
                early.push(Hit {
                    sha: "ref".into(),
                    path: "(pushed ref name)".into(),
                    what,
                });
            }
            if !early.is_empty() {
                return Err(Stop::Found(early));
            }
            return Err(unscanned.unwrap_or(stop));
        }
    };
    let mut hits = early;
    let mut keep = |part: Result<Vec<Hit>, Stop>, hits: &mut Vec<Hit>| match part {
        Ok(found) => hits.extend(found),
        Err(Stop::Found(found)) => hits.extend(found),
        Err(stop) => {
            unscanned.get_or_insert(stop);
        }
    };
    if !shas.is_empty() {
        match scan_commits(&inv.work_dir, &range, exempt, spared) {
            Ok((found, unread)) => {
                keep(Ok(found), &mut hits);
                if let Some(stop) = unread {
                    keep(Err(stop), &mut hits);
                }
            }
            Err(stop) => keep(Err(stop), &mut hits),
        }
        if hits.len() <= MAX_HITS {
            keep(scan_messages(&inv.work_dir, &shas), &mut hits);
        }
    }
    if hits.len() <= MAX_HITS {
        keep(scan_refs_and_tags(&inv.work_dir, &range), &mut hits);
    }
    if !hits.is_empty() {
        *beside = unscanned;
        return Err(Stop::Found(hits));
    }
    if let Some(stop) = unscanned {
        return Err(stop);
    }
    if over {
        return Err(Stop::Refused(format!(
            "the range is too large to fully scan (over {MAX_COMMITS} commits; the newest \
                 {MAX_COMMITS} were clean)"
        )));
    }
    Ok(())
}

/// The block for a push that would publish a secret.
fn render_found(hits: &[Hit]) -> String {
    const ACK: &str = "If this is a false positive, set CADENCE_ALLOW_SECRET_PUSH=1 in the hook's \
        environment (`.claude/settings.local.json` env block or `~/.claude/settings.json`, \
        never the shared settings; it applies from the next session, an inline `VAR=1 git push` \
        is not read). The allow is recorded as a bypass.";
    let mut out = String::from(
        "BLOCKED: this push would publish a secret. Nothing in this Bash call ran, \
         including any command before the push, so a commit in the same call did not \
         land either. Commits carrying one:\n",
    );
    for h in hits.iter().take(MAX_HITS) {
        out.push_str(&format!(
            "  {}  {}  ({})\n",
            h.sha,
            sane(&h.path),
            sane(&h.what)
        ));
    }
    if hits.len() > MAX_HITS {
        out.push_str("  ...and more\n");
    }
    out.push_str(
        "If the secret is real, rotate it and rewrite the commit before pushing: \
         removing it in a later commit does not help, the history is what is published.\n",
    );
    if hits.iter().any(|h| {
        h.what == "secret-named file"
            && listable(h.path.rsplit('/').next().unwrap_or(&h.path), &h.path)
    }) {
        out.push_str(&format!(
            "If a secret-named file holds no secret (pins, versions, digests), list its exact \
             repo-relative path in `{EXCEPTIONS_FILE}` (one path per line, whole-line `#` \
             comments only — no inline comments, and paths containing glob characters `* ? [ ] {{ }}` \
             cannot be listed), committed in or before the commit that carries it; its content is \
             still scanned, and the push that adds the entry asks the operator to confirm.\n"
        ));
    }
    out.push_str(ACK);
    out.push('\n');
    out.push_str(cadence_hooks_core::confirm::OPERATOR_HANDOFF);
    out
}

/// The question for a push whose only findings are listed environment-named
/// files: the operator confirms each holds no secret. `unscanned` is the part
/// of the push that could not be read, so the question names it too.
fn render_ask(hits: &[Hit], unscanned: Option<&Stop>) -> String {
    let mut out = format!(
        "prevent-secret-push: this push carries a secret-named file that `{EXCEPTIONS_FILE}` \
         lists as holding no secret, and the entry is new to every remote or the name is only \
         an environment. Its content was scanned and no credential token was found, but the \
         scan does not recognize passwords or hex keys. Go ahead only if each file holds no \
         secret:\n"
    );
    for h in hits.iter().take(MAX_HITS) {
        out.push_str(&format!("  {}  {}  ({})\n", h.sha, sane(&h.path), h.what));
    }
    if hits.len() > MAX_HITS {
        out.push_str("  ...and more\n");
    }
    out.push_str(
        "Once the entry is on a remote, later edits go ahead without asking, unless the name is \
         only an environment (`production.env`); a name that says what the file holds \
         (`deploy-pins.env`) stops that question.",
    );
    if let Some(Stop::Refused(why) | Stop::Advised { why, .. }) = unscanned {
        out.push_str(&format!("\nPart of this push was also not checked: {why}."));
    }
    out
}

/// The warning for a push this guard let through without a full scan: the
/// first reason, with its fix when it has one.
fn render_unscanned(stop: &Stop) -> String {
    let (why, fix) = match stop {
        Stop::Refused(why) => (why.as_str(), None),
        Stop::Advised { why, fix } => (why.as_str(), Some(fix.as_str())),
        Stop::Found(_) => ("", None),
    };
    let mut out = format!(
        "prevent-secret-push: this push goes ahead without a full secret scan — {why}.\n\
         What it publishes was not fully checked for credentials."
    );
    if let Some(fix) = fix {
        out.push_str(&format!(" To have it scanned next time: {fix}."));
    }
    out
}

/// PreToolUse Bash guard on `git push`.
pub struct PreventSecretPushGuard;

impl Check for PreventSecretPushGuard {
    fn name(&self) -> &str {
        "prevent-secret-push"
    }

    fn spawns_subprocesses(&self) -> bool {
        true
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        self.run_with_escape(input, std::env::var(ESCAPE_ENV).ok().as_deref())
    }
}

impl PreventSecretPushGuard {
    /// [`Check::run`] with the escape's value passed in, so tests need no env
    /// mutation.
    fn run_with_escape(&self, input: &HookInput, escape: Option<&str>) -> CheckResult {
        self.run_with(input, escape, is_secret_scan_exempt)
    }

    fn run_with(&self, input: &HookInput, escape: Option<&str>, exempt: Exempt) -> CheckResult {
        let Some(command) = input.command() else {
            return CheckResult::allow();
        };
        let cwd = input.cwd.as_deref().unwrap_or(".");
        let (stops, spared) = judge(command, cwd, exempt);
        let mut hits: Vec<Hit> = Vec::new();
        let mut unscanned = None;
        for stop in stops {
            match stop {
                Stop::Found(found) => hits.extend(found),
                stop => {
                    unscanned.get_or_insert(stop);
                }
            }
        }
        let (asks, hits): (Vec<Hit>, Vec<Hit>) = hits.into_iter().partition(is_ask);
        if hits.is_empty() && asks.is_empty() {
            // A push this guard cannot read goes ahead with a warning naming
            // why (cameronsjo/cadence-hooks#1373): only a secret it found
            // blocks.
            return match (unscanned, spared) {
                (Some(stop), true) => CheckResult::nudge(render_unscanned(&stop))
                    .with_bypass(BypassProvenance::exception_list(EXCEPTIONS_FILE)),
                (Some(stop), false) => CheckResult::nudge(render_unscanned(&stop)),
                (None, true) => {
                    CheckResult::allow_bypassed(BypassProvenance::exception_list(EXCEPTIONS_FILE))
                }
                (None, false) => CheckResult::allow(),
            };
        }
        // Evaluated only once the guard WOULD block, so a standing setting does
        // not write a bypass row for every unrelated push.
        if is_truthy(escape) {
            return CheckResult::allow_bypassed(BypassProvenance::env_switch(ESCAPE_ENV));
        }
        if hits.is_empty() {
            return CheckResult::ask(render_ask(&asks, unscanned.as_ref()));
        }
        CheckResult::block(render_found(&hits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_patterns::is_secret_scan_exempt;
    use cadence_hooks_core::Outcome;
    use cadence_hooks_core::git_fixtures::Scratch;
    use cadence_hooks_core::test_builders::make_bash_with_cwd;
    use std::path::{Path, PathBuf};

    #[test]
    fn found_block_says_nothing_in_the_call_ran() {
        // cameronsjo/cadence-hooks#1440: a commit chained before the push in
        // the same call never ran either; the block must not read as "only
        // the push was refused".
        let msg = render_found(&[]);
        assert!(msg.contains("Nothing in this Bash call ran"), "{msg}");
        assert!(
            msg.contains("a commit in the same call did not land"),
            "{msg}"
        );
    }

    #[test]
    fn found_block_tells_a_phone_operator_what_to_do() {
        // cameronsjo/cadence-hooks#1658 part 3: the false-positive escape is
        // a settings edit, so the block names the step that works without one.
        let msg = render_found(&[]);
        assert!(
            msg.ends_with(cadence_hooks_core::confirm::OPERATOR_HANDOFF),
            "{msg}"
        );
    }

    // Built by concatenation so this file carries no live-shaped literal.
    fn aws_key() -> String {
        format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE")
    }
    fn gh_token() -> String {
        format!("{}{}", "ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
    }

    /// Fixture git, isolated from the machine's system and global config (a
    /// developer's `push.followTags`, `commit.gpgSign` or aliases must not
    /// change a fixture) and from leaked discovery variables.
    fn git_in(dir: &Path, args: &[&str]) {
        let out = git_cmd(dir, args).output().unwrap();
        assert!(out.status.success(), "git {args:?} in {dir:?}: {out:?}");
    }

    fn git_cmd(dir: &Path, args: &[&str]) -> std::process::Command {
        let mut cmd = std::process::Command::new("git");
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_COMMON_DIR",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        ] {
            cmd.env_remove(var);
        }
        cmd.env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .current_dir(dir);
        cmd
    }

    /// Run fixture git with `input` on stdin, returning trimmed stdout.
    fn git_stdin(dir: &Path, args: &[&str], input: &[u8]) -> String {
        use std::io::Write;
        let mut child = git_cmd(dir, args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// A work repo with a bare `origin` that already holds `main`, so
    /// `refs/remotes/origin/main` exists — the common non-first-push shape.
    struct Fx {
        _scratch: Scratch,
        work: PathBuf,
        remote: PathBuf,
    }

    impl Fx {
        fn new(tag: &str) -> Self {
            Self::new_in(tag, "work")
        }

        /// `work` names the checkout's directory under the scratch root; a
        /// nested `cadence-hooks/work` gives the absolute path the component
        /// the fixture exemption keys on, which the relocated root lacks.
        fn new_in(tag: &str, work: &str) -> Self {
            let scratch = Scratch::outside_checkout(
                &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/secretpush-scratch"),
                tag,
            );
            let work = scratch.path().join(work);
            let remote = scratch.path().join("remote.git");
            std::fs::create_dir_all(&work).unwrap();
            std::fs::create_dir_all(&remote).unwrap();
            git_in(&remote, &["init", "-q", "--bare", "-b", "main"]);
            git_in(&work, &["init", "-q", "-b", "main"]);
            git_in(&work, &["config", "user.email", "t@t"]);
            git_in(&work, &["config", "user.name", "t"]);
            // The guard's own spawns read the machine's global config; local
            // values pin every key that changes a verdict.
            for (key, value) in [
                ("commit.gpgSign", "false"),
                ("tag.gpgSign", "false"),
                ("push.followTags", "false"),
                ("push.recurseSubmodules", "no"),
                ("submodule.recurse", "false"),
                ("help.autocorrect", "0"),
            ] {
                git_in(&work, &["config", key, value]);
            }
            git_in(
                &work,
                &["remote", "add", "origin", remote.to_str().unwrap()],
            );
            let fx = Self {
                _scratch: scratch,
                work,
                remote,
            };
            fx.commit("README.md", "hello\n", "init");
            git_in(&fx.work, &["push", "-q", "origin", "main"]);
            fx
        }

        fn commit(&self, path: &str, body: &str, msg: &str) {
            let full = self.work.join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, body).unwrap();
            git_in(&self.work, &["add", "-f", path]);
            git_in(&self.work, &["commit", "-q", "-m", msg]);
        }

        fn git(&self, args: &[&str]) {
            git_in(&self.work, args);
        }

        fn run(&self, command: &str) -> CheckResult {
            self.run_escape(command, None)
        }

        /// Runs with no content exemption, so a fixture's verdict never hangs
        /// on where the cache home happens to sit. The exemption tests pass
        /// the real [`is_secret_scan_exempt`] themselves.
        fn run_escape(&self, command: &str, escape: Option<&str>) -> CheckResult {
            let input = make_bash_with_cwd(command, self.work.to_str().unwrap());
            PreventSecretPushGuard.run_with(&input, escape, |_| false)
        }
    }

    /// A header alone is a pattern or a sample; a header with a body is a key.
    #[test]
    fn a_private_key_header_needs_a_body() {
        let begin = |kind: &str| format!("-----BEGIN {kind}PRIVATE {}-----", "KEY");
        let end = format!("-----END PRIVATE {}-----", "KEY");
        let line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
        let cert = "MIIC+TCCAeGgAwIBAgIUJBKT6ItDkqhkiG9w0BAQsFADAMMQowCAYDVQQDDAF4";
        for text in [
            begin(""),
            format!("grep -r '{}' src/", begin("RSA ")),
            format!(
                "const HEADER: &str = \"{}\";\nfn parse() {{}}\n",
                begin("EC ")
            ),
            format!("{}\n...\n{end}\n", begin("")),
            format!("{}\nMIIE...\n{end}\n{cert}\n", begin("RSA ")),
            format!("{}\n-----BEGIN CERTIFICATE-----\n{cert}\n", begin("")),
        ] {
            assert_eq!(scan_text(&text), None, "{text}");
        }
        for text in [
            format!("{}\n{line}\n{end}\n", begin("")),
            format!("{}\r\n{line}\r\n", begin("OPENSSH ")),
            format!("KEY=\"{}\\n{line}\\n{end}\"", begin("RSA ")),
            format!("k: |\n    {}\n    {line}\n", begin("")),
            format!(
                "{}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{}\n\n{line}\n",
                begin("RSA "),
                "0A".repeat(16)
            ),
            // The pattern first, a real key later in the same file.
            format!("re = '{}'\n{}\n{line}\n", begin(""), begin("RSA ")),
            // Another secret beside a bare header, and past the scan's cap.
            format!("{}\n{}", begin(""), aws_key()),
            format!("{}{}", format!("{}\n", begin("")).repeat(25), gh_token()),
        ] {
            assert!(scan_text(&text).is_some(), "{text}");
        }
    }

    /// A push that swaps a placeholder for a real key adds only the body.
    #[test]
    fn a_key_body_alone_is_a_key() {
        for start in [
            "MIIEowIBAAKCAQEA",
            "MIICdgIBADANBgkq",
            "MHcCAQEEIAltWhl9",
            "MIGkAgEBBDDVbHi8",
            "MIGHAgEAMBMGByqGSM49",
            "MIG2AgEAMBAGByqGSM49",
            "MC4CAQAwBQYDK2VwBCIE",
            "MIHcAgEBBEIASpEM",
            "MIHuAgEAMBAGByqGSM49",
            "MHQCAQEEIAklIPbc",
            "MIGEAgEAMBAGByqGSM49",
            "MIGTAgEAMBMGByqGSM49",
            "MIG/AgEAMBAGByqGSM49",
            "MEECAQAwEwYHKoZIzj0C",
            "MC4CAQAwBQYDK2VuBCIE",
            "MEYCAQAwBQYDK2VvBDoE",
            "MEcCAQAwBQYDK2VxBDsE",
            "b3BlbnNzaC1rZXktdjEA",
        ] {
            let body = format!("{start}{}", "aB3d".repeat(10));
            for text in [format!("    {body}\n"), format!("k = \"x\\n{body}\"")] {
                assert!(scan_text(&text).is_some(), "{text}");
            }
        }
        // Go labels its published test keys so that scanners pass over them.
        let key = format!("MIIEowIBAAKCAQEA{}", "aB3d".repeat(10));
        let testing = format!(
            "-----BEGIN RSA TESTING {0}-----\n{key}\n-----END RSA TESTING {0}-----\n",
            "KEY"
        );
        assert_eq!(scan_text(&testing), None);
        // A real key right after the test key's last line is not the test key.
        assert!(scan_text(&format!("{testing}{key}\n")).is_some());
        assert!(scan_text(&format!("{testing}key: {key}\n")).is_some());
        assert!(scan_text(&format!("{testing}\nreal = \"{key}\"\n")).is_some());
        for text in [
            "MIIC+TCCAeGgAwIBAgIUJBKT6ItDkqhkiG9w0BAQsFADAMMQowCAYDVQQDDAF4",
            "MIICUTCCATkCAQAwDDEKMAgGA1UEAwwBeDCCASIwDQYJKoZIhvcNAQEBBQADggEP",
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsg69dtk3J5qgaB3daB3d",
            "MIIEowIBAAKCAQEA...",
        ] {
            assert_eq!(scan_text(text), None, "{text}");
        }
    }

    #[test]
    fn replacing_a_placeholder_with_a_real_key_blocks() {
        let fx = Fx::new("pem-placeholder");
        let header = format!("-----BEGIN RSA PRIVATE {}-----", "KEY");
        let file = |body: &str| format!("key: |\n  {header}\n  {body}\n");
        fx.commit("values.yaml", &file("PASTE_KEY_HERE"), "add values");
        assert_allows(&fx.run("git push origin main"));
        let body = format!("MIIEowIBAAKCAQEA{}", "aB3d".repeat(12));
        fx.commit("values.yaml", &file(&body), "set key");
        assert_blocks(&fx.run("git push origin main"), &["values.yaml"]);
    }

    #[test]
    fn pushing_a_key_search_pattern_is_allowed() {
        let fx = Fx::new("pem-pattern");
        let header = format!("-----BEGIN RSA PRIVATE {}-----", "KEY");
        fx.commit(
            "scan.sh",
            &format!("grep -rn -- '{header}' .\n"),
            "add scan",
        );
        assert_allows(&fx.run("git push origin main"));
        fx.commit(
            "k.txt",
            &format!("{header}\n{}\n", "MIIEvQIB".repeat(8)),
            "oops",
        );
        assert_blocks(&fx.run("git push origin main"), &["k.txt"]);
    }

    #[track_caller]
    fn assert_blocks(r: &CheckResult, needles: &[&str]) {
        assert_eq!(r.outcome, Outcome::Block, "{:?}", r.message);
        let msg = r.message.as_deref().unwrap_or("");
        for n in needles {
            assert!(msg.contains(n), "missing {n:?} in {msg}");
        }
    }

    /// The push goes ahead unscanned, with a warning naming why.
    #[track_caller]
    fn assert_warns(r: &CheckResult, needles: &[&str]) {
        assert_eq!(r.outcome, Outcome::Nudge, "{:?}", r.message);
        let msg = r.message.as_deref().unwrap_or("");
        assert!(msg.contains("without a full secret scan"), "{msg}");
        for n in needles {
            assert!(msg.contains(n), "missing {n:?} in {msg}");
        }
    }

    #[track_caller]
    fn assert_allows(r: &CheckResult) {
        assert_eq!(r.outcome, Outcome::Allow, "{:?}", r.message);
    }

    /// cameronsjo/cadence-hooks#1373: a push this guard cannot read goes
    /// ahead with a warning; the escape is not consulted and records no
    /// bypass, since nothing was blocked.
    #[test]
    fn an_unscannable_push_warns_and_records_no_bypass() {
        let fx = Fx::new("warn-unscanned");
        for escape in [None, Some("1")] {
            let r = fx.run_escape("git -C \"$VAR\" push origin main", escape);
            assert_warns(&r, &["`$VAR`", "literal path"]);
            assert!(r.bypass.is_none(), "{:?}", r.bypass);
            let msg = r.message.as_deref().unwrap();
            assert!(!msg.contains("BLOCKED"), "{msg}");
            assert!(!msg.contains(ESCAPE_ENV), "{msg}");
        }
    }

    /// A warning for one push never ends the walk: a later push in the same
    /// command that carries a secret still blocks.
    #[test]
    fn a_secret_in_a_later_push_blocks_past_an_unscannable_one() {
        let fx = Fx::new("warn-then-secret");
        fx.commit("src/cfg.txt", &format!("key={}\n", aws_key()), "add cfg");
        for command in [
            "git -C \"$VAR\" push origin main; git push origin main",
            "git send-pack origin main; git push origin main",
        ] {
            assert_blocks(&fx.run(command), &["src/cfg.txt", "would publish a secret"]);
        }
    }

    /// A source that does not peel to a commit warns, and the other sources
    /// of the same push are still scanned.
    #[test]
    fn a_tree_tag_source_beside_a_secret_branch_still_blocks() {
        let fx = Fx::new("treetag-beside");
        fx.git(&["tag", "-a", "treetag", "-m", "t", "HEAD^{tree}"]);
        fx.commit("src/cfg.txt", &format!("key={}\n", aws_key()), "add cfg");
        for command in [
            "git push origin main treetag",
            "git push origin main refs/tags/treetag:refs/tags/z",
            "git push origin treetag main",
        ] {
            assert_blocks(&fx.run(command), &["src/cfg.txt"]);
        }
        let name = format!("refs/tags/x-{}", gh_token());
        assert_blocks(
            &fx.run(&format!("git push origin treetag:{name}")),
            &["ref name"],
        );
        // The tag of a tree is not walked, but its own message is read.
        fx.git(&[
            "tag",
            "-a",
            "secrettree",
            "-m",
            &format!("t {}", gh_token()),
            "HEAD^{tree}",
        ]);
        assert_blocks(&fx.run("git push origin secrettree"), &["GitHub token"]);
    }

    #[test]
    fn clean_push_and_non_push_commands_allow() {
        let fx = Fx::new("clean");
        fx.commit("src/a.txt", "fine\n", "add a");
        assert_allows(&fx.run("git push origin main"));
        assert_allows(&fx.run("git status"));
        assert_allows(&fx.run("echo git push"));
    }

    #[test]
    fn credential_token_in_outbound_commit_blocks_naming_sha_path_and_kind() {
        let fx = Fx::new("token");
        fx.commit("src/cfg.txt", &format!("key={}\n", aws_key()), "add cfg");
        let r = fx.run("git push origin main");
        assert_blocks(&r, &["src/cfg.txt", "AWS access key id"]);
        assert!(!r.message.as_deref().unwrap().contains(&aws_key()));
    }

    #[test]
    fn github_token_blocks() {
        let fx = Fx::new("ghtoken");
        fx.commit("notes.md", &format!("t {}\n", gh_token()), "notes");
        assert_blocks(&fx.run("git push"), &["notes.md", "GitHub token"]);
    }

    #[test]
    fn secret_named_file_blocks_without_content_match() {
        let fx = Fx::new("named");
        fx.commit(".env", "FOO=bar\n", "add env");
        assert_blocks(
            &fx.run("git push origin main"),
            &[".env", "secret-named file"],
        );
    }

    const PINS: &str = "k8s/deploy-pins.env";
    const PINS_BODY: &str = "CHART_VERSION=1.2.3\n";

    /// Write every `(path, body)` and commit them together.
    fn commit_files(fx: &Fx, files: &[(&str, &str)], msg: &str) {
        for (path, body) in files {
            let full = fx.work.join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, body).unwrap();
            fx.git(&["add", "-f", path]);
        }
        fx.git(&["commit", "-q", "-m", msg]);
    }

    #[test]
    fn a_list_entry_new_to_every_remote_asks() {
        // An entry the push itself adds is the agent's own edit to the
        // guard's allow source: it asks, never allows silently.
        let fx = Fx::new("exc-same");
        commit_files(
            &fx,
            &[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))],
            "pins",
        );
        let r = fx.run("git push origin main");
        assert_eq!(r.outcome, Outcome::Ask, "{:?}", r.message);
        let msg = r.message.as_deref().unwrap_or("");
        assert!(msg.contains(PINS) && msg.contains(NEW_ENTRY_WHAT), "{msg}");
    }

    #[test]
    fn a_new_entry_beside_a_published_one_asks_only_for_itself() {
        let fx = Fx::new("exc-new-beside");
        commit_files(
            &fx,
            &[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))],
            "pins",
        );
        fx.git(&["push", "-q", "origin", "main"]);
        let other = "k8s/chart-pins.env";
        commit_files(
            &fx,
            &[
                (PINS, "CHART_VERSION=1.2.4\n"),
                (other, PINS_BODY),
                (EXCEPTIONS_FILE, &format!("{PINS}\n{other}\n")),
            ],
            "more pins",
        );
        let r = fx.run("git push origin main");
        assert_eq!(r.outcome, Outcome::Ask, "{:?}", r.message);
        let msg = r.message.as_deref().unwrap_or("");
        assert!(msg.contains(other), "{msg}");
        assert!(!msg.contains(PINS), "{msg}");
    }

    #[test]
    fn a_list_committed_earlier_covers_a_later_edit_of_a_published_file() {
        let fx = Fx::new("exc-bump");
        commit_files(
            &fx,
            &[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("./{PINS}\n"))],
            "pins",
        );
        fx.git(&["push", "-q", "origin", "main"]);
        fx.commit(PINS, "CHART_VERSION=1.2.4\n", "bump");
        assert_allows(&fx.run("git push origin main"));
    }

    #[test]
    fn a_published_file_edit_blocks_without_a_list() {
        // The control for the bump case: the same edit, no list.
        let fx = Fx::new("exc-bump-none");
        commit_files(&fx, &[(PINS, PINS_BODY)], "pins");
        fx.git(&["push", "-q", "origin", "main"]);
        fx.commit(PINS, "CHART_VERSION=1.2.4\n", "bump");
        assert_blocks(
            &fx.run("git push origin main"),
            &[PINS, "secret-named file"],
        );
    }

    #[test]
    fn a_listed_path_still_has_its_content_scanned() {
        let fx = Fx::new("exc-content");
        commit_files(
            &fx,
            &[
                (PINS, &format!("TOKEN={}\n", gh_token())),
                (EXCEPTIONS_FILE, &format!("{PINS}\n")),
            ],
            "pins",
        );
        assert_blocks(&fx.run("git push origin main"), &[PINS, "GitHub token"]);
    }

    #[test]
    fn a_list_only_in_the_working_tree_counts_for_nothing() {
        let fx = Fx::new("exc-worktree");
        commit_files(&fx, &[(PINS, PINS_BODY)], "pins");
        let list = fx.work.join(EXCEPTIONS_FILE);
        std::fs::create_dir_all(list.parent().unwrap()).unwrap();
        std::fs::write(&list, format!("{PINS}\n")).unwrap();
        assert_blocks(
            &fx.run("git push origin main"),
            &[PINS, "secret-named file"],
        );
    }

    #[test]
    fn an_entry_added_after_the_file_does_not_cover_the_commit_that_added_it() {
        let fx = Fx::new("exc-late");
        commit_files(&fx, &[(PINS, PINS_BODY)], "pins");
        commit_files(&fx, &[(EXCEPTIONS_FILE, &format!("{PINS}\n"))], "list");
        assert_blocks(
            &fx.run("git push origin main"),
            &[PINS, "secret-named file"],
        );
    }

    #[test]
    fn only_the_listed_path_is_spared() {
        let fx = Fx::new("exc-other");
        commit_files(
            &fx,
            &[
                (PINS, PINS_BODY),
                (".env", "FOO=bar\n"),
                (EXCEPTIONS_FILE, &format!("{PINS}\n")),
            ],
            "pins",
        );
        let r = fx.run("git push origin main");
        assert_blocks(&r, &[".env", "secret-named file"]);
        assert!(
            !r.message.as_deref().unwrap_or("").contains(PINS),
            "{:?}",
            r.message
        );
    }

    #[test]
    fn glob_relative_and_absolute_entries_match_nothing() {
        for (tag, entry) in [
            ("exc-glob", "k8s/*.env"),
            ("exc-dotdot", "k8s/../k8s/deploy-pins.env"),
            ("exc-abs", "/k8s/deploy-pins.env"),
            ("exc-base", "deploy-pins.env"),
        ] {
            let fx = Fx::new(tag);
            commit_files(
                &fx,
                &[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{entry}\n"))],
                "pins",
            );
            assert_blocks(
                &fx.run("git push origin main"),
                &[PINS, "secret-named file"],
            );
        }
    }

    #[test]
    fn a_content_exempt_repository_ignores_the_list() {
        // No path may skip both the name check and the content scan.
        let fx = Fx::new("exc-exempt");
        commit_files(
            &fx,
            &[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))],
            "pins",
        );
        let input = make_bash_with_cwd("git push origin main", fx.work.to_str().unwrap());
        let r = PreventSecretPushGuard.run_with(&input, None, |_| true);
        assert_blocks(&r, &[PINS, "secret-named file"]);
    }

    #[test]
    fn parse_exceptions_keeps_only_literal_repo_relative_paths() {
        let got = parse_exceptions(
            "# pins\n\n  ./k8s/a.env  \nk8s/b.env\n/abs.env\na/../b.env\na//b.env\n\
             ./.env\n*.env\nk8s/[ab].env\nk8s/{a,b}.env\nx\\y.env\n",
        );
        let mut got: Vec<_> = got.into_iter().collect();
        got.sort();
        assert_eq!(got, vec![".env", "k8s/a.env", "k8s/b.env"]);
    }

    #[test]
    fn parse_exceptions_strips_leading_utf8_bom_and_does_not_strip_inline_comments() {
        // cameronsjo/cadence-hooks#1803: leading BOM is stripped before both a
        // path and a comment; inline `#` comments are not stripped, so an entry
        // carrying one does not match the bare path.
        let with_bom_path = parse_exceptions("\u{feff}k8s/deploy-pins.env\n");
        assert!(with_bom_path.contains("k8s/deploy-pins.env"));

        let with_bom_comment = parse_exceptions("\u{feff}# header comment\nk8s/deploy-pins.env\n");
        assert_eq!(with_bom_comment.len(), 1);
        assert!(with_bom_comment.contains("k8s/deploy-pins.env"));

        let with_inline = parse_exceptions("k8s/deploy-pins.env # pins\n");
        assert!(!with_inline.contains("k8s/deploy-pins.env"));
    }

    #[test]
    fn the_name_block_names_the_exceptions_list_and_a_token_block_does_not() {
        let named = render_found(&[Hit {
            sha: "abc".into(),
            path: PINS.into(),
            what: "secret-named file".into(),
        }]);
        assert!(named.contains(EXCEPTIONS_FILE), "{named}");
        assert!(named.contains("no inline comments"), "{named}");
        assert!(named.contains("* ? [ ] { }"), "{named}");
        let token = render_found(&[Hit {
            sha: "abc".into(),
            path: "notes.md".into(),
            what: "GitHub token".into(),
        }]);
        assert!(!token.contains(EXCEPTIONS_FILE), "{token}");
        let key = render_found(&[Hit {
            sha: "abc".into(),
            path: "certs/client.p12".into(),
            what: "secret-named file".into(),
        }]);
        assert!(!key.contains(EXCEPTIONS_FILE), "{key}");
    }

    #[test]
    fn a_listed_path_survives_more_bumps_than_the_hit_cap() {
        // Past MAX_HITS the first pass stops recording hits; the commits it
        // stopped judging must still get their lists read.
        let fx = Fx::new("exc-many");
        commit_files(
            &fx,
            &[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))],
            "pins",
        );
        fx.git(&["push", "-q", "origin", "main"]);
        for i in 0..(MAX_HITS + 3) {
            fx.commit(PINS, &format!("CHART_VERSION=1.2.{i}\n"), "bump");
        }
        assert_allows(&fx.run("git push origin main"));
    }

    #[test]
    fn only_a_stem_env_name_that_names_no_secret_can_be_listed() {
        // Key material and credential stores are binary or base64, and the
        // canonical dotenv files hold secrets by convention (`.env.keys` is
        // hex private keys): the token scan judges none of them.
        for (tag, path) in [
            ("exc-p12", "certs/client.p12"),
            ("exc-key", "certs/prod.key"),
            ("exc-kube", "ops/.kube/config"),
            ("exc-npmrc", ".npmrc"),
            ("exc-dotenv", ".env"),
            ("exc-local", "app/.env.local"),
            ("exc-keys", ".env.keys"),
            ("exc-secret", ".env.secret"),
            ("exc-prod", ".env.production"),
            ("exc-envrc", ".envrc"),
            ("exc-stem-secret", "k8s/api-secret.env"),
            ("exc-stem-token", "k8s/deploy_token.env"),
            ("exc-stem-apikey", "k8s/apikey.env"),
            ("exc-stem-dbpass", "k8s/dbpassword.env"),
            ("exc-stem-creds", "k8s/aws-creds.env"),
        ] {
            let fx = Fx::new(tag);
            commit_files(
                &fx,
                &[(path, "opaque\n"), (EXCEPTIONS_FILE, &format!("{path}\n"))],
                "creds",
            );
            assert_blocks(
                &fx.run("git push origin main"),
                &[path, "secret-named file"],
            );
        }
    }

    #[test]
    fn a_token_elsewhere_still_blocks_when_the_list_spares_the_name() {
        let fx = Fx::new("exc-token-elsewhere");
        commit_files(
            &fx,
            &[
                (PINS, PINS_BODY),
                ("notes.md", &format!("{}\n", aws_key())),
                (EXCEPTIONS_FILE, &format!("{PINS}\n")),
            ],
            "pins",
        );
        let r = fx.run("git push origin main");
        assert_blocks(&r, &["notes.md"]);
        assert!(
            !r.message.as_deref().unwrap_or("").contains(PINS),
            "{:?}",
            r.message
        );
    }

    #[test]
    fn a_listed_environment_named_file_asks_instead_of_going_ahead() {
        for (tag, path) in [
            ("exc-ask-prod", "deploy/production.env"),
            ("exc-ask-dev", "dev.env"),
            ("exc-ask-case", "ops/Staging.env"),
        ] {
            // Published first, so the ask comes from the name, not a new entry.
            let fx = Fx::new(tag);
            commit_files(
                &fx,
                &[(path, PINS_BODY), (EXCEPTIONS_FILE, &format!("{path}\n"))],
                "env",
            );
            fx.git(&["push", "-q", "origin", "main"]);
            fx.commit(path, "CHART_VERSION=1.2.4\n", "bump");
            let r = fx.run("git push origin main");
            assert_eq!(r.outcome, Outcome::Ask, "{path}: {:?}", r.message);
            let msg = r.message.as_deref().unwrap_or("");
            assert!(msg.contains(path) && msg.contains(LISTED_ENV_WHAT), "{msg}");
        }
    }

    #[test]
    fn a_listed_environment_named_file_still_blocks_on_a_token() {
        let fx = Fx::new("exc-ask-token");
        let path = "deploy/production.env";
        commit_files(
            &fx,
            &[
                (path, &format!("AWS_ACCESS_KEY_ID={}\n", aws_key())),
                (EXCEPTIONS_FILE, &format!("{path}\n")),
            ],
            "env",
        );
        assert_blocks(&fx.run("git push origin main"), &[path]);
    }

    #[test]
    fn a_block_elsewhere_wins_over_a_listed_environment_ask() {
        let fx = Fx::new("exc-ask-and-block");
        let path = "deploy/prod.env";
        commit_files(
            &fx,
            &[
                (path, PINS_BODY),
                ("certs/client.p12", "opaque\n"),
                (EXCEPTIONS_FILE, &format!("{path}\n")),
            ],
            "env",
        );
        let r = fx.run("git push origin main");
        assert_blocks(&r, &["certs/client.p12"]);
    }

    #[test]
    fn asks_do_not_count_toward_the_hit_cap() {
        // Each bump of a listed environment file records an ask; if asks
        // counted toward MAX_HITS, a real secret-named file after them would
        // go unrecorded and the push would only ask.
        // The key sits in the oldest commit: commits are read newest first,
        // so the bumps' asks are recorded before it.
        let fx = Fx::new("exc-ask-cap");
        let path = "deploy/production.env";
        commit_files(
            &fx,
            &[
                ("certs/client.p12", "opaque\n"),
                (path, PINS_BODY),
                (EXCEPTIONS_FILE, &format!("{path}\n")),
            ],
            "env",
        );
        for i in 0..(MAX_HITS + 3) {
            fx.commit(path, &format!("CHART_VERSION=1.2.{i}\n"), "bump");
        }
        assert_blocks(&fx.run("git push origin main"), &["certs/client.p12"]);
    }

    #[test]
    fn published_exceptions_past_the_commit_cap_fails_to_ask() {
        // cameronsjo/cadence-hooks#1803: more than MAX_EXCEPTION_COMMITS
        // boundary commits causes published_exceptions to return empty, failing
        // closed to Ask rather than silently allowing.
        let run_with_boundaries = |tag: &str, count: usize| {
            let fx = Fx::new(tag);
            commit_files(
                &fx,
                &[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))],
                "pins",
            );
            fx.git(&["push", "-q", "origin", "main"]);
            let base = git_out(&fx.work, &["rev-parse", "HEAD"]);
            let base_tree = git_out(&fx.work, &["rev-parse", "HEAD^{tree}"]);

            // Create `count` distinct published commits off `base` and mark
            // them as remote-tracking refs so they are boundary commits.
            let mut parents = Vec::with_capacity(count);
            for i in 0..count {
                let sha = git_out(
                    &fx.work,
                    &[
                        "commit-tree",
                        &base_tree,
                        "-p",
                        &base,
                        "-m",
                        &format!("b{i}"),
                    ],
                );
                fx.git(&["update-ref", &format!("refs/remotes/origin/b{i}"), &sha]);
                parents.push(sha);
            }

            // Chain 2-parent merges (avoiding octopus merges, whose combined-diff
            // parent bitmask overflows 32-bit `unsigned long` on Windows) so the
            // outbound range has `count` distinct boundary commits, then add a
            // normal 1-parent commit that edits PINS.
            let mut tip = git_out(
                &fx.work,
                &["commit-tree", &base_tree, "-p", &parents[0], "-m", "m0"],
            );
            for (i, p) in parents.iter().enumerate().skip(1) {
                tip = git_out(
                    &fx.work,
                    &[
                        "commit-tree",
                        &base_tree,
                        "-p",
                        &tip,
                        "-p",
                        p,
                        "-m",
                        &format!("m{i}"),
                    ],
                );
            }
            fx.git(&["reset", "-q", "--hard", &tip]);
            fx.commit(PINS, "CHART_VERSION=1.2.4\n", "bump");
            fx.run("git push origin main")
        };

        // Control: at the cap (MAX_EXCEPTION_COMMITS = 32), boundary commits
        // are read and the published entry spares the push.
        let at_cap = run_with_boundaries("exc-boundary-at-cap", MAX_EXCEPTION_COMMITS);
        assert_allows(&at_cap);
        assert_eq!(
            at_cap.bypass,
            Some(BypassProvenance::exception_list(EXCEPTIONS_FILE))
        );

        // Over the cap (33 boundary commits): published_exceptions returns
        // empty, so the listed path fails closed to Ask.
        let over_cap = run_with_boundaries("exc-boundary-over-cap", MAX_EXCEPTION_COMMITS + 1);
        assert_eq!(over_cap.outcome, Outcome::Ask, "{:?}", over_cap.message);
        let msg = over_cap.message.as_deref().unwrap_or("");
        assert!(msg.contains(PINS) && msg.contains(NEW_ENTRY_WHAT), "{msg}");
        assert!(over_cap.bypass.is_none(), "{:?}", over_cap.bypass);
    }

    #[test]
    fn a_push_spared_by_the_exceptions_list_records_bypass_provenance() {
        // cameronsjo/cadence-hooks#1803: a push spared silently by
        // `.cadence/secret-name-exceptions` records a bypass provenance row
        // (matching CADENCE_ALLOW_SECRET_PUSH), while a clean push in the same
        // repo or an Ask records none.
        let fx = Fx::new("exc-provenance");
        commit_files(
            &fx,
            &[(PINS, PINS_BODY), (EXCEPTIONS_FILE, &format!("{PINS}\n"))],
            "pins",
        );
        // New entry asks -> no bypass row.
        let ask = fx.run("git push origin main");
        assert_eq!(ask.outcome, Outcome::Ask, "{:?}", ask.message);
        assert!(ask.bypass.is_none(), "{:?}", ask.bypass);

        fx.git(&["push", "-q", "origin", "main"]);

        // Clean push touching an ordinary file -> no bypass row.
        fx.commit("notes.md", "plain\n", "notes");
        let clean = fx.run("git push origin main");
        assert_allows(&clean);
        assert!(clean.bypass.is_none(), "{:?}", clean.bypass);

        // Editing the published listed path -> Allow with ExceptionList provenance.
        fx.commit(PINS, "CHART_VERSION=1.2.4\n", "bump");
        let spared = fx.run("git push origin main");
        assert_allows(&spared);
        assert_eq!(
            spared.bypass,
            Some(BypassProvenance::exception_list(EXCEPTIONS_FILE))
        );
    }

    #[test]
    fn refined_secret_stem_matching_allows_benign_names_and_blocks_secret_stems() {
        // cameronsjo/cadence-hooks#1803: harmless stems that merely contain
        // `pass`, `pw`, `salt`, or `dsn` as part of a benign word can be
        // listed, while genuine secret stems remain unlistable (fail-closed).
        for path in [
            "compass.env",
            "k8s/compass-pins.env",
            "k8s/pwa-pins.env",
            "deploy/passthrough.env",
            "ops/basalt.env",
            "ops/upwind.env",
            "ops/redsnow.env",
        ] {
            let name = path.rsplit('/').next().unwrap_or(path);
            assert!(listable(name, path), "expected {path} to be listable");
        }
        for path in [
            "dbpass.env",
            "k8s/dbpass1.env",
            "k8s/dbpassword.env",
            "k8s/rootpasswd.env",
            "k8s/ssh_passphrase.env",
            "k8s/pass.env",
            "k8s/db-pass.env",
            "k8s/user_pw.env",
            "k8s/db-pw.env",
            "k8s/dbpw.env",
            "k8s/pw2.env",
            "k8s/auth-salt.env",
            "k8s/user_salt.env",
            "k8s/salt.env",
            "k8s/pg_dsn.env",
            "k8s/sentry-dsn.env",
            "k8s/dbdsn.env",
            "k8s/dsn.env",
        ] {
            let name = path.rsplit('/').next().unwrap_or(path);
            assert!(!listable(name, path), "expected {path} to be unlistable");
        }

        // End-to-end: a published benign name is spared with bypass provenance,
        // and a genuine secret stem still blocks even when listed.
        for (tag, path) in [
            ("exc-benign-compass", "k8s/compass.env"),
            ("exc-benign-pwa", "k8s/pwa-pins.env"),
            ("exc-benign-passthrough", "k8s/passthrough.env"),
        ] {
            let fx = Fx::new(tag);
            commit_files(
                &fx,
                &[(path, PINS_BODY), (EXCEPTIONS_FILE, &format!("{path}\n"))],
                "benign",
            );
            fx.git(&["push", "-q", "origin", "main"]);
            fx.commit(path, "CHART_VERSION=1.2.4\n", "bump");
            let r = fx.run("git push origin main");
            assert_allows(&r);
            assert_eq!(
                r.bypass,
                Some(BypassProvenance::exception_list(EXCEPTIONS_FILE))
            );
        }
        for (tag, path) in [
            ("exc-secret-dbpass", "k8s/dbpass.env"),
            ("exc-secret-pw", "k8s/user_pw.env"),
            ("exc-secret-salt", "k8s/auth-salt.env"),
            ("exc-secret-dsn", "k8s/pg_dsn.env"),
        ] {
            let fx = Fx::new(tag);
            commit_files(
                &fx,
                &[(path, "opaque\n"), (EXCEPTIONS_FILE, &format!("{path}\n"))],
                "secret-stem",
            );
            assert_blocks(
                &fx.run("git push origin main"),
                &[path, "secret-named file"],
            );
        }
    }

    #[test]
    fn a_bom_prefixed_exceptions_list_spares_its_first_entry() {
        // cameronsjo/cadence-hooks#1803: a UTF-8 BOM at the start of
        // `.cadence/secret-name-exceptions` is stripped so the first line still
        // matches.
        let fx = Fx::new("exc-bom");
        commit_files(
            &fx,
            &[
                (PINS, PINS_BODY),
                (EXCEPTIONS_FILE, &format!("\u{feff}{PINS}\n")),
            ],
            "pins",
        );
        fx.git(&["push", "-q", "origin", "main"]);
        fx.commit(PINS, "CHART_VERSION=1.2.4\n", "bump");
        let r = fx.run("git push origin main");
        assert_allows(&r);
        assert_eq!(
            r.bypass,
            Some(BypassProvenance::exception_list(EXCEPTIONS_FILE))
        );
    }

    #[test]
    fn key_material_binary_name_blocks() {
        let fx = Fx::new("p12");
        fx.commit("certs/prod.p12", "\u{0}\u{1}binary", "cert");
        assert_blocks(&fx.run("git push origin main"), &["certs/prod.p12"]);
    }

    #[test]
    fn pushed_secret_added_then_removed_is_still_caught() {
        let fx = Fx::new("addremove");
        fx.commit("a.txt", &format!("{}\n", aws_key()), "add secret");
        fx.commit("a.txt", "clean\n", "remove secret");
        assert_blocks(&fx.run("git push origin main"), &["a.txt"]);
    }

    #[test]
    fn first_push_with_no_remote_tracking_refs_scans_full_history() {
        let fx = Fx::new("first");
        fx.git(&["checkout", "-q", "-b", "feat"]);
        fx.commit("x.txt", &format!("{}\n", aws_key()), "x");
        // Drop every remote-tracking ref: the first push to a new remote.
        fx.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
        assert_blocks(&fx.run("git push -u origin feat"), &["x.txt"]);
    }

    #[test]
    fn already_published_secret_is_not_rescanned() {
        let fx = Fx::new("published");
        fx.commit("a.txt", &format!("{}\n", aws_key()), "old secret");
        fx.git(&["push", "-q", "origin", "main"]);
        fx.commit("b.txt", "clean\n", "clean");
        assert_allows(&fx.run("git push origin main"));
    }

    #[test]
    fn push_of_other_branch_scans_that_branch_not_head() {
        let fx = Fx::new("branchb");
        fx.git(&["checkout", "-q", "-b", "branchB"]);
        fx.commit("b.txt", &format!("{}\n", aws_key()), "b");
        fx.git(&["checkout", "-q", "main"]);
        assert_blocks(&fx.run("git push origin branchB"), &["b.txt"]);
        // HEAD (main) itself has nothing outbound.
        assert_allows(&fx.run("git push origin main"));
        assert_blocks(&fx.run("git push origin branchB:remote-b"), &["b.txt"]);
    }

    #[test]
    fn dash_c_redirects_the_scan() {
        let fx = Fx::new("dashc");
        fx.commit("s.txt", &format!("{}\n", aws_key()), "s");
        let other = fx._scratch.path().join("elsewhere");
        std::fs::create_dir_all(&other).unwrap();
        let cmd = format!("git -C {} push origin main", fx.work.display());
        let input = make_bash_with_cwd(&cmd, other.to_str().unwrap());
        assert_blocks(
            &PreventSecretPushGuard.run_with(&input, None, |_| false),
            &["s.txt"],
        );
    }

    /// cameronsjo/cadence-hooks#1393 review round 3: a span bash and zsh read
    /// apart (`(( x <<= 1 ))`, `a=(x)#`) is read twice, rewritten and as
    /// written, and the push walk read both as one script: the second started
    /// where the first's `cd`s left it, and quoted text read as a `cd` moved
    /// the push out of the checkout holding the secret. Every row runs from
    /// the scratch root, beside `sec_` (an outbound `.env`) and `cln_` (clean).
    #[cfg(unix)]
    #[test]
    fn a_push_after_a_span_read_two_ways_is_scanned_in_every_directory() {
        let fx = Fx::new_in("spanreadings", "sec_");
        fx.commit(".env", "FOO=bar\n", "add env");
        let root = fx._scratch.path();
        let clean = root.join("cln_");
        std::fs::create_dir_all(&clean).unwrap();
        git_in(&clean, &["init", "-q", "-b", "main"]);
        for (key, value) in [
            ("user.email", "t@t"),
            ("user.name", "t"),
            ("commit.gpgSign", "false"),
            ("push.followTags", "false"),
        ] {
            git_in(&clean, &["config", key, value]);
        }
        std::fs::write(clean.join("notes.txt"), "clean\n").unwrap();
        git_in(&clean, &["add", "notes.txt"]);
        git_in(&clean, &["commit", "-q", "-m", "clean"]);
        git_in(
            &clean,
            &["remote", "add", "origin", fx.remote.to_str().unwrap()],
        );
        let run = |command: &str| {
            let input = make_bash_with_cwd(command, root.to_str().unwrap());
            PreventSecretPushGuard.run_with(&input, None, |_| false)
        };
        for command in [
            "(( x <<= 1 ))\ncd $'sec_'\ngit push origin main",
            "(( x <<= 1 ))\ncd sec_\necho \"a\ncd ../cln_ \"\ngit push origin main",
            "(( x <<= 1 ))\ncd sec_\necho \"a\ncd ../cln_\nb\"\ngit push origin main",
            "(( x <<= 1 ))\ncd sec_\necho 'a\ncd ../cln_\nb'\ngit push origin main",
            "a=(x)#; cd sec_; echo 'x; cd ../cln_ '; git push origin main",
            "a=(x)#; cd sec_; git push 'origin' main",
            // A quote that opens in the span and closes on a later line: the
            // earlier readings cut it at the span's newline, and its closer
            // opened a quote over the push. bash pairs the quotes, so the
            // `cd ../cln_` is quoted text and the push runs in `sec_`.
            "a=(x)#; cd sec_; echo \"a\ncd ../cln_\nb\"\ngit push origin main",
            "a=(x)#; cd sec_; echo 'a\ncd ../cln_\nb'\ngit push origin main",
            "cd sec_\na=(x)#; echo \"a\nb\"\ngit push --force origin main",
        ] {
            assert_eq!(run(command).outcome, Outcome::Block, "{command:?}");
        }
        // Controls, as on main.
        assert_blocks(&run("cd sec_; git push origin main"), &[".env"]);
        assert_allows(&run("cd cln_; git push origin main"));
        assert_allows(&run("cd cln_; git push origin main:feat"));
    }

    #[test]
    fn delete_plus_publish_still_scans_the_publish() {
        let fx = Fx::new("delpub");
        fx.git(&["checkout", "-q", "-b", "newbranch"]);
        fx.commit("n.txt", &format!("{}\n", aws_key()), "n");
        assert_blocks(&fx.run("git push origin :dead newbranch"), &["n.txt"]);
        assert_allows(&fx.run("git push origin :dead"));
        assert_allows(&fx.run("git push origin --delete newbranch"));
    }

    #[test]
    fn dry_run_allows() {
        let fx = Fx::new("dry");
        fx.commit("s.txt", &format!("{}\n", aws_key()), "s");
        assert_allows(&fx.run("git push --dry-run origin main"));
        assert_allows(&fx.run("git push -n origin main"));
    }

    #[test]
    fn wrapped_push_is_still_scanned() {
        let fx = Fx::new("wrapped");
        fx.commit("s.txt", &format!("{}\n", aws_key()), "s");
        assert_blocks(&fx.run("sh -c 'git push origin main'"), &["s.txt"]);
        assert_blocks(&fx.run("echo hi && git push origin main"), &["s.txt"]);
        assert_blocks(&fx.run("echo $(git push origin main)"), &["s.txt"]);
    }

    /// cameronsjo/cadence-hooks#1226: a push a git subcommand runs through its
    /// own exec argument publishes the same commits, so it is scanned — or,
    /// where git runs it somewhere this guard cannot follow, let through with a warning.
    #[test]
    fn a_push_nested_in_a_git_exec_argument_is_scanned() {
        let fx = Fx::new("gitexec");
        fx.commit("s.txt", &format!("{}\n", aws_key()), "s");
        for command in [
            "git rebase -x 'git push origin main' HEAD~1",
            "git rebase --exec='git push origin main' HEAD~1",
            "git rebase -ix'git push origin main' HEAD~1",
            "git bisect run git push origin main",
            "git bisect run sh -c 'git push origin main'",
        ] {
            assert_blocks(&fx.run(command), &["s.txt"]);
        }
        for command in [
            "git submodule foreach 'git push origin main'",
            "git filter-branch --env-filter 'git push origin main' HEAD",
            "git rebase -x \"$CMD\" HEAD~1",
            // Review 3: an outer alias reaching the nested git, and a
            // foreach command's positional parameters.
            "git -c alias.q=push rebase -x 'git q origin main' HEAD~1",
            "git -c alias.q=push bisect run git q origin main",
            "git submodule foreach 'eval \"$@\" #' 'git push origin main'",
            // Review 4: a `shift` the substitution cannot follow, and an
            // editor that is a command substitution.
            "git submodule foreach 'shift; eval \"$@\" #' x 'git push origin main'",
            "GIT_EDITOR='$(echo git push origin main)' git commit",
        ] {
            assert_warns(&fx.run(command), &["could not resolve"]);
        }
        // Review 10: a dashed git program reached by path is read, and its
        // nested push scanned.
        for command in [
            "/usr/lib/git-core/git-rebase -i -x 'git push origin main' HEAD~1",
            "/usr/lib/git-core/git-bisect run git push origin main",
        ] {
            assert_blocks(&fx.run(command), &[]);
        }
        // Its raw text names the subcommand through `$@`, which the block
        // says in its own words.
        assert_warns(
            &fx.run("git submodule foreach 'git \"$@\" #' push origin main"),
            &["resolve"],
        );
        // Nothing nested pushes: nothing to scan.
        for command in [
            "git rebase -x 'make test' HEAD~1",
            "git bisect run make test",
            "git submodule foreach 'git pull origin $branch'",
        ] {
            assert_allows(&fx.run(command));
        }
    }

    #[test]
    fn in_repo_fixture_paths_are_exempt_from_the_content_scan() {
        // A repo whose checkout path carries a `cadence-hooks` component, like
        // this one, must be able to push its own fixture keys.
        let fx = Fx::new_in("exempt", "cadence-hooks/work");
        // The relative path (`tests/fx.rs`) carries no `cadence-hooks` component;
        // only the ABSOLUTE path does (the fixture's `cadence-hooks/work` dir), so the
        // exemption applies only if the guard joins the repo root first.
        fx.commit(
            "tests/fx.rs",
            &format!("const K: &str = \"{}\";\n", aws_key()),
            "fixture",
        );
        let cmd = "git push origin main";
        let input = make_bash_with_cwd(cmd, fx.work.to_str().unwrap());
        assert!(is_secret_scan_exempt(fx.work.to_str().unwrap()));
        assert_allows(&PreventSecretPushGuard.run_with(&input, None, is_secret_scan_exempt));
        // Same content outside a `cadence-hooks` component is blocked by the
        // REAL exemption, not a stand-in.
        let fx2 = Fx::new("exempt2");
        assert!(!is_secret_scan_exempt(fx2.work.to_str().unwrap()));
        fx2.commit("src/fx.rs", &format!("K=\"{}\"\n", aws_key()), "fixture");
        let input2 = make_bash_with_cwd(cmd, fx2.work.to_str().unwrap());
        assert_blocks(
            &PreventSecretPushGuard.run_with(&input2, None, is_secret_scan_exempt),
            &["src/fx.rs"],
        );
    }

    #[test]
    fn safe_template_names_skip_the_name_check_but_not_the_content_scan() {
        // The NAME is not a secret name…
        let fx = Fx::new("template");
        fx.commit(".env.example", "FOO=\n", "env example");
        fx.commit("id_rsa.pub", "ssh-ed25519 AAAA t@t\n", "pubkey");
        assert_allows(&fx.run("git push origin main"));
        // …but a live token inside one is still published.
        for name in [
            "config.example",
            ".env.sample",
            "creds.template",
            "a.test",
            "x.ci",
            "y.defaults",
            "z.pub",
        ] {
            let fx = Fx::new("template-content");
            fx.commit(name, &format!("k={}\n", aws_key()), "template");
            assert_blocks(
                &fx.run("git push origin main"),
                &[name, "AWS access key id"],
            );
        }
    }

    #[test]
    fn deleting_a_secret_file_is_not_an_add() {
        let fx = Fx::new("delete");
        // A committed and already-published `.env` (fixture git, not the guard).
        fx.commit(".env", "FOO=bar\n", "env");
        fx.git(&["push", "-q", "origin", "main"]);
        fx.git(&["rm", "-q", ".env"]);
        fx.git(&["commit", "-q", "-m", "rm"]);
        assert_allows(&fx.run("git push origin main"));
    }

    #[test]
    fn over_cap_range_blocks_with_count() {
        let fx = Fx::new("overcap");
        // Bulk-create commits cheaply through fast-import.
        let mut stream = String::new();
        for i in 0..(MAX_COMMITS + 5) {
            // Only the first commit names its parent; the rest continue the branch.
            let from = if i == 0 {
                "from refs/heads/main^0\n"
            } else {
                ""
            };
            stream.push_str(&format!(
                "commit refs/heads/main\ncommitter t <t@t> {} +0000\ndata 1\nc\n{from}M 100644 inline f{i}.txt\ndata 2\nx\n\n",
                1_700_000_000 + i
            ));
        }
        let mut child = git_cmd(&fx.work, &["fast-import", "--quiet"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stream.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
        let r = fx.run("git push origin main");
        assert_warns(&r, &["too large", "newest 2000 were clean"]);
    }

    #[test]
    fn oversized_patch_blocks() {
        let fx = Fx::new("bytes");
        // Several MiB over the cap, so the cap — not the clock — decides.
        let big = "xxxxxxxxxxxxxxx\n".repeat((MAX_LOG_BYTES + (4 << 20)) / 16);
        fx.commit("big.txt", &big, "big");
        assert_warns(&fx.run("git push origin main"), &["too large"]);
    }

    #[test]
    fn unresolvable_range_blocks_never_allows() {
        let fx = Fx::new("unresolved");
        // Source ref does not exist: git errors, and error is not "nothing to push".
        assert_warns(&fx.run("git push origin nosuchbranch"), &["nosuchbranch"]);
        // A source the guard will not hand to git.
        assert_warns(&fx.run("git push origin HEAD~1:main"), &["HEAD~1"]);
        // A directory the walk cannot follow.
        assert_warns(
            &fx.run("cd \"$SOMEWHERE\" && git push origin main"),
            &["resolve"],
        );
    }

    #[test]
    fn broken_repository_blocks() {
        let fx = Fx::new("broken");
        std::fs::remove_dir_all(fx.work.join(".git/objects")).unwrap();
        assert_warns(&fx.run("git push origin main"), &["git could not"]);
    }

    #[test]
    fn all_and_mirror_widen_to_every_local_branch() {
        let fx = Fx::new("all");
        fx.git(&["checkout", "-q", "-b", "side"]);
        fx.commit("side.txt", &format!("{}\n", aws_key()), "side");
        fx.git(&["checkout", "-q", "main"]);
        assert_blocks(&fx.run("git push --all origin"), &["side.txt"]);
        assert_blocks(&fx.run("git push --mirror origin"), &["side.txt"]);
    }

    #[test]
    fn tags_push_scans_off_branch_commits_and_tag_objects() {
        let fx = Fx::new("tags");
        // A commit no branch reaches, pinned only by a tag.
        fx.git(&["checkout", "-q", "--detach"]);
        fx.commit("t.txt", &format!("{}\n", aws_key()), "tagged");
        fx.git(&["tag", "v1"]);
        fx.git(&["checkout", "-q", "main"]);
        assert_blocks(&fx.run("git push --tags origin"), &["t.txt"]);

        // An annotated tag whose MESSAGE carries the secret, on a published commit.
        let fx = Fx::new("tagmsg");
        fx.git(&["tag", "-a", "v2", "-m", &format!("note {}", gh_token())]);
        assert_blocks(&fx.run("git push --tags origin"), &["v2", "GitHub token"]);
        assert_blocks(&fx.run("git push origin v2"), &["v2"]);
    }

    #[test]
    fn evil_merge_content_is_scanned_but_merged_in_history_is_not_double_counted() {
        let fx = Fx::new("merge");
        fx.git(&["checkout", "-q", "-b", "side"]);
        fx.commit("s.txt", &format!("{}\n", gh_token()), "side");
        fx.git(&["checkout", "-q", "main"]);
        fx.commit("m.txt", "main\n", "main");
        fx.git(&["merge", "-q", "--no-commit", "--no-ff", "side"]);
        std::fs::write(fx.work.join("m.txt"), format!("{}\n", aws_key())).unwrap();
        fx.git(&["add", "m.txt"]);
        fx.git(&["commit", "-q", "-m", "merge"]);
        let r = fx.run("git push origin main");
        assert_blocks(&r, &["m.txt", "s.txt"]);
        // Exactly two findings: the side commit's s.txt and the merge's own
        // m.txt. `--cc` must not report s.txt a second time on the merge.
        let msg = r.message.unwrap();
        assert_eq!(msg.matches("s.txt").count(), 1, "{msg}");
        assert_eq!(msg.matches("m.txt").count(), 1, "{msg}");
    }

    #[test]
    fn gitattributes_binary_marking_does_not_hide_content() {
        let fx = Fx::new("attrs");
        fx.commit(".gitattributes", "*.txt -diff\n", "attrs");
        fx.commit("h.txt", &format!("{}\n", aws_key()), "hidden");
        assert_blocks(&fx.run("git push origin main"), &["h.txt"]);
    }

    #[test]
    fn ack_env_allows_records_provenance_and_needs_a_would_be_block() {
        let fx = Fx::new("ack");
        fx.commit("s.txt", &format!("{}\n", aws_key()), "s");
        let r = fx.run_escape("git push origin main", Some("1"));
        assert_eq!(r.outcome, Outcome::Allow);
        let p = r.bypass.expect("provenance recorded");
        assert_eq!(p.mechanism, ESCAPE_ENV);
        // Falsy values do not open it.
        for v in ["", "0", "no"] {
            assert_blocks(&fx.run_escape("git push origin main", Some(v)), &["s.txt"]);
        }
        // Set but nothing to block: allowed, with no provenance row.
        let clean = Fx::new("ack-clean");
        let r = clean.run_escape("git push origin main", Some("1"));
        assert_allows(&r);
        assert!(r.bypass.is_none());
    }

    #[test]
    fn many_findings_are_capped_in_the_message() {
        let fx = Fx::new("many");
        for i in 0..8 {
            fx.commit(&format!("k{i}.txt"), &format!("{}\n", aws_key()), "k");
        }
        let r = fx.run("git push origin main");
        assert_eq!(r.outcome, Outcome::Block);
        assert!(r.message.unwrap().contains("more"));
    }

    #[test]
    fn remote_dir_is_untouched_by_scanning() {
        let fx = Fx::new("readonly");
        fx.commit("s.txt", &format!("{}\n", aws_key()), "s");
        assert_blocks(&fx.run("git push origin main"), &["s.txt"]);
        assert_eq!(git_out(&fx.remote, &["rev-list", "--all", "--count"]), "1");
    }

    #[test]
    fn header_path_reads_plain_spaced_and_quoted_paths() {
        for (rest, want) in [
            ("a/x.txt b/x.txt", Some("x.txt")),
            ("a/my dir/a b.txt b/my dir/a b.txt", Some("my dir/a b.txt")),
            ("\"a/q\\\"x.txt\" \"b/q\\\"x.txt\"", Some("q\"x.txt")),
            ("a/x.txt b/y.txt", None),
            ("nonsense", None),
            ("", None),
        ] {
            assert_eq!(header_path(rest).as_deref(), want, "{rest}");
        }
    }

    fn scan_one(patch: &str) -> (Option<String>, Vec<Hit>) {
        let mut hits = Vec::new();
        let unread = scan_patch(
            patch,
            false,
            &Exceptions::new(),
            &std::collections::HashSet::new(),
            &mut hits,
            &mut Vec::new(),
            &mut false,
        );
        (unread, hits)
    }

    #[test]
    fn an_unreadable_diff_header_is_reported_and_its_content_scanned() {
        // cameronsjo/cadence-hooks#1761: the header is no finding, but a token
        // under it still is.
        let patch = |body: &str| {
            format!(
                "\u{1}0123456789abcdef\ndiff --git nonsense\n--- /dev/null\n+++ b/x\n\
                 @@ -0,0 +1 @@\n+{body}\n"
            )
        };
        let (unread, hits) = scan_one(&patch("plain"));
        assert_eq!(unread.as_deref(), Some("01234567"));
        assert!(hits.is_empty());
        let (unread, hits) = scan_one(&patch(&aws_key()));
        assert!(unread.is_some());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, UNREAD_HEADER_PATH);
        // Files after it are still judged by name.
        let next = "diff --git a/.env b/.env\n@@ -0,0 +1 @@\n+A=b\n";
        let (_, hits) = scan_one(&format!("{}{next}", patch("plain")));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, ".env");
    }

    #[test]
    fn spaced_and_odd_paths_are_scanned() {
        let fx = Fx::new("spaces");
        fx.commit("my dir/a b.txt", &format!("{}\n", aws_key()), "spaced");
        assert_blocks(&fx.run("git push origin main"), &["my dir/a b.txt"]);
        let fx = Fx::new("unicode");
        fx.commit("caf\u{e9}/k.txt", &format!("{}\n", aws_key()), "u");
        assert_blocks(&fx.run("git push origin main"), &["caf\u{e9}/k.txt"]);
    }

    #[test]
    fn over_cap_range_still_names_a_secret_in_the_newest_commits() {
        let fx = Fx::new("overcap-hit");
        let mut stream = String::new();
        for i in 0..(MAX_COMMITS + 5) {
            let from = if i == 0 {
                "from refs/heads/main^0\n"
            } else {
                ""
            };
            stream.push_str(&format!(
                "commit refs/heads/main\ncommitter t <t@t> {} +0000\ndata 1\nc\n{from}M 100644 inline f{i}.txt\ndata 2\nx\n\n",
                1_700_000_000 + i
            ));
        }
        stream.push_str(&format!(
            "commit refs/heads/main\ncommitter t <t@t> 1800000000 +0000\ndata 1\nc\nM 100644 inline leak.txt\ndata {}\n{}\n\n",
            aws_key().len() + 1,
            aws_key()
        ));
        let mut child = git_cmd(&fx.work, &["fast-import", "--quiet"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stream.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
        assert_blocks(&fx.run("git push origin main"), &["leak.txt"]);
    }

    /// Run `git` in `dir` with stdin, returning trimmed stdout.
    fn git_out(dir: &Path, args: &[&str]) -> String {
        let out = git_cmd(dir, args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    // --- review findings (cadence-hooks#890 review round) -----------------

    #[test]
    fn root_commit_is_scanned_despite_log_show_root_false() {
        let fx = Fx::new("showroot");
        fx.git(&["config", "log.showRoot", "false"]);
        fx.git(&["checkout", "-q", "--orphan", "fresh"]);
        fx.git(&["rm", "-rq", "--cached", "."]);
        fx.commit("root.txt", &format!("{}\n", aws_key()), "root");
        assert_blocks(&fx.run("git push origin fresh"), &["root.txt"]);
    }

    #[test]
    fn diff_relative_from_a_subdir_does_not_hide_files() {
        let fx = Fx::new("relative");
        fx.git(&["config", "diff.relative", "true"]);
        fx.commit("sub/keep.txt", "x\n", "sub");
        fx.git(&["push", "-q", "origin", "main"]);
        fx.commit("top.txt", &format!("{}\n", aws_key()), "top");
        let sub = fx.work.join("sub");
        let input = make_bash_with_cwd("git push origin main", sub.to_str().unwrap());
        assert_blocks(
            &PreventSecretPushGuard.run_with(&input, None, |_| false),
            &["top.txt"],
        );
    }

    #[test]
    fn replace_refs_do_not_change_what_is_scanned() {
        let fx = Fx::new("replace");
        fx.commit("s.txt", &format!("{}\n", aws_key()), "secret");
        // A clean stand-in with the same parent, grafted over the real commit.
        let tree = git_out(&fx.work, &["rev-parse", "HEAD~1^{tree}"]);
        let parent = git_out(&fx.work, &["rev-parse", "HEAD~1"]);
        let clean = git_out(
            &fx.work,
            &["commit-tree", &tree, "-p", &parent, "-m", "clean"],
        );
        let real = git_out(&fx.work, &["rev-parse", "HEAD"]);
        fx.git(&["replace", &real, &clean]);
        assert_blocks(&fx.run("git push origin main"), &["s.txt"]);
    }

    #[test]
    fn tag_message_with_a_record_separator_byte_is_scanned_whole() {
        let fx = Fx::new("tagctl");
        let msg = fx._scratch.path().join("tagmsg");
        std::fs::write(&msg, format!("release\n\u{1}forged\n{}\n", gh_token())).unwrap();
        fx.git(&["tag", "-a", "v9", "-F", msg.to_str().unwrap()]);
        assert_blocks(&fx.run("git push origin v9"), &["v9", "GitHub token"]);
        assert_blocks(&fx.run("git push --tags origin"), &["v9", "GitHub token"]);
    }

    /// cadence-hooks#1284: git runs a builtin before any alias, so no env,
    /// config or directory state can make one a push. Every row of the issue's
    /// table, and the comment's `merge-tree` with an unresolved directory.
    #[test]
    fn a_git_builtin_is_never_a_possible_alias_whatever_the_env_or_dir() {
        let fx = Fx::new("builtin-blind");
        let plain = fx.work.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        let cred = "GIT_TRACE=1 git -c credential.helper= credential fill";
        let mut cases: Vec<(String, String)> = vec![
            (cred.into(), plain.display().to_string()),
            (cred.into(), "/nonexistent/cadence-1284".into()),
            (
                format!("cd /nonexistent && {cred}"),
                plain.display().to_string(),
            ),
            (
                format!("HOME=/tmp/fakehome {cred}"),
                plain.display().to_string(),
            ),
            (
                "git -C \"$W\" merge-tree --write-tree --name-only \
                 refs/remotes/origin/main refs/remotes/origin/b"
                    .into(),
                fx.work.display().to_string(),
            ),
            (
                "HOME=/tmp/x git credential fill".into(),
                fx.work.display().to_string(),
            ),
        ];
        for env in [
            "GIT_CONFIG_GLOBAL=/tmp/x",
            "GIT_DIR=/tmp/x",
            "XDG_CONFIG_HOME=/tmp/x",
            "GIT_CONFIG_NOSYSTEM=1",
        ] {
            cases.push((format!("{env} {cred}"), plain.display().to_string()));
        }
        for sub in [
            "status",
            "log",
            "config --list",
            "var",
            "for-each-ref",
            "rev-parse",
            "worktree",
            "credential",
            "credential-cache",
            "credential-store",
            "hook",
            "maintenance",
            "merge-tree",
        ] {
            cases.push((
                format!("HOME=/tmp/fakehome git {sub}"),
                fx.work.display().to_string(),
            ));
        }
        // An alias shadowing a builtin is ignored by git.
        fx.git(&["config", "alias.credential", "push"]);
        cases.push(("git credential fill".into(), fx.work.display().to_string()));
        for (command, cwd) in &cases {
            let input = make_bash_with_cwd(command, cwd);
            let r = PreventSecretPushGuard.run_with(&input, None, |_| false);
            assert_eq!(
                r.outcome,
                Outcome::Allow,
                "{command} in {cwd}: {:?}",
                r.message
            );
        }
    }

    #[test]
    fn remote_mirror_config_widens_a_bare_push() {
        let fx = Fx::new("mirrorcfg");
        fx.git(&["checkout", "-q", "-b", "side"]);
        fx.commit("side.txt", &format!("{}\n", aws_key()), "side");
        fx.git(&["checkout", "-q", "main"]);
        assert_allows(&fx.run("git push origin"));
        fx.git(&["config", "remote.origin.mirror", "true"]);
        assert_blocks(&fx.run("git push origin"), &["side.txt"]);
        // Set by the same command.
        fx.git(&["config", "--unset", "remote.origin.mirror"]);
        assert_blocks(
            &fx.run("git config remote.origin.mirror true && git push origin"),
            &["side.txt"],
        );
    }

    #[test]
    fn a_ref_or_tag_naming_a_blob_or_tree_blocks() {
        let fx = Fx::new("blobtag");
        let file = fx._scratch.path().join("blob.txt");
        std::fs::write(&file, format!("{}\n", aws_key())).unwrap();
        let blob = git_out(&fx.work, &["hash-object", "-w", file.to_str().unwrap()]);
        fx.git(&["tag", "blobtag", &blob]);
        assert_warns(&fx.run("git push origin blobtag"), &["blobtag"]);
        assert_warns(&fx.run("git push --tags origin"), &["blobtag", "blob"]);
        let fx = Fx::new("treetag");
        fx.git(&["tag", "-a", "treetag", "-m", "t", "HEAD^{tree}"]);
        assert_warns(&fx.run("git push origin treetag"), &["treetag"]);
        assert_warns(&fx.run("git push --tags origin"), &["treetag", "tree"]);
        // A tag of a tag hides a second message.
        let fx = Fx::new("nestedtag");
        fx.git(&["tag", "-a", "inner", "-m", &format!("x {}", gh_token())]);
        fx.git(&["tag", "-a", "outer", "-m", "outer", "inner"]);
        fx.git(&["tag", "-d", "inner"]);
        assert_warns(&fx.run("git push origin outer"), &["outer", "tag"]);
    }

    #[test]
    fn commit_message_secret_blocks() {
        let fx = Fx::new("commitmsg");
        std::fs::write(fx.work.join("a.txt"), "clean\n").unwrap();
        fx.git(&["add", "a.txt"]);
        fx.git(&["commit", "-q", "-m", &format!("deploy with {}", gh_token())]);
        let r = fx.run("git push origin main");
        assert_blocks(&r, &["commit message", "GitHub token"]);
        assert!(!r.message.as_deref().unwrap().contains(&gh_token()));
    }

    #[test]
    fn a_commit_on_any_remote_reads_as_published_so_fork_flows_push() {
        // Fork flow: `upstream` history carries a fixture token; a branch
        // based on `upstream/main` goes to `origin`, which never had it.
        let fx = Fx::new("forkflow");
        let upstream = fx._scratch.path().join("upstream.git");
        let seed = fx._scratch.path().join("seed");
        std::fs::create_dir_all(&upstream).unwrap();
        std::fs::create_dir_all(&seed).unwrap();
        git_in(&upstream, &["init", "-q", "--bare", "-b", "main"]);
        git_in(&seed, &["init", "-q", "-b", "main"]);
        for (key, value) in [("user.email", "t@t"), ("user.name", "t")] {
            git_in(&seed, &["config", key, value]);
        }
        std::fs::write(seed.join("fx.txt"), format!("{}\n", aws_key())).unwrap();
        git_in(&seed, &["add", "fx.txt"]);
        git_in(&seed, &["commit", "-q", "-m", "fixture"]);
        git_in(&seed, &["push", "-q", upstream.to_str().unwrap(), "main"]);
        fx.git(&["remote", "add", "upstream", upstream.to_str().unwrap()]);
        fx.git(&["fetch", "-q", "upstream"]);
        fx.git(&["checkout", "-q", "-b", "feat", "upstream/main"]);
        fx.commit("clean.txt", "fine\n", "clean");
        assert_allows(&fx.run("git push origin feat"));
        assert_allows(&fx.run("git push -u origin feat"));
        // A new secret on top of the fork branch is still outbound.
        fx.commit("new.txt", &format!("{}\n", gh_token()), "new");
        assert_blocks(&fx.run("git push origin feat"), &["new.txt"]);
    }

    #[test]
    fn follow_tags_scans_annotated_tags_it_would_publish() {
        let fx = Fx::new("follow");
        // On an already-published commit: the tag object is still new.
        fx.git(&["tag", "-a", "v5", "-m", &format!("note {}", gh_token())]);
        assert_allows(&fx.run("git push origin main"));
        assert_blocks(&fx.run("git push --follow-tags origin main"), &["v5"]);
        assert_blocks(
            &fx.run("git -c push.followTags=true push origin main"),
            &["v5"],
        );
        fx.git(&["config", "push.followTags", "true"]);
        assert_blocks(&fx.run("git push origin main"), &["v5"]);
        assert_allows(&fx.run("git push --no-follow-tags origin main"));
        // With followTags off again, only resolving the NAMED source can find
        // the tag: `tags/X` and `tag X` both name it.
        fx.git(&["config", "push.followTags", "false"]);
        assert_allows(&fx.run("git push origin main"));
        assert_blocks(&fx.run("git push origin tags/v5"), &["v5", "GitHub token"]);
        assert_blocks(&fx.run("git push origin tag v5"), &["v5", "GitHub token"]);
    }

    #[test]
    fn recurse_submodules_that_push_them_blocks() {
        let fx = Fx::new("submods");
        fx.commit("a.txt", "clean\n", "clean");
        // Recursion only matters when the repository has submodules.
        fx.commit(
            ".gitmodules",
            "[submodule \"s\"]\n\tpath = s\n\turl = ../s\n",
            "modules",
        );
        for cmd in [
            "git push --recurse-submodules=on-demand origin main",
            "git push --recurse-submodules on-demand origin main",
            "git push --recurse-submodules=only origin main",
            "git -c push.recurseSubmodules=on-demand push origin main",
        ] {
            assert_warns(&fx.run(cmd), &["submodules"]);
        }
        for cmd in [
            "git push --recurse-submodules=check origin main",
            "git push --no-recurse-submodules origin main",
        ] {
            assert_allows(&fx.run(cmd));
        }
        fx.git(&["config", "push.recurseSubmodules", "on-demand"]);
        assert_warns(&fx.run("git push origin main"), &["submodules"]);
        assert_allows(&fx.run("git push --recurse-submodules=check origin main"));
        fx.git(&["config", "--unset", "push.recurseSubmodules"]);
        fx.git(&["config", "submodule.recurse", "true"]);
        assert_warns(&fx.run("git push origin main"), &["submodules"]);
    }

    #[test]
    fn tag_keyword_and_at_sign_name_the_right_refs() {
        let fx = Fx::new("tagkw");
        fx.commit("a.txt", "clean\n", "clean");
        fx.git(&["tag", "v3"]);
        assert_allows(&fx.run("git push origin tag v3"));
        assert_allows(&fx.run("git push origin @"));
        assert_allows(&fx.run("git push origin @:refs/heads/other"));
        fx.git(&["tag", "-a", "v4", "-m", &format!("n {}", gh_token())]);
        assert_blocks(&fx.run("git push origin tag v4"), &["v4", "GitHub token"]);
        fx.commit("b.txt", &format!("{}\n", aws_key()), "secret");
        assert_blocks(&fx.run("git push origin @"), &["b.txt"]);
    }

    #[test]
    fn all_pushes_branches_only_and_tags_only_pushes_tags() {
        let fx = Fx::new("allbranches");
        // A secret on a detached commit pinned by an annotated tag: `--all`
        // publishes neither.
        fx.git(&["checkout", "-q", "--detach"]);
        fx.commit("d.txt", &format!("{}\n", aws_key()), "detached");
        fx.git(&["tag", "-a", "vd", "-m", &format!("m {}", gh_token())]);
        assert_allows(&fx.run("git push --all origin"));
        assert_blocks(&fx.run("git push --tags origin"), &["d.txt", "vd"]);
        assert_blocks(&fx.run("git push --mirror origin"), &["d.txt"]);
        // `--tags` from a HEAD carrying an unpublished secret does not push HEAD.
        let fx = Fx::new("tagsonly");
        fx.commit("h.txt", &format!("{}\n", aws_key()), "head");
        assert_allows(&fx.run("git push --tags origin"));
    }

    #[test]
    fn unquote_reads_git_c_quoting() {
        for (quoted, want) in [
            ("x\\ty", "x\ty"),
            ("x\\ny", "x\ny"),
            ("q\\001r", "q\u{1}r"),
            ("caf\\303\\251", "caf\u{e9}"),
            ("a\\\"b\\\\c", "a\"b\\c"),
            ("trail\\", "trail\\"),
        ] {
            assert_eq!(unquote(quoted), want, "{quoted}");
        }
    }

    // Unix only: Windows forbids control characters in file names.
    #[cfg(unix)]
    #[test]
    fn control_character_paths_are_scanned() {
        let fx = Fx::new("ctlpath");
        fx.commit("x\ty.txt", &format!("{}\n", aws_key()), "tab");
        assert_blocks(&fx.run("git push origin main"), &["x?y.txt"]);
    }

    // --- review round 2 (cadence-hooks#890) --------------------------------

    /// Write a raw commit object on top of HEAD and move `main` to it.
    fn raw_commit(fx: &Fx, extra_header: &str, message: &str) {
        let tree = git_out(&fx.work, &["rev-parse", "HEAD^{tree}"]);
        let parent = git_out(&fx.work, &["rev-parse", "HEAD"]);
        let body = format!(
            "tree {tree}\nparent {parent}\nauthor t <t@t> 1700000000 +0000\n\
             committer t <t@t> 1700000000 +0000\n{extra_header}\n{message}\n"
        );
        let sha = git_stdin(
            &fx.work,
            &["hash-object", "-t", "commit", "-w", "--stdin"],
            body.as_bytes(),
        );
        fx.git(&["update-ref", "refs/heads/main", &sha]);
    }

    #[test]
    fn commit_messages_are_read_raw_not_re_encoded() {
        // An encoding header makes `%B` transcode the message into garbage.
        let fx = Fx::new("msgenc");
        raw_commit(&fx, "encoding UTF-16LE", &format!("deploy {}", gh_token()));
        assert_blocks(
            &fx.run("git push origin main"),
            &["commit message", "GitHub token"],
        );
        // So does the repository's output encoding.
        let fx = Fx::new("msgout");
        fx.git(&[
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            &format!("x {}", gh_token()),
        ]);
        fx.git(&["config", "i18n.logOutputEncoding", "UTF-16"]);
        assert_blocks(
            &fx.run("git push origin main"),
            &["commit message", "GitHub token"],
        );
        // A token in a commit header is published too.
        let fx = Fx::new("msghdr");
        raw_commit(&fx, &format!("x-note {}", gh_token()), "clean");
        assert_blocks(&fx.run("git push origin main"), &["GitHub token"]);
    }

    #[test]
    fn truthy_follows_git_bool_semantics() {
        for value in ["true", "yes", "on", "1", "2", "-1", "TRUE", " On "] {
            assert!(truthy(value), "{value:?}");
        }
        for value in ["false", "no", "off", "0", "", "NO", "00"] {
            assert!(!truthy(value), "{value:?}");
        }
    }

    #[test]
    fn an_integer_mirror_setting_widens_the_push() {
        let fx = Fx::new("mirrorint");
        fx.git(&["checkout", "-q", "-b", "side"]);
        fx.commit("side.txt", &format!("{}\n", aws_key()), "side");
        fx.git(&["checkout", "-q", "main"]);
        fx.git(&["config", "remote.origin.mirror", "2"]);
        assert_blocks(&fx.run("git push origin"), &["side.txt"]);
    }

    /// Point a branch at a non-commit, which `update-ref` refuses: a loose
    /// ref file written directly (the files backend reads it as-is).
    fn force_ref(fx: &Fx, name: &str, sha: &str) {
        let path = fx.work.join(".git").join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, format!("{sha}\n")).unwrap();
    }

    #[test]
    fn tag_objects_reached_by_sha_or_a_non_tag_ref_are_scanned() {
        let fx = Fx::new("tagsha");
        fx.git(&["tag", "-a", "vt", "-m", &format!("note {}", gh_token())]);
        let tag = git_out(&fx.work, &["rev-parse", "refs/tags/vt"]);
        fx.git(&["tag", "-d", "vt"]);
        force_ref(&fx, "refs/heads/tb", &tag);
        fx.git(&["update-ref", "refs/remotes/x/v1", &tag]);
        for cmd in [
            format!("git push origin {tag}:refs/tags/vt"),
            "git push origin tb".to_string(),
            "git push origin refs/heads/tb:refs/heads/tb".to_string(),
            "git push origin refs/remotes/x/v1:refs/tags/v1".to_string(),
            "git push --all origin".to_string(),
        ] {
            assert_blocks(&fx.run(&cmd), &["GitHub token"]);
        }
        // A tag of a tree reached through a branch is refused.
        let fx = Fx::new("tagtree");
        fx.git(&["tag", "-a", "tt", "-m", "t", "HEAD^{tree}"]);
        let tag = git_out(&fx.work, &["rev-parse", "refs/tags/tt"]);
        fx.git(&["tag", "-d", "tt"]);
        force_ref(&fx, "refs/heads/tt", &tag);
        assert_warns(&fx.run("git push --all origin"), &["tree"]);
    }

    #[test]
    fn send_pack_and_http_push_are_unscannable_pushes() {
        let fx = Fx::new("sendpack");
        let remote = fx.remote.display().to_string();
        for cmd in [
            format!("git send-pack {remote} main"),
            format!("git -C . send-pack {remote} main"),
            format!("git-send-pack {remote} main"),
            "git http-push https://example.invalid/r.git main".to_string(),
        ] {
            assert_warns(&fx.run(&cmd), &["publishes objects without `git push`"]);
        }
        // An alias is not followed: it reaches git unread, and goes ahead
        // (cameronsjo/cadence-hooks#1373).
        fx.git(&["config", "alias.sp", &format!("send-pack {remote}")]);
        assert_allows(&fx.run("git sp main"));
    }

    #[test]
    fn ref_names_carrying_a_token_block_without_echoing_it() {
        let fx = Fx::new("refname");
        let name = format!("fix-{}", gh_token());
        fx.git(&["branch", &name]);
        for cmd in [
            format!("git push origin {name}"),
            format!("git push origin main:refs/heads/{name}"),
            "git push --all origin".to_string(),
            "git push --mirror origin".to_string(),
        ] {
            let r = fx.run(&cmd);
            assert_blocks(&r, &["GitHub token"]);
            assert!(
                !r.message.as_deref().unwrap().contains(&gh_token()),
                "{cmd}"
            );
        }
        fx.git(&["checkout", "-q", &name]);
        assert_blocks(&fx.run("git push -u origin"), &["GitHub token"]);
        let fx = Fx::new("tagname");
        fx.git(&["tag", &format!("v-{}", gh_token())]);
        assert_blocks(&fx.run("git push --tags origin"), &["GitHub token"]);
        assert_allows(&fx.run("git push origin main"));
    }

    #[test]
    fn the_exemption_keys_on_the_repository_toplevel_only() {
        let fx = Fx::new("exempt-sub");
        assert!(!is_secret_scan_exempt(fx.work.to_str().unwrap()));
        fx.commit("cadence-hooks/x.txt", &format!("{}\n", aws_key()), "subdir");
        let input = make_bash_with_cwd("git push origin main", fx.work.to_str().unwrap());
        assert_blocks(
            &PreventSecretPushGuard.run_with(&input, None, is_secret_scan_exempt),
            &["cadence-hooks/x.txt"],
        );
    }

    #[test]
    fn branches_and_follow_tags_abbreviations_are_read() {
        let fx = Fx::new("abbrev");
        fx.git(&["checkout", "-q", "-b", "side"]);
        fx.commit("side.txt", &format!("{}\n", aws_key()), "side");
        fx.git(&["checkout", "-q", "main"]);
        for cmd in [
            "git push --branches origin",
            "git push --br origin",
            "git push --b origin",
        ] {
            assert_blocks(&fx.run(cmd), &["side.txt"]);
        }
        let fx = Fx::new("abbrev-follow");
        fx.git(&["tag", "-a", "v7", "-m", &format!("n {}", gh_token())]);
        assert_blocks(&fx.run("git push --fol origin main"), &["v7"]);
        assert_blocks(&fx.run("git push --follow origin main"), &["v7"]);
        fx.git(&["config", "push.followTags", "true"]);
        assert_allows(&fx.run("git push --no-fol origin main"));
        assert_allows(&fx.run("git push --no-follow origin main"));
    }

    #[test]
    fn recursion_without_submodules_allows_and_with_a_gitlink_blocks() {
        let fx = Fx::new("nosubs");
        fx.commit("a.txt", "clean\n", "clean");
        assert_allows(&fx.run("git push --recurse-submodules=on-demand origin main"));
        fx.git(&["config", "submodule.recurse", "true"]);
        assert_allows(&fx.run("git push origin main"));
        fx.git(&["config", "push.recurseSubmodules", "only"]);
        assert_allows(&fx.run("git push origin main"));
        // A gitlink in the index, with no .gitmodules.
        let head = git_out(&fx.work, &["rev-parse", "HEAD"]);
        fx.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{head},sub"),
        ]);
        assert_warns(&fx.run("git push origin main"), &["submodules"]);
    }

    #[test]
    fn dashed_git_push_and_an_exec_renamed_git_are_unscannable_pushes() {
        let fx = Fx::new("dashedpush");
        for cmd in [
            "git-push origin main",
            "/usr/lib/git-core/git-push origin main",
            "git-push.exe origin main",
            "command git-push origin main",
            "exec -a git-push git origin main",
            "exec -ca git-push git origin main",
            "exec -l -a /x/git-push git origin main",
            "exec -agit-push git origin main",
            "exec -a git-status git origin main",
        ] {
            assert_warns(&fx.run(cmd), &["cannot scan"]);
        }
        // A plain `exec`, and an `exec -a` naming anything but git, are not.
        assert_allows(&fx.run("exec git push origin main"));
        assert_allows(&fx.run("exec -a worker sleep 1"));
    }

    #[test]
    fn a_source_spelled_as_an_object_id_that_a_ref_also_names_blocks() {
        let fx = Fx::new("hexref");
        let clean = git_out(&fx.work, &["rev-parse", "HEAD"]);
        fx.git(&["checkout", "-q", "-b", "leak"]);
        fx.commit("leak.txt", &format!("{}\n", aws_key()), "leak");
        fx.git(&["checkout", "-q", "main"]);
        // git push reads the source as the ref; rev-parse as the object.
        for (made, cmd) in [
            (
                format!("refs/heads/{clean}"),
                format!("git push origin {clean}:refs/heads/x"),
            ),
            (
                format!("refs/tags/{clean}"),
                format!("git push origin +{clean}:refs/heads/x"),
            ),
            (
                format!("refs/remotes/{clean}/HEAD"),
                format!("git push origin {clean}:refs/heads/x"),
            ),
            (
                format!("refs/heads/{}", clean.to_uppercase()),
                format!("git push origin {}:refs/heads/x", clean.to_uppercase()),
            ),
        ] {
            fx.git(&["update-ref", &made, "leak"]);
            assert_warns(&fx.run(&cmd), &["named like an object id"]);
            fx.git(&["update-ref", "-d", &made]);
        }
        // With no such ref, the object id is what git pushes.
        assert_allows(&fx.run(&format!("git push origin {clean}:refs/heads/x")));
    }

    #[test]
    fn remote_helpers_are_unscannable_pushes_but_git_remote_is_not() {
        let fx = Fx::new("remotehelper");
        for cmd in [
            "git remote-https origin https://example.invalid/r.git",
            "git remote-http origin http://example.invalid/r.git",
            "git remote-ext origin 'ext::sh -c x'",
            "git remote-fd 0",
            "git remote-ftps origin ftps://example.invalid/r.git",
            "git-remote-https origin https://example.invalid/r.git",
            "/usr/lib/git-core/git-remote-http origin http://example.invalid/r.git",
        ] {
            assert_warns(&fx.run(cmd), &["cannot scan"]);
        }
        for cmd in ["git remote", "git remote -v", "git remote add up /tmp/x"] {
            assert_allows(&fx.run(cmd));
        }
    }

    #[test]
    fn commit_messages_in_an_unscannable_encoding_block() {
        for (tag, header) in [
            ("encutf7", "encoding UTF-7"),
            ("encebcdic", "encoding IBM037"),
        ] {
            let fx = Fx::new(tag);
            raw_commit(&fx, header, "clean");
            assert_warns(&fx.run("git push origin main"), &["encoding"]);
        }
        // Recorded by git itself from `i18n.commitEncoding`.
        let fx = Fx::new("encgit");
        fx.git(&[
            "-c",
            "i18n.commitEncoding=UTF-7",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "clean",
        ]);
        assert_warns(&fx.run("git push origin main"), &["encoding"]);
        // Encodings the scanner reads as-is.
        let fx = Fx::new("encok");
        for header in [
            "encoding UTF-8",
            "encoding utf8",
            "encoding US-ASCII",
            "encoding ascii",
            "encoding ISO-8859-1",
            "encoding iso-8859-15",
            "encoding latin1",
        ] {
            raw_commit(&fx, header, "clean");
        }
        assert_allows(&fx.run("git push origin main"));
    }

    /// A push into a directory an earlier command in the same line creates
    /// (`git worktree add <p> … && git -C <p> push`) cannot be scanned, since
    /// the directory does not exist yet. It still blocks, and the message
    /// says why instead of blaming the config (cameronsjo/cadence-hooks#1336).
    #[test]
    fn a_push_into_a_directory_not_yet_created_names_it() {
        let fx = Fx::new("missing-dir");
        // Forward slashes: an unquoted Windows path in a shell string loses
        // its backslashes to shell escaping, as in real bash.
        let wt = fx.work.parent().unwrap().join("wt-new");
        let wt = wt.to_str().unwrap().replace('\\', "/");
        let wt = wt.as_str();
        let r = fx.run(&format!(
            "git worktree add -q {wt} -b nb main && git -C {wt} push -q -u origin nb"
        ));
        assert_warns(&r, &[wt, "does not exist", "as its own command"]);
        assert!(
            !r.message
                .as_deref()
                .unwrap()
                .contains("could not read the config")
        );
    }

    /// A directory a variable or substitution names is the block's real
    /// cause, and the message names that token rather than an alias or "which
    /// repository" (cameronsjo/cadence-hooks#1337 item 1). A variable bound to
    /// a literal earlier in the line resolves (item 2), and read-only
    /// builtins never reach the push scan (item 3).
    #[test]
    fn an_unresolved_directory_token_is_named() {
        let fx = Fx::new("unresolved-token");
        fx.git(&["config", "alias.st", "status"]);
        for (command, token) in [
            (
                "cd \"$(cat /tmp/dir)\" && git push origin main",
                "$(cat /tmp/dir)",
            ),
            ("git -C \"$VAR\" push origin main", "$VAR"),
            ("cd $D && git push origin main", "$D"),
        ] {
            let r = fx.run(command);
            assert_warns(&r, &[token, "literal path"]);
            let msg = r.message.as_deref().unwrap();
            assert!(!msg.contains("may be an alias"), "{command}: {msg}");
            assert!(!msg.contains("which repository"), "{command}: {msg}");
        }
        // Forward slashes, single-quoted: a backslash in the value (a native
        // Windows path) is never bound by the dispatch seam (#1287), and an
        // unquoted one is a shell escape.
        let work = fx.work.to_str().unwrap().replace('\\', "/");
        for command in [
            format!(
                "W='{work}'; git -C \"$W\" commit -q --allow-empty -m x && git -C \"$W\" push origin main"
            ),
            format!("W='{work}'; git -C $W push origin main"),
            "cd \"$(cat /tmp/dir)\" && git merge x && git verify-commit HEAD".to_string(),
            "git -C \"$VAR\" write-tree".to_string(),
            "git -C $VAR verify-commit HEAD".to_string(),
        ] {
            // The dispatch seam binds a literal-assigned variable before any
            // guard runs (`decide_check`, cameronsjo/cadence-hooks#1287).
            let seen = cadence_hooks_core::dir_variables::resolve_literal_dir_variables(&command);
            let r = fx.run(&seen);
            assert_eq!(r.outcome, Outcome::Allow, "{command}: {:?}", r.message);
        }
    }

    /// The generic "narrow the push" advice, which fits none of the causes
    /// the tests below pin.
    const NARROW: &str = "Narrow the push";

    fn assert_not_narrow(r: &CheckResult) {
        let msg = r.message.as_deref().unwrap_or("");
        assert!(!msg.contains(NARROW), "generic advice in {msg}");
    }

    #[test]
    fn a_clone_with_an_empty_config_environment_is_not_a_push() {
        // cameronsjo/cadence-hooks#1378: the credential-stripping clone form
        // sets no config, publishes nothing and is allowed.
        let fx = Fx::new("emptycfg");
        for command in [
            "GIT_CONFIG_PARAMETERS= GIT_CONFIG_COUNT=0 git clone -q https://github.com/o/r.git /tmp/d",
            "env -u GIT_DIR -u GIT_COMMON_DIR GIT_TERMINAL_PROMPT=0 GIT_CONFIG_GLOBAL=/dev/null \
             GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_COUNT=0 GIT_CONFIG_PARAMETERS= GIT_ASKPASS= git \
             -c credential.helper= -c core.askpass= clone --depth 1 -q \
             https://github.com/o/r.git /tmp/d",
        ] {
            assert_allows(&fx.run(command));
        }
        // A value that can set a key still refuses, and so does a push under
        // the empty form: the `GIT_CONFIG` family redirects a push.
        for command in [
            "GIT_CONFIG_PARAMETERS=\"'core.sshcommand'='x'\" git clone u /tmp/d",
            "GIT_CONFIG_COUNT=1 git clone u /tmp/d",
            // One channel emptied leaves the other to an earlier export.
            "GIT_CONFIG_PARAMETERS= git clone u /tmp/d",
            "GIT_CONFIG_PARAMETERS= GIT_CONFIG_COUNT=0 git push origin main",
        ] {
            assert_warns(&fx.run(command), &["could not resolve"]);
        }
    }

    #[test]
    fn a_commit_made_in_the_same_call_as_the_push_names_the_split() {
        // cameronsjo/cadence-hooks#1381: the guard reads the repository
        // before the command runs, so a commit or branch the command itself
        // makes is not there yet. The push still blocks; the advice says to
        // split the call, not to narrow the push.
        let fx = Fx::new("samecall");
        fx.git(&["switch", "-q", "--orphan", "orph"]);
        let r = fx.run(
            "echo x > f; git add f; git commit -q -m first; git push origin HEAD:refs/heads/main2",
        );
        assert_warns(&r, &["`git commit`", "has not run", "next call"]);
        assert_not_narrow(&r);
        // No commit in the command: the branch is unborn, and the message
        // says so.
        let r = fx.run("git push origin HEAD:refs/heads/main2");
        assert_warns(&r, &["has no commit yet", "commit first"]);
        assert_not_narrow(&r);
        // A branch the same call creates.
        fx.git(&["switch", "-q", "main"]);
        let r = fx.run("git switch -q -c fresh && git push origin fresh");
        assert_warns(&r, &["`git switch`", "has not run", "next call"]);
        // A read-only form names no writer, so a typo is not blamed on it.
        let r = fx.run("git branch --show-current && git push origin nosuch");
        assert_warns(&r, &["nosuch"]);
        assert!(
            !r.message.as_deref().unwrap_or("").contains("next call"),
            "{:?}",
            r.message
        );
        // Split into two calls, the commit is scanned like any other.
        // The orphan branch has no ref until its first commit.
        fx.git(&["switch", "-q", "--orphan", "orph"]);
        fx.commit("f", "fine\n", "first");
        assert_allows(&fx.run("git push origin HEAD:refs/heads/main2"));
        fx.commit("cfg.txt", &format!("key={}\n", aws_key()), "add cfg");
        assert_blocks(
            &fx.run("git push origin HEAD:refs/heads/main3"),
            &["cfg.txt", "AWS access key id"],
        );
    }

    #[test]
    fn a_tag_made_in_the_same_call_as_the_push_names_the_split() {
        // cameronsjo/cadence-hooks#1511: a signed or annotated tag is the
        // common release form, and its options come before the name.
        let fx = Fx::new("samecalltag");
        fx.commit("f", "fine\n", "first");
        for tag in [
            "git tag v9 HEAD",
            "git tag -s v9 HEAD",
            "git tag -m x v9 HEAD",
            "git tag -a v9 -m x HEAD",
            "git tag -sm x v9",
            "git tag -mx v9",
            "git tag --message x v9",
            "git tag --message=x v9",
            "git tag -u KEY v9",
            "git tag -f -F notes.txt v9",
            "git tag --cleanup verbatim -a v9",
            "git tag -a -- v9",
        ] {
            let r = fx.run(&format!(
                "{tag} && git push --no-follow-tags origin refs/tags/v9"
            ));
            assert_warns(&r, &["`git tag`", "has not run", "next call"]);
            assert_not_narrow(&r);
        }
        // The list, delete and verify forms make no tag, so a typo is not
        // blamed on them.
        for tag in [
            "git tag",
            "git tag -l 'v*'",
            "git tag --list",
            "git tag -n5",
            "git tag -d v1",
            "git tag -v v1",
            "git tag --contains HEAD",
            "git tag --points-at HEAD",
            "git tag --sort=-v:refname",
            "git tag -m x",
            "git tag --message x",
            "git tag -a --",
        ] {
            let r = fx.run(&format!(
                "{tag} && git push --no-follow-tags origin refs/tags/v9"
            ));
            assert_warns(&r, &["refs/tags/v9"]);
            assert!(
                !r.message.as_deref().unwrap_or("").contains("next call"),
                "{tag}: {:?}",
                r.message
            );
        }
    }

    #[test]
    fn a_push_in_a_variable_directory_names_the_literal_path_fix() {
        // cameronsjo/cadence-hooks#1384: a `-C "$VAR"` the guard cannot
        // follow is named, with the literal-path fix, even when another
        // doubt sets the generic refusal too.
        let fx = Fx::new("vardirmsg");
        for command in [
            r#"git -C "$VAR" push --no-follow-tags -u origin main"#,
            r#"GIT_CONFIG_PARAMETERS= git -C "$VAR" push origin main"#,
            r#"cd "$VAR" && GIT_DIR=.git git push origin main"#,
        ] {
            let r = fx.run(command);
            assert_warns(&r, &["`$VAR`", "literal path"]);
            assert_not_narrow(&r);
        }
    }

    #[test]
    fn a_literal_sha_source_is_scanned_and_a_variable_one_names_the_literal() {
        // cameronsjo/cadence-hooks#1386: the pinned form the git-workflow
        // rules recommend is a literal 40-hex source, which is scanned like a
        // branch. A `$SHA` source cannot be read before the command runs and
        // warns, with the literal SHA as the fix.
        let fx = Fx::new("pinsha");
        fx.commit("src/a.txt", "fine\n", "add a");
        let sha = git_out(&fx.work, &["rev-parse", "HEAD"]);
        assert_allows(&fx.run(&format!(
            "git push --no-follow-tags origin {sha}:refs/heads/feat"
        )));
        fx.commit("src/cfg.txt", &format!("key={}\n", aws_key()), "add cfg");
        let sha = git_out(&fx.work, &["rev-parse", "HEAD"]);
        assert_blocks(
            &fx.run(&format!("git push origin {sha}:refs/heads/feat")),
            &["src/cfg.txt", "AWS access key id"],
        );
        let r = fx.run(
            r#"SHA=$(git rev-parse HEAD) && git push --no-follow-tags origin "$SHA:refs/heads/feat""#,
        );
        assert_warns(&r, &["`$SHA`", "literal", "git rev-parse HEAD"]);
        assert_not_narrow(&r);
    }
}
