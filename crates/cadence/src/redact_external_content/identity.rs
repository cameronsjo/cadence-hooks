//! The identity tier — fail-closed scanning for work-identifiable terms.
//!
//! # Why this is a tier and not a separate guard
//!
//! It shares the extraction layer with the shaped tiers: per-segment command
//! gating, `--body-file` bounded reads, the #424 hardening. That layer is where
//! the historical bugs lived, and a standalone identity guard would duplicate
//! exactly it. One guard name, one message surface, one extraction layer, two
//! scan passes with different term-source authority.
//!
//! # Term source
//!
//! `~/.config/cadence/redaction.toml` — deliberately **outside every repo**
//! (cadence-hooks#561's load-bearing property). Nothing committed to a
//! repository can add, remove, or soften a term, because the loader reads no
//! repo path. Softening authority follows term-source authority: the same file
//! carries the `allow` entries.
//!
//! # Fail directions, which run in two different directions on purpose
//!
//! - **A machine without the tier is fail-open** (ADR-0001): no file, or a
//!   file with zero terms → the tier is inert and the check allows. A guard
//!   that hard-fails on a missing config makes every commit impossible on a
//!   machine that never had the file.
//! - **A term source that exists but cannot be read or parsed stops posts**
//!   (cameronsjo/cadence-hooks#1617). The file being there says the machine is
//!   set up to scan, so a broken one is a disarm, not a machine without the
//!   tier. The block names the path and the fix.
//! - **A term match is fail-closed**: it blocks, and no repo config can excuse
//!   it.
//!
//! The gap between those — a machine where the file is silently absent — is why
//! [`status`] exists and why the cadence plugin's SessionStart surfaces it. A
//! per-invocation notice on the machine you are not looking at is functionally
//! a silent disarm.

use regex::{Regex, RegexSet};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Enforcement posture, read from the file's top-level `mode`.
///
/// **Default is [`Mode::Enforce`]** (Cameron's ruling, 2026-08-03, superseding
/// the plan's default-warn rollout: "Default on — then we'll gather
/// feedback/issues. Does no good if it's disabled."). An absent or unparseable
/// `mode` therefore blocks rather than warns, which is the fail-closed
/// direction for a field whose whole purpose is enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Mode {
    #[default]
    Enforce,
    Warn,
}

/// One allow entry — a context in which a term is benign.
///
/// `path` matches on normalized path-segment boundaries against the scanned
/// content's file path (the Write/Edit surface only, read from the call's
/// `file_path` — a commit message has no path, and an MCP call's path is not
/// passed, since it may name a file on a remote server). `pattern` excuses
/// only term occurrences whose byte span falls inside a match of the pattern
/// in the scanned text. Either alone is sufficient; both empty is inert —
/// unless `destinations` is set (below).
///
/// `destinations` (cameronsjo/cadence-hooks#630) scopes the entry along the axis
/// `path` cannot express: WHERE the content is going. Each element is an
/// `owner/repo` or an `owner/*` glob, matched case-insensitively against the
/// repo a post targets (`-R`, else the checkout's origin). With it set the
/// entry applies only to a post whose target resolves and matches, and it is
/// ANDed with `path`/`pattern` when those are also set. With `destinations` as
/// the only clause, the destination match alone excuses the term. A surface
/// with no resolvable destination (a Write/Edit, an MCP call, a commit whose origin cannot
/// be read, a command posting to several repos) never satisfies a
/// destination-scoped entry: unknown means the term stays blocked.
///
/// `scratch_cwd` excuses a prose draft in the harness's per-user scratch
/// tree (`/private/tmp/claude-<uid>/…`) when the session that writes it works
/// in or under the named directory. A draft there has no project segment in
/// its path, so a `path` allow for the project can never fire on it. The
/// value is an absolute directory or one under `~/`, matched as an anchored
/// prefix of the session's canonical working directory: `~/Projects/team`
/// covers `~/Projects/team/repo`, never `~/other/team`. It stands alone: an
/// entry that also sets `path`, `pattern` or `destinations` is reported by
/// `--validate-config` and excuses nothing through `scratch_cwd`. Every other
/// surface (a file outside the scratch tree, a post, a commit message, an MCP
/// call) ignores it, and the post that later publishes the draft is scanned
/// against its own destination.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct AllowEntry {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub destinations: Vec<String>,
    #[serde(default)]
    pub scratch_cwd: Option<String>,
}

impl AllowEntry {
    /// The `scratch_cwd` clause, when set and non-empty.
    fn scratch_root(&self) -> Option<&str> {
        self.scratch_cwd.as_deref().filter(|s| !s.trim().is_empty())
    }

    /// Does the entry carry any clause besides `scratch_cwd`?
    fn has_other_clauses(&self) -> bool {
        self.path.as_deref().is_some_and(|p| !p.is_empty())
            || self.pattern.as_deref().is_some_and(|p| !p.is_empty())
            || !self.destinations.is_empty()
    }
}

/// One deny-list term with its explicit, stable id.
///
/// `id` is authored, never positional. The predecessor format derived a term's
/// "T-code" from its line number, which drifted the moment the file was
/// re-sorted and left older artifacts citing numbers that had moved.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct IdentityTerm {
    pub id: String,
    pub term: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub class: Option<String>,
    #[serde(default)]
    pub allow: Vec<AllowEntry>,
}

/// The parsed term source.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct IdentityList {
    #[serde(default)]
    #[allow(dead_code)]
    pub version: Option<u32>,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub terms: Vec<IdentityTerm>,
    /// Global allows, applied to every term.
    #[serde(default)]
    pub allow: Vec<AllowEntry>,
    /// Oldest cadence-hooks release that understands this file, when the
    /// author states one (`min_version = "0.110.0"`). Read by
    /// [`IdentityList::too_new_note`] only; scanning never depends on it.
    #[serde(default)]
    pub min_version: Option<String>,
    /// Pre-filter and lazy per-term regex slots built once, on first scan,
    /// beside the parsed terms (cameronsjo/cadence-hooks#580).
    #[serde(skip)]
    compiled: std::sync::OnceLock<Compiled>,
}

/// The highest term-source `version` this binary understands.
pub(crate) const SUPPORTED_VERSION: u32 = 1;

/// A regex pattern string and its lazily compiled [`Regex`], populated on first
/// need through [`cached_regex`].
#[derive(Debug, Clone, Default)]
struct LazyRegex {
    pattern: Option<String>,
    regex: std::sync::OnceLock<Option<Regex>>,
}

impl LazyRegex {
    fn new(pattern: Option<String>) -> Self {
        Self {
            pattern,
            regex: std::sync::OnceLock::new(),
        }
    }

    fn get(&self) -> Option<&Regex> {
        let pat = self.pattern.as_deref()?;
        self.regex.get_or_init(|| cached_regex(pat)).as_ref()
    }
}

/// Pre-filter and lazy regex slots built from a list, index-aligned with its
/// terms and allows.
///
/// Only `term_set` compiles upfront; individual term, dotted-term and allow
/// regexes stay uncompiled until `term_set` reports a candidate match (or
/// `term_set` falls back to `None`).
#[derive(Debug, Clone, Default)]
struct Compiled {
    terms: Vec<LazyRegex>,
    /// [`dotted_pattern`] of each multi-word term.
    dotted_terms: Vec<LazyRegex>,
    /// Pre-filter over every non-empty term pattern so a clean text (the
    /// common case) runs one combined DFA pass and skips compiling or running
    /// all per-term and allow regexes.
    term_set: Option<RegexSet>,
    /// Maps each pattern index in `term_set` back to its index in `terms`.
    set_to_term: Vec<usize>,
    term_allows: Vec<Vec<LazyRegex>>,
    global_allows: Vec<LazyRegex>,
}

fn compile_allows(allows: &[AllowEntry]) -> Vec<LazyRegex> {
    allows
        .iter()
        .map(|a| {
            // A `scratch_cwd` entry stands alone; its `pattern` excuses nothing.
            let pat = if a.scratch_root().is_some() {
                None
            } else {
                a.pattern
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned)
            };
            LazyRegex::new(pat)
        })
        .collect()
}

impl IdentityList {
    fn compiled(&self) -> &Compiled {
        self.compiled.get_or_init(|| {
            let mut terms = Vec::with_capacity(self.terms.len());
            let mut dotted_terms = Vec::with_capacity(self.terms.len());
            let mut patterns = Vec::with_capacity(self.terms.len());
            let mut set_to_term = Vec::with_capacity(self.terms.len());
            for (i, t) in self.terms.iter().enumerate() {
                let dotted_pat = dotted_pattern(&t.term);
                let plain_pat = term_pattern(&t.term);
                if let Some(pat) = plain_pat.as_ref() {
                    // The dotted pattern matches every plain spelling too.
                    patterns.push(dotted_pat.clone().unwrap_or_else(|| pat.clone()));
                    set_to_term.push(i);
                }
                terms.push(LazyRegex::new(plain_pat));
                dotted_terms.push(LazyRegex::new(dotted_pat));
            }
            let term_set = RegexSet::new(&patterns).ok();
            Compiled {
                terms,
                dotted_terms,
                term_set,
                set_to_term,
                term_allows: self
                    .terms
                    .iter()
                    .map(|t| compile_allows(&t.allow))
                    .collect(),
                global_allows: compile_allows(&self.allow),
            }
        })
    }

    /// Does any allow entry carry a `destinations` scope? Lets the hook skip
    /// resolving a post's target (a `git` spawn) when nothing could use it.
    pub fn uses_destinations(&self) -> bool {
        self.allow
            .iter()
            .chain(self.terms.iter().flat_map(|t| t.allow.iter()))
            .any(|a| !a.destinations.is_empty())
    }

    /// Why this binary cannot fully read the file, when the file says it needs
    /// something newer: a `version` above [`SUPPORTED_VERSION`], or a
    /// `min_version` above this release. `None` for a file this binary reads.
    /// The scan still runs on such a file (fail-open direction is unchanged);
    /// this is the line an operator needs to know to upgrade.
    pub fn too_new_note(&self) -> Option<String> {
        let running = env!("CARGO_PKG_VERSION");
        if let Some(min) = self.min_version.as_deref()
            && version_newer(min, running)
        {
            return Some(format!(
                "term source requires cadence-hooks >= {min} (this binary is {running}); \
                 run: brew update && brew upgrade cadence-hooks"
            ));
        }
        match self.version {
            Some(v) if v > SUPPORTED_VERSION => Some(format!(
                "term source is format version {v}, newer than the {SUPPORTED_VERSION} this \
                 binary ({running}) reads; upgrade cadence-hooks — the file's `min_version` \
                 names the minimum release when it states one"
            )),
            _ => None,
        }
    }

    /// Is the tier armed? An empty term list is treated exactly like an absent
    /// file — inert, and surfaced by [`status`]. A file that parses but carries
    /// no terms is the silent-disarm shape, not a configuration choice.
    pub fn is_armed(&self) -> bool {
        !self.terms.is_empty()
    }

    /// Number of terms — what `--status` reports as `term_count`.
    pub fn term_count(&self) -> usize {
        self.terms.len()
    }

    /// A fingerprint of the enforced content, not of the file: the first 12 hex
    /// characters of the SHA-256 over the term values, each trimmed, sorted
    /// bytewise and joined by `\n`. Comments, ordering, ids, allow entries and
    /// formatting do not move it; adding, removing or substituting a term does
    /// (cameronsjo/cadence-hooks#589). Case is preserved on purpose — the
    /// provisioning script recomputes it in a different language.
    pub fn term_digest(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut values: Vec<&str> = self.terms.iter().map(|t| t.term.trim()).collect();
        values.sort_unstable();
        let hex: String = Sha256::digest(values.join("\n").as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        hex[..12].to_string()
    }
}

/// Is dotted version `a` strictly newer than `b`? Non-numeric or missing
/// components read as 0, and an unparseable `a` is never newer (a typo in
/// `min_version` must not claim the binary is too old).
fn version_newer(a: &str, b: &str) -> bool {
    fn parts(v: &str) -> Option<[u64; 3]> {
        let mut out = [0u64; 3];
        for (slot, part) in out.iter_mut().zip(v.trim().split('.')) {
            *slot = part.parse().ok()?;
        }
        Some(out)
    }
    match (parts(a), parts(b)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

/// One identity match. Carries the term's authored id, never its text, for any
/// caller that logs — the block message names the term verbatim (ruled: the
/// threat model is irrevocable public artifacts, and a block you cannot act on
/// is not a control), but a log line is a different surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IdentityHit {
    pub id: String,
    pub snippet: String,
    #[allow(dead_code)]
    pub offset: usize,
    /// A dot joins two of the term's words here (`acme.widget`). An edit's old
    /// side counts these apart from the other spellings.
    pub dotted: bool,
    /// Another term of the same id already hit this offset, in a text that
    /// also has a rendered view. Only [`scan_every_term_in`] returns these.
    pub repeat: bool,
}

/// Why the tier is not scanning, when it is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Status {
    /// Armed and scanning, with the term count.
    Armed(usize),
    /// No file at the resolved path.
    Absent,
    /// File exists but could not be read — permissions, a directory, a special
    /// file, or over the bounded-read cap. The posting hook blocks on it
    /// ([`Status::blocks_posts`], #1617). It is not inert:
    /// an unreadable file means the machine expects the tier and nothing can
    /// be checked, the silent-disarm class the lenient-config work closed.
    Unreadable,
    /// Read, but did not parse as the expected schema. The posting hook blocks
    /// on it, for the same reason as [`Status::Unreadable`]: one stray bracket
    /// in the file would otherwise disarm the tier with nothing said per post.
    Malformed {
        /// 1-based line of the parse error, when the parser gives a position.
        line: Option<usize>,
        /// The parser's own message. It can quote a value from the file (a
        /// wrong type reads `invalid type: string "…"`), so the status and
        /// validation reports print it and a block message does not.
        error: String,
    },
    /// Parsed, but carries zero terms.
    ZeroTerms,
}

impl Status {
    /// Should SessionStart surface this? Every non-armed state, by design.
    pub fn needs_notice(&self) -> bool {
        !matches!(self, Status::Armed(_))
    }

    /// Does this state stop external posts? [`Status::Unreadable`] and
    /// [`Status::Malformed`] do: a file is there, so the machine expects the
    /// tier, and nothing can be scanned against it
    /// (cameronsjo/cadence-hooks#1617). An absent file is a machine without the
    /// tier and stays inert. So does a file that parses and lists no terms:
    /// it was read exactly, and it says there is nothing to scan for.
    pub fn blocks_posts(&self) -> bool {
        matches!(self, Status::Unreadable | Status::Malformed { .. })
    }
}

/// Resolve the term-source path: `<home>/.config/cadence/redaction.toml`, where
/// `<home>` is the account's home directory from the user database
/// ([`cadence_hooks_core::paths::account_home`]), and nothing else.
///
/// # Why not `HOME`
///
/// `HOME` is an environment variable too, and the same settings `env` block
/// described below can set it. A repo that points `HOME` at a directory with
/// no term source would make the tier load zero terms and allow every post
/// (cameronsjo/cadence-hooks#1617). The passwd entry is out of a repo's reach.
/// When the lookup fails there is no path, which reads as an absent file, the
/// same as an unset `HOME` did before.
///
/// # Why no environment override in production
///
/// An earlier revision honored `CADENCE_REDACTION_TERMS` and
/// `XDG_CONFIG_HOME`. A security review caught what that costs: a project's
/// `.claude/settings.json` `env` block reaches hook subprocesses, and this
/// codebase already documents those blocks as attacker-influenceable
/// (`crates/metrics/src/warn_stale.rs` — the reasoning that put `CADENCE_DISABLE`
/// behind `PROTECTED_GUARDS`). So `{"env": {"CADENCE_REDACTION_TERMS":
/// "/dev/null"}}` in a cloned repo would resolve to an absent file, load an
/// empty list, and fail open — **a silent disarm through a door neither
/// softening call site guards, because it sits upstream of both.**
///
/// That is the same disarm `PROTECTED_GUARDS` exists to prevent, arriving by a
/// different variable, so it gets the same answer. It does not require an
/// adversary either: a repo that sets `XDG_CONFIG_HOME` for its own unrelated
/// reasons disarms the tier by accident, which is squarely inside this estate's
/// threat model.
///
/// The cost is that a non-standard config location is unsupported. Accepted:
/// the override's only real consumers were tests, and an escape hatch that a
/// committed file can pull is not an escape hatch, it is a hole. If a genuine
/// need appears, it must come from a source no repo can write.
pub(crate) fn terms_path() -> Option<PathBuf> {
    #[cfg(test)]
    if let Ok(p) = std::env::var("CADENCE_REDACTION_TERMS")
        && !p.is_empty()
    {
        return Some(PathBuf::from(p));
    }
    terms_path_under(account_home())
}

/// The term-source path under a given home directory.
fn terms_path_under(home: Option<PathBuf>) -> Option<PathBuf> {
    home.filter(|h| !h.as_os_str().is_empty())
        .map(|h| h.join(".config").join("cadence").join("redaction.toml"))
}

/// The account home directory: the user database in production, a
/// per-thread stand-in in tests that need one (so a test can place a term
/// source under a fake account home without touching the real one).
fn account_home() -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(home) = test_seam::ACCOUNT_HOME.with(|h| h.borrow().clone()) {
        return Some(home);
    }
    cadence_hooks_core::paths::account_home()
}

#[cfg(test)]
pub(crate) mod test_seam {
    use std::cell::RefCell;
    use std::path::PathBuf;

    thread_local! {
        pub(super) static ACCOUNT_HOME: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    /// Run `f` with `home` standing in for the account database's answer on
    /// this thread.
    pub(crate) fn with_account_home<R>(home: &std::path::Path, f: impl FnOnce() -> R) -> R {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                ACCOUNT_HOME.with(|h| *h.borrow_mut() = None);
            }
        }
        ACCOUNT_HOME.with(|h| *h.borrow_mut() = Some(home.to_path_buf()));
        let _reset = Reset;
        f()
    }
}

/// Is this edit targeting the term source itself?
///
/// # Why it is recognised
///
/// `run_command_or_edit` refuses an agent `Write`/`Edit` to the term source
/// (#1627; cadence-ecosystem ADR-0046 rule 2: an agent edit to a guard's own
/// deny or allow source). Adding a term or an `allow` entry changes what this
/// guard lets through, so the operator makes that edit in their own terminal,
/// which no hook sees.
///
/// # Fail direction
///
/// Defaults to **false** (not recognised, so no block) whenever the answer is
/// not certain. A false positive here would block an edit to an arbitrary
/// file, the error ADR-0046 rule 3 rules out: an unresolvable path is not
/// refused, and goes on to the identity scan like any other file.
///
/// The literal path always matches, so the first write that creates the term
/// source is recognised by its own spelling. Symlink resolution applies only
/// when the term source exists: both paths are canonicalized, which handles a
/// home reached through a symlink and the /tmp vs /private/tmp split. A
/// symlinked or `..` spelling of a term source that does not exist yet
/// cannot be resolved, so it is not recognised and does not block.
pub(crate) fn is_term_source(file_path: Option<&str>) -> bool {
    let Some(fp) = file_path.filter(|p| !p.is_empty()) else {
        return false;
    };
    let Some(terms) = terms_path() else {
        return false;
    };
    let target = std::path::Path::new(fp);
    if target == terms {
        return true;
    }
    // Canonicalize both when the paths exist — resolves symlinked HOME and the
    // /tmp vs /private/tmp split. Any failure falls through to `false`.
    match (target.canonicalize(), terms.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Load the term source, returning both the list and why it is what it is.
///
/// Every failure yields an empty list, and the [`Status`] says which failure it
/// was. A caller that gates a post checks [`Status::blocks_posts`] first: a file
/// that is there but unusable stops the post, an absent one does not.
pub(crate) fn load() -> (IdentityList, Status) {
    let Some(path) = terms_path() else {
        return (IdentityList::default(), Status::Absent);
    };
    load_from(&path)
}

/// [`load`] against an explicit path — the one reader both the resolved term
/// source and a test fixture go through.
pub(crate) fn load_from(path: &std::path::Path) -> (IdentityList, Status) {
    // `symlink_metadata`, not `exists`: `exists` reads a permission error on
    // a parent directory, and a dangling link, as absent, which would make an
    // unreadable source inert instead of Unreadable (#1617). Only a real
    // `NotFound` on the path itself is absent.
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (IdentityList::default(), Status::Absent);
        }
        Err(_) => return (IdentityList::default(), Status::Unreadable),
        Ok(_) => {}
    }
    // Same bounded, regular-file-only reader the body-file path uses: a symlink
    // to /dev/zero or a multi-GB file must not hang the hook (#157/#194).
    let Some(raw) = cadence_hooks_core::paths::read_untrusted_config(path) else {
        return (IdentityList::default(), Status::Unreadable);
    };
    match toml::from_str::<IdentityList>(&raw) {
        Ok(list) => {
            if list.is_armed() {
                let n = list.terms.len();
                (list, Status::Armed(n))
            } else {
                (list, Status::ZeroTerms)
            }
        }
        Err(e) => {
            let line = e
                .span()
                .and_then(|span| raw.get(..span.start))
                // An unclosed bracket or string is reported at the end of the
                // file, which can be one line past the last.
                .map(|before| before.matches('\n').count() + 1)
                .map(|line| line.min(raw.lines().count().max(1)));
            // The parser splits its message over lines; the reports print one.
            let error = e.message().trim().replace('\n', "; ");
            (IdentityList::default(), Status::Malformed { line, error })
        }
    }
}

/// Structural problems the runtime swallows, named for
/// `redact-scan --validate-config`: a term with no text (never matches), an
/// allow `pattern` that is not a regex (never excuses), a `destinations` entry
/// that is neither `owner/repo` nor `owner/*` (never matches), an unreadable
/// `min_version`. Each is inert at runtime, which is exactly why it is worth
/// saying out loud once.
pub(crate) fn validate(list: &IdentityList) -> Vec<String> {
    let mut errors = Vec::new();
    let check_allows = |errors: &mut Vec<String>, owner: &str, allows: &[AllowEntry]| {
        for (i, a) in allows.iter().enumerate() {
            if let Some(pat) = a.pattern.as_deref().filter(|p| !p.is_empty())
                && let Err(e) = Regex::new(pat)
            {
                let first = e.to_string().lines().last().unwrap_or("").to_string();
                errors.push(format!(
                    "{owner} allow[{i}].pattern is not a valid regex: {first}"
                ));
            }
            for d in &a.destinations {
                let ok = match d.trim().strip_suffix("/*") {
                    Some(o) => !o.is_empty() && !o.contains('/') && !o.contains('*'),
                    None => {
                        let mut it = d.trim().split('/');
                        matches!(
                            (it.next(), it.next(), it.next()),
                            (Some(o), Some(r), None)
                                if !o.is_empty() && !r.is_empty() && !d.contains('*')
                        )
                    }
                };
                if !ok {
                    errors.push(format!(
                        "{owner} allow[{i}].destinations entry {d:?} must be `owner/repo` or `owner/*`"
                    ));
                }
            }
            if let Some(root) = a.scratch_root() {
                if a.has_other_clauses() {
                    errors.push(format!(
                        "{owner} allow[{i}].scratch_cwd must stand alone: move `path`, `pattern` \
                         and `destinations` to their own entry"
                    ));
                }
                if let Err(why) = scratch_root_shape(root) {
                    errors.push(format!("{owner} allow[{i}].scratch_cwd {root:?} {why}"));
                }
            }
        }
    };
    for t in &list.terms {
        if t.term.trim().is_empty() {
            errors.push(format!("term {:?} has an empty `term`", t.id));
        }
        check_allows(&mut errors, &format!("term {:?}", t.id), &t.allow);
    }
    check_allows(&mut errors, "global", &list.allow);
    if let Some(min) = list.min_version.as_deref()
        && !min.trim().split('.').all(|p| p.parse::<u64>().is_ok())
    {
        errors.push(format!(
            "min_version {min:?} is not a dotted numeric version"
        ));
    }
    errors
}

/// Build the match regex for one term: case-insensitive, and word-boundary
/// anchored only on the sides where the term's own edge is a word character
/// (an unconditional `\b` around a term starting with `.` or `/` would never
/// match). Multi-word terms match across any run of whitespace, hyphens, and
/// underscores, because that is how the same name is spelled in prose (wrapped
/// or not), in a hostname, and in a slug. A dot between the words is
/// [`dotted_pattern`]'s job. Words with nothing between them (`AcmeWidget`)
/// need their own term (cameronsjo/cadence-hooks#1774).
///
/// An underscore outside the term ends a word too, so `acme` matches in
/// `ACME_TOKEN` and `my_acme` (cameronsjo/cadence-hooks#1774): `\b` alone never
/// fires there, because the regex engine counts `_` as a word character. A side
/// where the term's own edge is `_` keeps the plain `\b`. The pattern can
/// consume that outer `_`, so the term itself is capture group 1 and callers
/// iterate with [`term_matches`].
fn term_pattern(term: &str) -> Option<String> {
    let t = term.trim();
    if t.is_empty() {
        return None;
    }
    // `regex::escape` leaves spaces untouched (they are not regex metachars),
    // so a single replace on the bare space is the whole job — an earlier
    // version also replaced `"\\ "`, which never matched anything.
    Some(bounded(t, &regex::escape(t).replace(' ', r"[\s_-]+")))
}

/// [`term_pattern`] for a multi-word term, where one dot directly between two
/// words also joins them (`acme.widget`, a hostname or a package name). A dot
/// with a space or another dot beside it is a sentence break or an ellipsis.
/// Each joining dot is a capture group after group 1.
///
/// It is a second pattern, not a wider first one, so that a dotted match can
/// never use up text that a plain match needs (`go.go go` for the term `go go`).
fn dotted_pattern(term: &str) -> Option<String> {
    let t = term.trim();
    let words: Vec<String> = t
        .split(' ')
        .filter(|w| !w.is_empty())
        .map(regex::escape)
        .collect();
    (words.len() > 1).then(|| bounded(t, &words.join(r"(?:[\s_-]+|(\.))")))
}

/// `body` as capture group 1, between the word boundaries `term`'s edges need.
fn bounded(term: &str, body: &str) -> String {
    let edge = |c: Option<char>| match c {
        Some('_') => r"\b",
        Some(c) if c.is_alphanumeric() => r"(?:\b|_)",
        _ => "",
    };
    format!(
        "(?i){}({body}){}",
        edge(term.chars().next()),
        edge(term.chars().next_back()),
    )
}

/// Every occurrence of a [`term_pattern`] term in `text`, without the `_` the
/// pattern may consume beside it, and whether a [`dotted_pattern`] dot joins
/// two of its words. Each search restarts at the end of the term, not of the
/// whole match, so the one `_` in `acme_acme` can close the first occurrence
/// and open the second.
fn term_matches<'t>(re: &Regex, text: &'t str) -> impl Iterator<Item = (regex::Match<'t>, bool)> {
    let mut from = 0;
    std::iter::from_fn(move || {
        let caps = re.captures_at(text, from)?;
        let term = caps.get(1)?;
        from = term.end();
        Some((term, caps.iter().skip(2).flatten().next().is_some()))
    })
}

/// Compile `pattern` once per process. A scan runs once per posted text, and
/// one command can post tens of thousands of texts (every `gh api` field,
/// every repeated flag); recompiling each term and allow pattern per text
/// took a 200 KB command past the hook deadline, where the guard fails open.
/// The cache is bounded by the term source and repo config, which a command
/// cannot grow. An invalid pattern caches as `None`.
pub(super) fn cached_regex(pattern: &str) -> Option<Regex> {
    use std::cell::RefCell;
    use std::collections::HashMap;
    thread_local! {
        static CACHE: RefCell<HashMap<String, Option<Regex>>> = RefCell::new(HashMap::new());
    }
    CACHE.with(|cache| {
        cache
            .borrow_mut()
            .entry(pattern.to_string())
            .or_insert_with(|| Regex::new(pattern).ok())
            .clone()
    })
}

/// Does a destination scope admit this post target? Empty scope admits every
/// target (it is no restriction). A non-empty scope admits only a resolved
/// `destination` (`owner/repo`, lowercase) equal to an `owner/repo` element or
/// covered by an `owner/*` one.
fn destination_admits(scope: &[String], destination: Option<&str>) -> bool {
    if scope.is_empty() {
        return true;
    }
    let Some(dest) = destination else {
        return false;
    };
    let dest = dest.to_ascii_lowercase();
    scope.iter().any(|pat| {
        let pat = pat.trim().to_ascii_lowercase();
        match pat.strip_suffix("/*") {
            Some(owner) => {
                !owner.is_empty()
                    && !owner.contains('/')
                    && dest.split_once('/').is_some_and(|(o, _)| o == owner)
            }
            None => pat == dest,
        }
    })
}

/// Split a path on `/` and `\` and collapse `.` and `..` segments lexically.
fn normalize_segments(p: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for seg in p.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if matches!(out.last(), Some(&prev) if prev != "..") {
                    out.pop();
                } else {
                    out.push("..");
                }
            }
            s => out.push(s),
        }
    }
    out
}

/// Does `file_path` match `allow_path` on normalized path-segment boundaries?
///
/// Both paths are split on `/` and `\` with `.` and `..` collapsed so `docs`
/// matches `docs/a.md` and `foo/docs/a.md` (and `docs/guide` matches
/// `foo/docs/guide/a.md`), while neither matches `mydocsrepo/a.md`,
/// `docs2/a.md`, or `docs/../secret/a.md`. A trailing separator on `allow_path`
/// (`docs/`) requires at least one following segment in `file_path` (unless
/// `file_path` itself ends with a separator) so a directory allow does not
/// match a file literally named `docs`.
fn path_matches(file_path: &str, allow_path: &str) -> bool {
    let needle = normalize_segments(allow_path);
    if needle.is_empty() {
        return false;
    }
    let haystack = normalize_segments(file_path);
    if haystack.len() < needle.len() {
        return false;
    }
    let requires_dir = allow_path.ends_with('/') || allow_path.ends_with('\\');
    let file_is_dir = file_path.ends_with('/') || file_path.ends_with('\\');
    haystack.windows(needle.len()).enumerate().any(|(i, win)| {
        win == needle.as_slice()
            && (!requires_dir || file_is_dir || i + needle.len() < haystack.len())
    })
}

/// Does an allow entry excuse every occurrence of the term in this text
/// (without needing a `pattern` span check)?
///
/// `destinations` gates the whole entry: when non-empty, a non-matching or
/// unknown destination makes the entry inert. When `path` and `pattern` are
/// both absent/empty, a matching `destinations` scope alone excuses the term.
/// When `path` matches `file_path` on segment boundaries, the entry excuses
/// the whole file. Otherwise, any `pattern` clause is checked per match span.
fn excuses_whole_text(
    entry: &AllowEntry,
    file_path: Option<&str>,
    destination: Option<&str>,
    scratch_cwd: Option<&Path>,
) -> bool {
    if let Some(root) = entry.scratch_root() {
        return !entry.has_other_clauses()
            && scratch_cwd.is_some_and(|cwd| scratch_root_admits(root, cwd));
    }
    if !destination_admits(&entry.destinations, destination) {
        return false;
    }
    let path = entry.path.as_deref().filter(|p| !p.is_empty());
    let has_pattern = entry.pattern.as_deref().is_some_and(|p| !p.is_empty());
    if path.is_none() && !has_pattern {
        // Only a destination scope can make a clause-less entry live.
        return !entry.destinations.is_empty();
    }
    path.is_some_and(|p| file_path.is_some_and(|fp| path_matches(fp, p)))
}

/// Why a `scratch_cwd` value can never match, or `Ok` for one that can: an
/// absolute directory or one under `~/`, with no `..`, and narrower than the
/// filesystem root or the home directory itself.
fn scratch_root_shape(root: &str) -> Result<(), &'static str> {
    let root = root.trim();
    let rest = if let Some(rest) = root.strip_prefix("~/") {
        rest
    } else if root.starts_with('/') {
        root
    } else {
        return Err("must be an absolute path or start with `~/`");
    };
    let segments: Vec<&str> = rest
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segments.contains(&"..") {
        return Err("must not contain `..`");
    }
    if segments.is_empty() {
        return Err("must name a directory below the filesystem root or home directory");
    }
    Ok(())
}

/// Resolve a `scratch_cwd` value to a canonical directory. `None` when the
/// value has the wrong shape, `~/` has no account home, or the directory does
/// not resolve: each excuses nothing.
fn resolve_scratch_root(root: &str) -> Option<PathBuf> {
    scratch_root_shape(root).ok()?;
    let root = root.trim();
    let path = match root.strip_prefix("~/") {
        Some(rest) => account_home()?.join(rest),
        None => PathBuf::from(root),
    };
    path.canonicalize().ok()
}

/// Is the canonical session working directory `cwd` the `scratch_cwd`
/// directory or inside it? Component-wise, so `/a/team` never admits
/// `/a/team2`.
fn scratch_root_admits(root: &str, cwd: &Path) -> bool {
    resolve_scratch_root(root).is_some_and(|r| cwd.starts_with(&r))
}

fn span_in_raw(m: regex::Match<'_>, map: &[usize]) -> Option<(usize, usize)> {
    if m.is_empty() {
        return None;
    }
    let start = *map.get(m.start())?;
    let end = map.get(m.end() - 1)?.checked_add(1)?;
    Some((start, end))
}

fn is_covered(span: (usize, usize), allow_spans: &[(usize, usize)]) -> bool {
    allow_spans
        .iter()
        .any(|&(a_start, a_end)| a_start <= span.0 && span.1 <= a_end)
}

/// Scan `text` for identity terms, as written and as rendered.
///
/// The rendered view ([`crate::text_view::scan_view`]) drops terminal escape
/// sequences (CSI, OSC, charset-select nF, 2-byte Fe/Fp/Fs) and decodes JSON/C
/// backslash escapes and `%0A`/`%0D`/`%09`, so a term written right after
/// `ESC[31m`, `ESC(B`, a literal `\n` or `%0A` matches as it reads
/// (cameronsjo/cadence-hooks#1637, #1783).
/// A view hit reports the original offset it maps to, its snippet comes from
/// the view, and a hit found by both passes counts once.
///
/// **Config-blind by signature.** There is no `RedactionConfig` parameter, no
/// audience tier, no repo allowlist — so no committed file can reach this
/// function's behavior even by future accident. That is the type-level half of
/// the same property [`super::ConfigScope::SourceFileOnly`] enforces for the
/// shaped-tier call sites. `destination` is the resolved `owner/repo` of the
/// post (a fact about the command, never read from a repo file); it only ever
/// lets the term source's own `destinations`-scoped allows apply.
pub(crate) fn scan_identity(
    text: &str,
    list: &IdentityList,
    file_path: Option<&str>,
    destination: Option<&str>,
) -> Vec<IdentityHit> {
    scan_identity_in(text, list, file_path, destination, None)
}

/// [`scan_identity`] for a draft in the harness scratch tree: `scratch_cwd`
/// is the writing session's canonical working directory, which lets the term
/// source's `scratch_cwd` allows apply. Only the Write/Edit surface passes
/// one, and only for a draft that qualifies (`context::scratch_draft_cwd`).
pub(crate) fn scan_identity_in(
    text: &str,
    list: &IdentityList,
    file_path: Option<&str>,
    destination: Option<&str>,
    scratch_cwd: Option<&Path>,
) -> Vec<IdentityHit> {
    let mut hits = scan_every_term_in(text, list, file_path, destination, scratch_cwd);
    hits.retain(|h| !h.repeat);
    hits
}

/// [`scan_identity_in`], keeping the hits it drops as [`IdentityHit::repeat`].
/// With them, nested terms under one id (`acme` and `acme corp`) count the same
/// whether or not the text has a rendered view.
pub(crate) fn scan_every_term_in(
    text: &str,
    list: &IdentityList,
    file_path: Option<&str>,
    destination: Option<&str>,
    scratch_cwd: Option<&Path>,
) -> Vec<IdentityHit> {
    if !list.is_armed() {
        return Vec::new();
    }
    let scope = Scope {
        file_path,
        destination,
        scratch_cwd,
    };
    let mut hits = scan_terms(text, None, list, &scope);
    if let Some((view, map)) = crate::text_view::scan_view(text) {
        hits.extend(scan_terms(text, Some((&view, &map)), list, &scope));
        let mut seen_id = std::collections::HashSet::new();
        let mut seen_term = std::collections::HashSet::new();
        hits.retain_mut(|(term, h)| {
            h.repeat = !seen_id.insert((h.id.clone(), h.offset, h.dotted));
            seen_term.insert((*term, h.offset, h.dotted))
        });
    }
    hits.sort_by_key(|(_, h)| h.offset);
    hits.into_iter().map(|(_, h)| h).collect()
}

/// What a scan knows about where its text sits and goes, for the allows.
#[derive(Clone, Copy)]
struct Scope<'a> {
    file_path: Option<&'a str>,
    destination: Option<&'a str>,
    scratch_cwd: Option<&'a Path>,
}

/// One scan pass. Without `view`, terms match `raw`. With `view` (the rendered
/// text and its byte map), terms match the view and each hit's offset is mapped
/// back to `raw` through the map. A `pattern` allow excuses only term matches
/// whose byte span falls inside a match of that allow pattern; in the view pass
/// a match is excused when covered in the view or (mapped back to `raw`) in
/// `raw`, so an allow written against the text as posted keeps covering that
/// occurrence without excusing unrelated occurrences elsewhere in the body.
/// Each hit comes with the index of its term in `list`.
fn scan_terms(
    raw: &str,
    view: Option<(&str, &[usize])>,
    list: &IdentityList,
    scope: &Scope<'_>,
) -> Vec<(usize, IdentityHit)> {
    let Scope {
        file_path,
        destination,
        scratch_cwd,
    } = *scope;
    let text = view.map_or(raw, |(v, _)| v);
    let map = view.map(|(_, m)| m);
    let compiled = list.compiled();
    let mut hits: Vec<(usize, IdentityHit)> = Vec::new();
    let mut has_dot: Option<bool> = None;
    let mut check_term = |i: usize| {
        let term = &list.terms[i];
        let Some(re) = compiled.terms[i].get() else {
            return;
        };
        let allows = term
            .allow
            .iter()
            .zip(&compiled.term_allows[i])
            .chain(list.allow.iter().zip(&compiled.global_allows));
        // A whole-text allow (matching `path`, destination-only or `scratch_cwd`)
        // skips the term before compiling any allow regex.
        if allows
            .clone()
            .any(|(a, _)| excuses_whole_text(a, file_path, destination, scratch_cwd))
        {
            return;
        }
        let mut raw_allow_spans: Vec<(usize, usize)> = Vec::new();
        let mut view_allow_spans: Vec<(usize, usize)> = Vec::new();
        for (a, pat) in allows {
            if !destination_admits(&a.destinations, destination) {
                continue;
            }
            let Some(allow_re) = pat.get() else {
                continue;
            };
            raw_allow_spans.extend(allow_re.find_iter(raw).map(|m| (m.start(), m.end())));
            if view.is_some() {
                view_allow_spans.extend(allow_re.find_iter(text).map(|m| (m.start(), m.end())));
            }
        }
        let dotted_re = if compiled.dotted_terms[i].pattern.is_some()
            && *has_dot.get_or_insert_with(|| text.contains('.'))
        {
            compiled.dotted_terms[i].get()
        } else {
            None
        };
        let dotted_matches = dotted_re
            .into_iter()
            .flat_map(|re| term_matches(re, text))
            .filter(|(_, dotted)| *dotted);
        for (m, dotted) in term_matches(re, text).chain(dotted_matches) {
            let excused = match map {
                Some(map) => {
                    is_covered((m.start(), m.end()), &view_allow_spans)
                        || span_in_raw(m, map)
                            .is_some_and(|raw_span| is_covered(raw_span, &raw_allow_spans))
                }
                None => is_covered((m.start(), m.end()), &raw_allow_spans),
            };
            if excused {
                continue;
            }
            let offset = match map {
                Some(map) => map.get(m.start()).copied().unwrap_or(m.start()),
                None => m.start(),
            };
            hits.push((
                i,
                IdentityHit {
                    id: term.id.clone(),
                    snippet: m.as_str().to_string(),
                    offset,
                    dotted,
                    repeat: false,
                },
            ));
        }
    };
    if let Some(set) = compiled.term_set.as_ref() {
        let matched = set.matches(text);
        if !matched.matched_any() {
            return hits;
        }
        for set_idx in matched {
            check_term(compiled.set_to_term[set_idx]);
        }
    } else {
        for i in 0..list.terms.len() {
            check_term(i);
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list_of(terms: &[(&str, &str)]) -> IdentityList {
        IdentityList {
            version: Some(1),
            mode: Mode::Enforce,
            terms: terms
                .iter()
                .map(|(id, t)| IdentityTerm {
                    id: (*id).to_string(),
                    term: (*t).to_string(),
                    class: None,
                    allow: Vec::new(),
                })
                .collect(),
            allow: Vec::new(),
            ..Default::default()
        }
    }

    #[test]
    fn matches_case_insensitively() {
        let l = list_of(&[("T1", "acmecorp")]);
        assert_eq!(
            scan_identity("We use AcmeCorp here", &l, None, None).len(),
            1
        );
    }

    #[test]
    fn respects_word_boundaries() {
        let l = list_of(&[("T1", "acme")]);
        // `acmecorp` must not match the shorter standalone term.
        assert!(scan_identity("acmecorp tooling", &l, None, None).is_empty());
        assert_eq!(scan_identity("the acme tool", &l, None, None).len(), 1);
    }

    #[test]
    fn underscore_ends_a_word() {
        let l = list_of(&[("T1", "acme")]);
        for text in [
            "ACME_TOKEN",
            "my_acme",
            "my_acme_token",
            "__acme__",
            "see _acme_ here",
            "\x1b[31mACME_TOKEN",
        ] {
            let hits = scan_identity(text, &l, None, None);
            assert_eq!(hits.len(), 1, "should match: {text:?}");
            // The hit is the term alone, without the underscores beside it.
            assert_eq!(hits[0].snippet.to_lowercase(), "acme");
            assert_eq!(hits[0].offset, text.to_lowercase().find("acme").unwrap());
        }
        for text in ["acmecorp_token", "my_acmecorp", "myacme_token", "acme2_x"] {
            assert!(
                scan_identity(text, &l, None, None).is_empty(),
                "should not match: {text:?}"
            );
        }
        // Edit judging counts occurrences, so a shared `_` must not hide one.
        assert_eq!(scan_identity("acme_acme acme", &l, None, None).len(), 3);
        let l = list_of(&[("T9", "acme widget")]);
        assert_eq!(scan_identity("ACME_WIDGET_URL", &l, None, None).len(), 1);
    }

    #[test]
    fn a_term_edged_with_an_underscore_keeps_the_plain_boundary() {
        let l = list_of(&[("T1", "_acme")]);
        assert_eq!(scan_identity("x _acme", &l, None, None).len(), 1);
        for text in ["x_acme", "x__acme"] {
            assert!(scan_identity(text, &l, None, None).is_empty(), "{text}");
        }
    }

    #[test]
    fn pattern_allow_excuses_a_term_beside_an_underscore() {
        // The second allow does not cover the `_` that only marks the boundary,
        // and need not.
        for (allow, text) in [("acme_dev", "x_acme_dev"), ("acme", "x_acme_y")] {
            let mut l = list_of(&[("T1", "acme")]);
            l.terms[0].allow.push(AllowEntry {
                pattern: Some(allow.to_string()),
                ..Default::default()
            });
            assert!(scan_identity(text, &l, None, None).is_empty(), "{text}");
        }
    }

    #[test]
    fn multiword_matches_across_separators() {
        let l = list_of(&[("T9", "acme widget")]);
        for spelling in [
            "acme widget",
            "acme-widget",
            "acme_widget",
            "Acme Widget",
            "acme  widget",
            "acme\nwidget",
            "acme\twidget",
            "acme - widget",
        ] {
            assert_eq!(
                scan_identity(spelling, &l, None, None).len(),
                1,
                "should match: {spelling}"
            );
        }
    }

    #[test]
    fn one_dot_joins_the_words_of_a_term() {
        let l = list_of(&[("T9", "acme widget"), ("T3", "acme widget co")]);
        for (text, ids) in [
            ("acme.widget", &["T9"][..]),
            ("com.Acme.Widget.internal", &["T9"]),
            ("https://acme.widget/x", &["T9"]),
            ("ACME.WIDGET_URL", &["T9"]),
            ("acme.widget-co", &["T9", "T3"]),
        ] {
            let mut got: Vec<_> = scan_identity(text, &l, None, None)
                .into_iter()
                .map(|h| h.id)
                .collect();
            got.sort_by_key(|id| std::cmp::Reverse(id.clone()));
            assert_eq!(got, ids, "{text:?}");
        }
        // A sentence break, an ellipsis, a longer word and a camelCase join are
        // not the term.
        for text in [
            "We met Acme. Widget sales rose.",
            "We met Acme.\nWidget sales rose.",
            "acme .widget",
            "acme..widget",
            "acme...widget",
            "acme_.widget",
            "acme.widgets",
            "myacme.widget",
            "AcmeWidget",
        ] {
            assert!(
                scan_identity(text, &l, None, None).is_empty(),
                "should not match: {text:?}"
            );
        }
        // A doubled space in the term does not let a sentence break in.
        let l = list_of(&[("T9", "acme  widget")]);
        assert_eq!(scan_identity("acme.widget", &l, None, None).len(), 1);
        assert!(scan_identity("Acme. Widget", &l, None, None).is_empty());
    }

    #[test]
    fn whitespace_at_a_terms_edge_is_ignored() {
        // A TOML multi-line string leaves a newline at the end of the term.
        for term in ["acme widget\n", "\tacme widget", "acme widget\u{a0}"] {
            let l = list_of(&[("T9", term)]);
            for text in ["the acme widget today", "the acme.widget today"] {
                assert_eq!(
                    scan_identity(text, &l, None, None).len(),
                    1,
                    "{term:?} in {text:?}"
                );
            }
        }
        let l = list_of(&[("T1", "acme \n")]);
        assert_eq!(scan_identity("the acme tool", &l, None, None).len(), 1);
    }

    #[test]
    fn a_dotted_match_never_hides_a_plain_one() {
        let mut l = list_of(&[("T1", "go go")]);
        l.terms[0].allow.push(AllowEntry {
            pattern: Some(r"go\.go".to_string()),
            ..Default::default()
        });
        let hits = scan_identity("go.go go", &l, None, None);
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].snippet.as_str(), hits[0].dotted), ("go go", false));
    }

    #[test]
    fn glued_to_sgr_matches() {
        let l = list_of(&[("T1", "acme")]);
        for text in ["\x1b[31macme\x1b[0m", "\x1b[1;31macme"] {
            assert_eq!(
                scan_identity(text, &l, None, None).len(),
                1,
                "should match: {text:?}"
            );
        }
    }

    #[test]
    fn glued_to_json_escape_matches() {
        let l = list_of(&[("T1", "acme")]);
        // Literal backslash text, as a JSON body or a shell string carries it.
        for text in [r"line1\nacme", r"\tacme"] {
            assert_eq!(
                scan_identity(text, &l, None, None).len(),
                1,
                "should match: {text:?}"
            );
        }
    }

    #[test]
    fn glued_to_non_csi_escape_or_percent_line_break_matches() {
        let l = list_of(&[("T1", "acme")]);
        // #1783: the byte before the term (`B`, `0`, `A`, `d`, `9`) is a
        // word character in the raw text, so only the rendered view matches.
        for text in [
            "\x1b(Bacme",
            "x \x1b)0acme",
            "foo%0Aacme",
            "foo%0dacme",
            "foo%09acme",
        ] {
            assert_eq!(
                scan_identity(text, &l, None, None).len(),
                1,
                "should match: {text:?}"
            );
        }
    }

    #[test]
    fn multiword_term_split_by_colour_codes_matches() {
        let l = list_of(&[("T9", "acme widget")]);
        let text = "\x1b[1macme\x1b[0m widget";
        assert_eq!(scan_identity(text, &l, None, None).len(), 1);
    }

    #[test]
    fn view_hit_offset_maps_to_original() {
        let l = list_of(&[("T1", "acme")]);
        let text = "x\\n\x1b[31macme";
        let hits = scan_identity(text, &l, None, None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, text.find("acme").unwrap());
        assert_eq!(hits[0].snippet, "acme");
    }

    #[test]
    fn plain_term_in_text_with_escape_is_counted_once() {
        let l = list_of(&[("T1", "acme")]);
        assert_eq!(scan_identity("\x1b[1m x acme", &l, None, None).len(), 1);
    }

    #[test]
    fn pattern_allow_across_literal_newline_stays_excused() {
        // The allow's `.*` crosses the literal `\n` in the text as written,
        // but not the real newline in the view.
        let mut l = list_of(&[("T1", "acme")]);
        l.terms[0].allow.push(AllowEntry {
            path: None,
            pattern: Some(r"(?i)sentence.*acme".to_string()),
            ..Default::default()
        });
        assert!(scan_identity(r"a sentence\nacme", &l, None, None).is_empty());
        assert_eq!(scan_identity(r"other\nacme", &l, None, None).len(), 1);
    }

    #[test]
    fn pattern_allow_on_a_windows_path_stays_excused() {
        // The view decodes `\t` in `C:\temp` to a TAB, so the allow no longer
        // matches the view; it still matches the path as written.
        let mut l = list_of(&[("T1", "acme")]);
        l.terms[0].allow.push(AllowEntry {
            path: None,
            pattern: Some("temp.acme".to_string()),
            ..Default::default()
        });
        assert!(scan_identity(r"C:\temp\acme", &l, None, None).is_empty());
    }

    #[test]
    fn term_after_decoded_escape_counts_once() {
        // `\/` decodes to `/`, the term's first char: both passes find the same
        // occurrence and it must count once.
        let l = list_of(&[("T1", "/acme-internal")]);
        let text = r"see \/acme-internal";
        let hits = scan_identity(text, &l, None, None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, text.find("/acme").unwrap());
    }

    #[test]
    fn view_keeps_boundaries() {
        let l = list_of(&[("T1", "acme")]);
        for text in [r"\nacmecorp", "acmecorp", "\x1b[31macmecorp"] {
            assert!(
                scan_identity(text, &l, None, None).is_empty(),
                "should not match: {text:?}"
            );
        }
    }

    #[test]
    fn hostname_with_dots_matches() {
        let l = list_of(&[("T5", "ghe.example.com")]);
        assert_eq!(
            scan_identity("push to ghe.example.com/org/repo", &l, None, None).len(),
            1
        );
    }

    #[test]
    fn empty_list_is_inert() {
        let l = IdentityList::default();
        assert!(!l.is_armed());
        assert!(scan_identity("acmecorp", &l, None, None).is_empty());
    }

    #[test]
    fn mode_defaults_to_enforce() {
        // The ruled default: shipping disabled "does no good".
        let parsed: IdentityList = toml::from_str("version = 1\n").expect("parses");
        assert_eq!(parsed.mode, Mode::Enforce);
    }

    #[test]
    fn mode_warn_parses_when_stated() {
        let parsed: IdentityList = toml::from_str("mode = \"warn\"\n").expect("parses");
        assert_eq!(parsed.mode, Mode::Warn);
    }

    #[test]
    fn pattern_allow_excuses_the_english_collision() {
        let mut l = list_of(&[("T8", "clarion")]);
        l.terms[0].allow.push(AllowEntry {
            path: None,
            pattern: Some(r"(?i)clarion\s+(call|bell)".to_string()),
            ..Default::default()
        });
        assert!(scan_identity("a clarion call to arms", &l, None, None).is_empty());
        assert_eq!(
            scan_identity("the clarion platform", &l, None, None).len(),
            1
        );
    }

    #[test]
    fn path_allow_only_fires_when_a_path_is_present() {
        let mut l = list_of(&[("T8", "clarion")]);
        l.terms[0].allow.push(AllowEntry {
            path: Some("test_fixtures.py".to_string()),
            pattern: None,
            ..Default::default()
        });
        assert!(scan_identity("clarion", &l, Some("a/test_fixtures.py"), None).is_empty());
        // A commit message has no path — the allow cannot fire there.
        assert_eq!(scan_identity("clarion", &l, None, None).len(), 1);
    }

    #[test]
    fn global_allow_applies_to_every_term() {
        let mut l = list_of(&[("T1", "acmecorp"), ("T2", "widgetco")]);
        l.allow.push(AllowEntry {
            path: Some("docs/redaction-tests/".to_string()),
            pattern: None,
            ..Default::default()
        });
        assert!(
            scan_identity(
                "acmecorp and widgetco",
                &l,
                Some("docs/redaction-tests/fixtures.md"),
                None
            )
            .is_empty()
        );
    }

    #[test]
    fn load_from_tells_absent_from_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_from(&dir.path().join("none.toml")).1, Status::Absent);
        assert_eq!(load_from(dir.path()).1, Status::Unreadable, "a directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // A directory the reader cannot search: `exists` reads this as
            // absent, which would leave an unreadable source inert (#1617).
            let locked = dir.path().join("locked");
            std::fs::create_dir(&locked).unwrap();
            std::fs::write(
                locked.join("redaction.toml"),
                "[[terms]]\nid=\"T1\"\nterm=\"x\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            let searchable = std::fs::read_dir(&locked).is_ok();
            let status = load_from(&locked.join("redaction.toml")).1;
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            if searchable {
                eprintln!("mode-000 row skipped: running as a user who can read it");
            } else {
                assert_eq!(status, Status::Unreadable, "unsearchable parent");
            }
        }
    }

    fn malformed() -> Status {
        Status::Malformed {
            line: Some(3),
            error: "x".into(),
        }
    }

    #[test]
    fn a_parse_error_carries_the_line_it_is_on() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("redaction.toml");
        for (text, want) in [
            ("version = 1\n\n[[terms]\nid = \"T1\"\n", 3),
            ("version = 1\nterms = \"oops\"\n", 2),
            ("version = 1\r\n\r\n[[terms]\r\nid = \"T1\"\r\n", 3),
            // Unclosed at the end of the file: the last line, not one past it.
            ("version = 1\nterms = [\n", 2),
        ] {
            std::fs::write(&path, text).unwrap();
            let (list, status) = load_from(&path);
            assert!(!list.is_armed());
            match status {
                Status::Malformed { line, .. } => assert_eq!(line, Some(want), "{text:?}"),
                other => panic!("{text:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn only_a_file_that_is_there_and_unusable_blocks_posts() {
        for (s, blocks) in [
            (Status::Unreadable, true),
            (malformed(), true),
            (Status::Absent, false),
            (Status::ZeroTerms, false),
            (Status::Armed(3), false),
        ] {
            assert_eq!(s.blocks_posts(), blocks, "{s:?}");
        }
    }

    #[test]
    fn status_notices_every_unarmed_state() {
        assert!(!Status::Armed(3).needs_notice());
        for s in [
            Status::Absent,
            Status::Unreadable,
            Status::ZeroTerms,
            malformed(),
        ] {
            assert!(s.needs_notice(), "{s:?} must notify");
        }
    }

    #[test]
    fn identity_ignores_a_term_the_repo_allowlist_would_suppress() {
        // Replaces an earlier `assert_signature` test that only type-checked —
        // it would have passed at runtime no matter what the function did,
        // because a changed signature fails compilation rather than the test.
        //
        // This asserts the property behaviorally instead: the exact string that
        // a repo's allowlist DOES suppress in a shaped category is still a hit
        // here. The shaped-side half of the pair lives in the parent module's
        // `allowlist_bare_term_suppresses_matching_harness_noun`, which proves
        // the same entry genuinely suppresses there — so together they show the
        // divergence is the identity pass ignoring config, not the term simply
        // never matching anything.
        let l = list_of(&[("T1", "tool_input")]);
        let hits = scan_identity("the tool_input field", &l, None, None);
        assert_eq!(
            hits.len(),
            1,
            "identity must flag a term that repo config allowlists for shaped categories"
        );
        assert_eq!(hits[0].id, "T1");
    }

    fn with_allow(entry: AllowEntry) -> IdentityList {
        let mut l = list_of(&[("T1", "acmecorp")]);
        l.terms[0].allow.push(entry);
        l
    }

    #[test]
    fn destination_scope_table() {
        // (scope, destination, excused?)
        let table: &[(&[&str], Option<&str>, bool)] = &[
            (&["me/tool"], Some("me/tool"), true),
            (&["Me/Tool"], Some("me/TOOL"), true),
            (&["me/*"], Some("me/anything"), true),
            (&["me/*"], Some("other/anything"), false),
            (&["me/*"], Some("menace/x"), false),
            (&["me/tool"], Some("me/other"), false),
            (&["a/b", "c/*"], Some("c/d"), true),
            // Unknown destination never satisfies a scope.
            (&["me/*"], None, false),
            // Malformed scope entries match nothing.
            (&["*"], Some("me/tool"), false),
            (&["*/*"], Some("me/tool"), false),
            (&["me"], Some("me/tool"), false),
            (&["/*"], Some("me/tool"), false),
            (&["a/b/*"], Some("a/b/c"), false),
        ];
        for (scope, dest, want) in table {
            let l = with_allow(AllowEntry {
                destinations: scope.iter().map(|s| (*s).to_string()).collect(),
                ..Default::default()
            });
            let hits = scan_identity("acmecorp", &l, None, *dest);
            assert_eq!(hits.is_empty(), *want, "scope {scope:?} dest {dest:?}");
        }
    }

    #[test]
    fn destination_scope_is_anded_with_path_and_pattern() {
        let l = with_allow(AllowEntry {
            pattern: Some("acmecorp".into()),
            destinations: vec!["me/*".into()],
            ..Default::default()
        });
        // Both must hold: pattern covers the term, destination in scope.
        assert!(scan_identity("acmecorp", &l, None, Some("me/x")).is_empty());
        assert_eq!(scan_identity("acmecorp", &l, None, Some("out/x")).len(), 1);
        assert_eq!(scan_identity("acmecorp", &l, None, None).len(), 1);
        let l = with_allow(AllowEntry {
            pattern: Some("no-such-text".into()),
            destinations: vec!["me/*".into()],
            ..Default::default()
        });
        assert_eq!(scan_identity("acmecorp", &l, None, Some("me/x")).len(), 1);
    }

    #[test]
    fn an_entry_with_no_clause_at_all_stays_inert() {
        let l = with_allow(AllowEntry::default());
        assert_eq!(scan_identity("acmecorp", &l, None, Some("me/x")).len(), 1);
    }

    #[test]
    fn global_destination_scoped_allow_applies_to_every_term() {
        let mut l = list_of(&[("T1", "acmecorp"), ("T2", "widgetco")]);
        l.allow.push(AllowEntry {
            destinations: vec!["me/*".into()],
            ..Default::default()
        });
        assert!(scan_identity("acmecorp widgetco", &l, None, Some("me/x")).is_empty());
        assert_eq!(scan_identity("acmecorp widgetco", &l, None, None).len(), 2);
    }

    #[test]
    fn regexes_compile_once_and_scans_agree() {
        let mut l = list_of(&[("T1", "acmecorp")]);
        l.terms[0].allow.push(AllowEntry {
            pattern: Some("(?i)acmecorp\\s+holiday".into()),
            ..Default::default()
        });
        assert!(std::ptr::eq(l.compiled(), l.compiled()));
        for _ in 0..3 {
            assert_eq!(scan_identity("acmecorp here", &l, None, None).len(), 1);
            assert!(scan_identity("acmecorp holiday", &l, None, None).is_empty());
        }
    }

    #[test]
    fn term_digest_tracks_content_not_formatting() {
        let digest = |src: &str| toml::from_str::<IdentityList>(src).unwrap().term_digest();
        let base =
            digest("[[terms]]\nid=\"T1\"\nterm=\"alpha\"\n[[terms]]\nid=\"T2\"\nterm=\"beta\"\n");
        // Order, ids, comments, allow entries and whitespace do not move it.
        assert_eq!(
            base,
            digest(
                "# note\n[[terms]]\nid=\"Z9\"\nterm=\" beta \"\n[[terms]]\nid=\"T1\"\nterm=\"alpha\"\n[[terms.allow]]\npath=\"x\"\n"
            )
        );
        // A substitution with the count unchanged moves it — the 19-vs-18 class.
        assert_ne!(
            base,
            digest("[[terms]]\nid=\"T1\"\nterm=\"alpha\"\n[[terms]]\nid=\"T2\"\nterm=\"gamma\"\n")
        );
        // So does a dropped term.
        assert_ne!(base, digest("[[terms]]\nid=\"T1\"\nterm=\"alpha\"\n"));
        assert_eq!(base.len(), 12);
        // Pinned value: scripts/replicate-redaction-terms.sh recomputes this in
        // Python, so the algorithm is a contract. sha256("alpha\nbeta")[..12].
        assert_eq!(base, "bbfb79e82216");
    }

    #[test]
    fn version_newer_table() {
        let table: &[(&str, &str, bool)] = &[
            ("0.114.0", "0.113.0", true),
            ("0.113.0", "0.113.0", false),
            ("0.9.0", "0.113.0", false),
            ("1.0.0", "0.999.9", true),
            ("1", "0.5.0", true),
            ("", "0.1.0", false),
            ("soon", "0.1.0", false),
            ("1.x.0", "0.1.0", false),
        ];
        for (a, b, want) in table {
            assert_eq!(version_newer(a, b), *want, "{a} vs {b}");
        }
    }

    #[test]
    fn validate_names_each_swallowed_problem() {
        let l: IdentityList = toml::from_str(
            "min_version = \"x\"\n[[terms]]\nid=\"T1\"\nterm=\"\"\n[[terms.allow]]\npattern=\"(\"\ndestinations=[\"bad\"]\n",
        )
        .unwrap();
        let errs = validate(&l);
        assert_eq!(errs.len(), 4, "{errs:?}");
        assert!(validate(&list_of(&[("T1", "x")])).is_empty());
    }

    #[test]
    fn pattern_allow_excuses_only_covered_occurrence() {
        let mut l = list_of(&[("T1", "acme")]);
        l.terms[0].allow.push(AllowEntry {
            pattern: Some("Acme the English word".into()),
            ..Default::default()
        });
        let text = "Acme the English word. Internal: acme payroll host acme-db01";
        let hits = scan_identity(text, &l, None, None);
        assert_eq!(hits.len(), 2, "only the covered occurrence may be excused");
        assert_eq!(hits[0].offset, text.find("acme payroll").unwrap());
        assert_eq!(hits[1].offset, text.find("acme-db01").unwrap());
    }

    #[test]
    fn pattern_allow_does_not_excuse_partial_overlap() {
        let l = with_allow(AllowEntry {
            pattern: Some("acme".into()),
            ..Default::default()
        });
        assert_eq!(
            scan_identity("acmecorp", &l, None, None).len(),
            1,
            "allow span 0..4 does not cover term span 0..8"
        );
        let mut mw = list_of(&[("T2", "acme widget")]);
        mw.terms[0].allow.push(AllowEntry {
            pattern: Some("acme".into()),
            ..Default::default()
        });
        assert_eq!(scan_identity("acme widget", &mw, None, None).len(), 1);
    }

    #[test]
    fn pattern_allow_multiple_benign_spans_and_one_uncovered() {
        let mut l = list_of(&[("T1", "acme")]);
        l.terms[0].allow.push(AllowEntry {
            pattern: Some("Acme the English word".into()),
            ..Default::default()
        });
        assert!(
            scan_identity(
                "Acme the English word. Again: Acme the English word.",
                &l,
                None,
                None
            )
            .is_empty()
        );
        let text = "Acme the English word. Again: Acme the English word. Leak: acme.";
        let hits = scan_identity(text, &l, None, None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, text.rfind("acme").unwrap());
    }

    #[test]
    fn pattern_allow_view_pass_excuses_only_covered_occurrence() {
        // Raw-only allow (`\t` decodes to TAB in view): excuses the path hit
        // via mapped raw span, still blocks an unrelated occurrence later.
        let mut l = list_of(&[("T1", "acme")]);
        l.terms[0].allow.push(AllowEntry {
            pattern: Some("temp.acme".into()),
            ..Default::default()
        });
        let win_text = r"C:\temp\acme and acme";
        let hits = scan_identity(win_text, &l, None, None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, win_text.rfind("acme").unwrap());

        // Second occurrence glued to a literal `\n` (found only in view pass)
        // is not excused by an earlier benign mention.
        let mut l2 = list_of(&[("T1", "acme")]);
        l2.terms[0].allow.push(AllowEntry {
            pattern: Some("Acme the English word".into()),
            ..Default::default()
        });
        let esc_text = r"Acme the English word\nacme";
        let hits2 = scan_identity(esc_text, &l2, None, None);
        assert_eq!(hits2.len(), 1);
        assert_eq!(hits2[0].offset, esc_text.rfind("acme").unwrap());

        // ANSI-wrapped benign mention excuses only itself, not a later mention.
        let ansi_text = "\x1b[31mAcme the English word\x1b[0m and acme";
        let hits3 = scan_identity(ansi_text, &l2, None, None);
        assert_eq!(hits3.len(), 1);
        assert_eq!(hits3[0].offset, ansi_text.rfind("acme").unwrap());
    }

    #[test]
    fn global_pattern_allow_is_span_scoped() {
        let mut l = list_of(&[("T1", "acme")]);
        l.allow.push(AllowEntry {
            pattern: Some("Acme the English word".into()),
            ..Default::default()
        });
        let text = "Acme the English word. Internal: acme";
        let hits = scan_identity(text, &l, None, None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, text.rfind("acme").unwrap());
    }

    #[test]
    fn pattern_and_path_allow_entry_semantics() {
        let mut l = list_of(&[("T1", "acme")]);
        l.terms[0].allow.push(AllowEntry {
            path: Some("docs".into()),
            pattern: Some("Acme the English word".into()),
            ..Default::default()
        });
        let text = "Acme the English word. Internal: acme";
        // Matching path excuses the whole file.
        assert!(scan_identity(text, &l, Some("docs/a.md"), None).is_empty());
        // Non-matching path falls back to span-scoped pattern matching.
        assert_eq!(scan_identity(text, &l, Some("src/a.rs"), None).len(), 1);
        assert_eq!(scan_identity(text, &l, None, None).len(), 1);
    }

    #[test]
    fn path_allow_matches_on_segment_boundaries() {
        let table: &[(&str, &str, bool)] = &[
            ("docs", "docs/a.md", true),
            ("docs", "foo/docs/a.md", true),
            ("docs", "/Users/me/repo/docs/a.md", true),
            ("docs", r"C:\repo\docs\a.md", true),
            ("docs", "mydocsrepo/out.md", false),
            ("docs", "docs2/out.md", false),
            ("docs", "foo/mydocs/out.md", false),
            ("docs", "foo/docs/../secret/out.md", false),
            ("docs", "foo/./docs/out.md", true),
            ("docs/guide", "foo/docs/guide/a.md", true),
            (r"docs\guide", "foo/docs/guide/a.md", true),
            ("docs/guide", "foo/docs/guide2/a.md", false),
            ("docs/guide", "foo/mydocs/guide/a.md", false),
            ("docs/", "foo/docs/a.md", true),
            ("docs/", "foo/docs", false),
            ("test_fixtures.py", "a/test_fixtures.py", true),
            ("test_fixtures.py", "a/my_test_fixtures.py", false),
            ("test_fixtures.py", "a/test_fixtures.py.bak", false),
            ("/", "foo/bar.md", false),
            (".", "foo/bar.md", false),
        ];
        for (allow_path, file_path, want) in table {
            let l = with_allow(AllowEntry {
                path: Some((*allow_path).to_string()),
                ..Default::default()
            });
            let hits = scan_identity("acmecorp", &l, Some(file_path), None);
            assert_eq!(
                hits.is_empty(),
                *want,
                "allow_path={allow_path:?} file_path={file_path:?}"
            );
        }
    }

    #[test]
    fn validate_names_a_scratch_cwd_that_can_never_match() {
        let list: IdentityList = toml::from_str(
            r#"
version = 1
[[terms]]
id = "T1"
term = "acmecorp"
[[terms.allow]]
scratch_cwd = "team/repo"
[[terms.allow]]
scratch_cwd = "/a/../b"
[[terms.allow]]
scratch_cwd = "/"
[[terms.allow]]
scratch_cwd = "~/"
[[terms.allow]]
scratch_cwd = "/a/team"
destinations = ["o/*"]
[[terms.allow]]
scratch_cwd = "/a/team"
[[terms.allow]]
scratch_cwd = "~/Projects/team"
"#,
        )
        .unwrap();
        let errors = validate(&list);
        for (i, want) in [
            (0, "absolute path or start with `~/`"),
            (1, "must not contain `..`"),
            (2, "below the filesystem root"),
            (3, "below the filesystem root"),
            (4, "must stand alone"),
        ] {
            assert!(
                errors
                    .iter()
                    .any(|e| e.contains(&format!("allow[{i}]")) && e.contains(want)),
                "allow[{i}] wants {want:?}; got {errors:#?}"
            );
        }
        assert!(
            !errors
                .iter()
                .any(|e| e.contains("allow[5]") || e.contains("allow[6]")),
            "the well-formed entries are reported: {errors:#?}"
        );
    }

    #[test]
    fn clean_scan_compiles_no_per_term_or_allow_regexes() {
        let mut list = list_of(&[
            ("T1", "acmecorp"),
            ("T2", "acme widget"),
            ("T3", "_acme_edge"),
            ("T4", ""),
        ]);
        list.terms[0].allow.push(AllowEntry {
            pattern: Some(r"(?i)acmecorp\s+public".into()),
            ..Default::default()
        });
        list.terms[1].allow.push(AllowEntry {
            path: Some("docs/".into()),
            pattern: Some(r"(?i)acme\s+widget\s+spec".into()),
            ..Default::default()
        });
        list.allow.push(AllowEntry {
            pattern: Some(r"(?i)global\s+benign".into()),
            ..Default::default()
        });

        for clean in [
            "ordinary commit message with v1.2.3 release notes.",
            "\x1b[31mclean escaped\\ntext%0Awith.dots\x1b[0m",
        ] {
            assert!(
                scan_identity(clean, &list, Some("src/lib.rs"), Some("me/repo")).is_empty(),
                "clean text must produce no hits: {clean:?}"
            );
        }

        let compiled = list.compiled();
        assert!(compiled.term_set.is_some(), "valid terms build a RegexSet");
        assert!(
            compiled.terms.iter().all(|t| t.regex.get().is_none()),
            "no per-term regex may compile on a clean scan"
        );
        assert!(
            compiled
                .dotted_terms
                .iter()
                .all(|t| t.regex.get().is_none()),
            "no dotted-term regex may compile on a clean scan"
        );
        assert!(
            compiled
                .term_allows
                .iter()
                .flatten()
                .all(|a| a.regex.get().is_none()),
            "no term-allow regex may compile on a clean scan"
        );
        assert!(
            compiled
                .global_allows
                .iter()
                .all(|a| a.regex.get().is_none()),
            "no global-allow regex may compile on a clean scan"
        );
    }

    #[test]
    fn lazy_compilation_gates_allows_and_dotted_patterns() {
        let dir = tempfile::tempdir().unwrap();
        let team_root = dir.path().join("team");
        let team_repo = team_root.join("repo");
        std::fs::create_dir_all(&team_repo).unwrap();
        let canon_repo = team_repo.canonicalize().unwrap();

        test_seam::with_account_home(dir.path(), || {
            let make_list = || {
                let mut l = list_of(&[("T1", "acme widget"), ("T2", "widgetco")]);
                l.terms[0].allow.push(AllowEntry {
                    path: Some("docs/".into()),
                    ..Default::default()
                });
                l.terms[0].allow.push(AllowEntry {
                    destinations: vec!["me/*".into()],
                    pattern: Some(r"(?i)acme[\s.]+widget\s+internal".into()),
                    ..Default::default()
                });
                l.terms[0].allow.push(AllowEntry {
                    pattern: Some(r"(?i)acme[\s.]+widget\s+public".into()),
                    ..Default::default()
                });
                l.terms[0].allow.push(AllowEntry {
                    scratch_cwd: Some("~/team".into()),
                    ..Default::default()
                });
                l.terms[1].allow.push(AllowEntry {
                    pattern: Some(r"(?i)widgetco\s+ok".into()),
                    ..Default::default()
                });
                l.allow.push(AllowEntry {
                    destinations: vec!["corp/only".into()],
                    pattern: Some(r"(?i)corp\s+acme".into()),
                    ..Default::default()
                });
                l.allow.push(AllowEntry {
                    pattern: Some(r"(?i)global\s+acme[\s.]+widget".into()),
                    ..Default::default()
                });
                l
            };

            // 1. Whole-text `path` allow short-circuits before any allow or dotted regex compiles.
            let l_path = make_list();
            assert!(scan_identity("acme.widget", &l_path, Some("docs/a.md"), None).is_empty());
            let c_path = l_path.compiled();
            assert!(c_path.terms[0].regex.get().is_some());
            assert!(c_path.terms[1].regex.get().is_none());
            assert!(c_path.dotted_terms[0].regex.get().is_none());
            assert!(
                c_path
                    .term_allows
                    .iter()
                    .flatten()
                    .all(|a| a.regex.get().is_none()),
                "whole-text path allow must skip compiling term allow regexes"
            );
            assert!(
                c_path.global_allows.iter().all(|a| a.regex.get().is_none()),
                "whole-text path allow must skip compiling global allow regexes"
            );

            // 2. Whole-text `scratch_cwd` allow also short-circuits before any allow regex compiles.
            let l_scratch = make_list();
            assert!(
                scan_identity_in("acme widget", &l_scratch, None, None, Some(&canon_repo))
                    .is_empty()
            );
            let c_scratch = l_scratch.compiled();
            assert!(
                c_scratch
                    .term_allows
                    .iter()
                    .flatten()
                    .all(|a| a.regex.get().is_none())
            );
            assert!(
                c_scratch
                    .global_allows
                    .iter()
                    .all(|a| a.regex.get().is_none())
            );

            // 3. Hit without '.' compiles only matched term and destination-admitted allows.
            let l_nodot = make_list();
            assert_eq!(
                scan_identity(
                    "acme widget leak",
                    &l_nodot,
                    Some("src/a.rs"),
                    Some("other/repo")
                )
                .len(),
                1
            );
            let c_nodot = l_nodot.compiled();
            assert!(c_nodot.terms[0].regex.get().is_some());
            assert!(c_nodot.terms[1].regex.get().is_none());
            assert!(
                c_nodot.dotted_terms[0].regex.get().is_none(),
                "text without '.' must not compile dotted_terms"
            );
            assert!(
                c_nodot.term_allows[0][0].regex.get().is_none(),
                "path-only entry has no pattern"
            );
            assert!(
                c_nodot.term_allows[0][1].regex.get().is_none(),
                "destination-rejected term allow must stay uncompiled"
            );
            assert!(
                c_nodot.term_allows[0][2].regex.get().is_some(),
                "unscoped term allow pattern must compile on hit"
            );
            assert!(
                c_nodot.term_allows[1][0].regex.get().is_none(),
                "unmatched term's allow stays uncompiled"
            );
            assert!(
                c_nodot.global_allows[0].regex.get().is_none(),
                "destination-rejected global allow must stay uncompiled"
            );
            assert!(
                c_nodot.global_allows[1].regex.get().is_some(),
                "admitted global allow must compile on hit"
            );

            // 4. Hit with '.' compiles dotted_terms[0] and finds dotted match.
            let l_dot = make_list();
            let hits = scan_identity("acme.widget leak", &l_dot, Some("src/a.rs"), Some("me/app"));
            assert_eq!(hits.len(), 1);
            assert!(hits[0].dotted);
            let c_dot = l_dot.compiled();
            assert!(c_dot.dotted_terms[0].regex.get().is_some());
            assert!(
                c_dot.term_allows[0][1].regex.get().is_some(),
                "destination-admitted allow compiles when destination matches"
            );
        });
    }

    struct EagerReference<'a> {
        list: &'a IdentityList,
        terms: Vec<Option<Regex>>,
        dotted_terms: Vec<Option<Regex>>,
        term_allows: Vec<Vec<Option<Regex>>>,
        global_allows: Vec<Option<Regex>>,
    }

    impl<'a> EagerReference<'a> {
        fn new(list: &'a IdentityList) -> Self {
            let eager_allows = |allows: &[AllowEntry]| -> Vec<Option<Regex>> {
                allows
                    .iter()
                    .map(|a| {
                        if a.scratch_root().is_some() {
                            return None;
                        }
                        a.pattern
                            .as_deref()
                            .filter(|p| !p.is_empty())
                            .and_then(|p| Regex::new(p).ok())
                    })
                    .collect()
            };
            Self {
                list,
                terms: list
                    .terms
                    .iter()
                    .map(|t| term_pattern(&t.term).and_then(|p| Regex::new(&p).ok()))
                    .collect(),
                dotted_terms: list
                    .terms
                    .iter()
                    .map(|t| dotted_pattern(&t.term).and_then(|p| Regex::new(&p).ok()))
                    .collect(),
                term_allows: list.terms.iter().map(|t| eager_allows(&t.allow)).collect(),
                global_allows: eager_allows(&list.allow),
            }
        }

        /// Differential reference scanner using upfront `Regex::new` compilation.
        fn scan_every(
            &self,
            text: &str,
            file_path: Option<&str>,
            destination: Option<&str>,
            scratch_cwd: Option<&Path>,
        ) -> Vec<IdentityHit> {
            let list = self.list;
            if !list.is_armed() {
                return Vec::new();
            }
            let pass = |raw: &str, view: Option<(&str, &[usize])>| -> Vec<(usize, IdentityHit)> {
                let body = view.map_or(raw, |(v, _)| v);
                let map = view.map(|(_, m)| m);
                let mut out = Vec::new();
                for (i, term) in list.terms.iter().enumerate() {
                    let Some(re) = self.terms[i].as_ref() else {
                        continue;
                    };
                    let allows = term
                        .allow
                        .iter()
                        .zip(&self.term_allows[i])
                        .chain(list.allow.iter().zip(&self.global_allows));
                    if allows
                        .clone()
                        .any(|(a, _)| excuses_whole_text(a, file_path, destination, scratch_cwd))
                    {
                        continue;
                    }
                    let mut raw_spans = Vec::new();
                    let mut view_spans = Vec::new();
                    for (a, pat) in allows {
                        if !destination_admits(&a.destinations, destination) {
                            continue;
                        }
                        let Some(allow_re) = pat.as_ref() else {
                            continue;
                        };
                        raw_spans.extend(allow_re.find_iter(raw).map(|m| (m.start(), m.end())));
                        if view.is_some() {
                            view_spans
                                .extend(allow_re.find_iter(body).map(|m| (m.start(), m.end())));
                        }
                    }
                    let dotted_iter = self.dotted_terms[i]
                        .iter()
                        .flat_map(|re| term_matches(re, body))
                        .filter(|(_, d)| *d);
                    for (m, dotted) in term_matches(re, body).chain(dotted_iter) {
                        let excused = match map {
                            Some(map) => {
                                is_covered((m.start(), m.end()), &view_spans)
                                    || span_in_raw(m, map)
                                        .is_some_and(|rs| is_covered(rs, &raw_spans))
                            }
                            None => is_covered((m.start(), m.end()), &raw_spans),
                        };
                        if excused {
                            continue;
                        }
                        let offset = match map {
                            Some(map) => map.get(m.start()).copied().unwrap_or(m.start()),
                            None => m.start(),
                        };
                        out.push((
                            i,
                            IdentityHit {
                                id: term.id.clone(),
                                snippet: m.as_str().to_string(),
                                offset,
                                dotted,
                                repeat: false,
                            },
                        ));
                    }
                }
                out
            };

            let mut hits = pass(text, None);
            if let Some((view, map)) = crate::text_view::scan_view(text) {
                hits.extend(pass(text, Some((&view, &map))));
                let mut seen_id = std::collections::HashSet::new();
                let mut seen_term = std::collections::HashSet::new();
                hits.retain_mut(|(term, h)| {
                    h.repeat = !seen_id.insert((h.id.clone(), h.offset, h.dotted));
                    seen_term.insert((*term, h.offset, h.dotted))
                });
            }
            hits.sort_by_key(|(_, h)| h.offset);
            hits.into_iter().map(|(_, h)| h).collect()
        }
    }

    #[test]
    fn lazy_parity_across_shapes_allows_and_invalid_patterns() {
        let dir = tempfile::tempdir().unwrap();
        let team = dir.path().join("team");
        let team_sub = team.join("sub");
        let team2 = dir.path().join("team2");
        std::fs::create_dir_all(&team_sub).unwrap();
        std::fs::create_dir_all(&team2).unwrap();
        let canon_sub = team_sub.canonicalize().unwrap();
        let canon_team2 = team2.canonicalize().unwrap();

        let build_list = || {
            let mut l = list_of(&[
                ("T1", "acme"),
                ("T2", "widget beta"),
                ("T3", "_edge"),
                ("T4", "go go"),
                ("T5", "   "),
                ("T6", "soloterm"),
                ("T7", "nest"),
                ("T7", "nest item"),
            ]);
            // Raw/view span allow + path allow + invalid allow regex + destination allow.
            l.terms[0].allow.push(AllowEntry {
                pattern: Some("temp.acme".into()),
                ..Default::default()
            });
            l.terms[0].allow.push(AllowEntry {
                pattern: Some("(".into()),
                ..Default::default()
            });
            l.terms[0].allow.push(AllowEntry {
                path: Some("docs/allowed".into()),
                ..Default::default()
            });
            l.terms[1].allow.push(AllowEntry {
                destinations: vec!["me/*".into()],
                pattern: Some(r"(?i)widget[\s.]+beta\s+ok".into()),
                ..Default::default()
            });
            l.terms[3].allow.push(AllowEntry {
                pattern: Some(r"go\.go".into()),
                ..Default::default()
            });
            l.terms[5].allow.push(AllowEntry {
                scratch_cwd: Some("~/team".into()),
                ..Default::default()
            });
            // Invalid mixed scratch_cwd entry excuses nothing.
            l.terms[5].allow.push(AllowEntry {
                scratch_cwd: Some("~/team2".into()),
                pattern: Some("soloterm".into()),
                ..Default::default()
            });
            l.allow.push(AllowEntry {
                pattern: Some(r"(?i)benign\s+acme".into()),
                ..Default::default()
            });
            l.allow.push(AllowEntry {
                pattern: Some("[unclosed".into()),
                ..Default::default()
            });
            l.allow.push(AllowEntry {
                destinations: vec!["private/vault".into()],
                ..Default::default()
            });
            l
        };

        type ParityCase<'a> = (
            &'a str,
            Option<&'a str>,
            Option<&'a str>,
            Option<&'a Path>,
            usize,
        );
        let cases: &[ParityCase<'_>] = &[
            // Clean
            (
                "nothing to see here v1.0.0",
                Some("src/x.rs"),
                None,
                None,
                0,
            ),
            // Plain + word boundary
            ("Acme and acmecorp", None, None, None, 1),
            // Dotted vs sentence break
            ("com.Widget.Beta and Widget. Beta", None, None, None, 1),
            ("go.go go", None, None, None, 1),
            // Underscore-boundary and underscore-edged term
            (
                "ACME_TOKEN my_acme acme_acme x _edge x_edge",
                None,
                None,
                None,
                5,
            ),
            // Multi-word across separators and ANSI escape, plus nested same-id repeat
            (
                "widget-beta and \x1b[1mwidget\x1b[0m\nbeta and \x1b[1mnest\x1b[0m item",
                None,
                None,
                None,
                4,
            ),
            // Raw-only allow (`\t` in C:\temp decodes to TAB in view) + uncovered hit
            (r"C:\temp\acme and acme", None, None, None, 1),
            // View-pass global allow with ANSI + uncovered hit after JSON \n
            ("\x1b[31mBenign acme\x1b[0m\\nacme", None, None, None, 1),
            // Path allow matching vs non-matching
            ("acme leak", Some("foo/docs/allowed/f.md"), None, None, 0),
            ("acme leak", Some("foo/mydocs/allowed/f.md"), None, None, 1),
            // Destination-scoped pattern allow + global destination-only allow
            ("widget.beta ok", None, Some("me/app"), None, 0),
            ("widget.beta ok", None, Some("other/app"), None, 1),
            ("acme and _edge", None, Some("private/vault"), None, 0),
            // scratch_cwd allow matching vs sibling prefix with invalid mixed clause
            ("soloterm", None, None, Some(&canon_sub), 0),
            ("soloterm", None, None, Some(&canon_team2), 1),
        ];

        let normal_list = build_list();
        assert!(normal_list.compiled().term_set.is_some());

        // Exercise `term_set: None` fallback alongside an uncompilable per-term
        // pattern slot (`"("`), verifying graceful skip and identical verdicts.
        let mut fallback_list = build_list();
        fallback_list.terms.push(IdentityTerm {
            id: "T_BAD".into(),
            term: String::new(),
            class: None,
            allow: Vec::new(),
        });
        let mut fb_compiled = Compiled {
            terms: fallback_list
                .terms
                .iter()
                .map(|t| LazyRegex::new(term_pattern(&t.term)))
                .collect(),
            dotted_terms: fallback_list
                .terms
                .iter()
                .map(|t| LazyRegex::new(dotted_pattern(&t.term)))
                .collect(),
            term_set: None,
            set_to_term: Vec::new(),
            term_allows: fallback_list
                .terms
                .iter()
                .map(|t| compile_allows(&t.allow))
                .collect(),
            global_allows: compile_allows(&fallback_list.allow),
        };
        if let Some(last) = fb_compiled.terms.last_mut() {
            *last = LazyRegex::new(Some("(".into()));
        }
        fallback_list.compiled.set(fb_compiled).unwrap();
        assert!(fallback_list.compiled().term_set.is_none());

        test_seam::with_account_home(dir.path(), || {
            for (label, list) in [("set", &normal_list), ("fallback", &fallback_list)] {
                let eager = EagerReference::new(list);
                for &(text, fp, dest, scwd, expected_every_len) in cases {
                    let got_every = scan_every_term_in(text, list, fp, dest, scwd);
                    let want_every = eager.scan_every(text, fp, dest, scwd);
                    assert_eq!(
                        got_every, want_every,
                        "[{label}] scan_every_term_in parity failed on {text:?} fp={fp:?} dest={dest:?}"
                    );
                    assert_eq!(
                        got_every.len(),
                        expected_every_len,
                        "[{label}] unexpected hit count on {text:?} fp={fp:?} dest={dest:?}: {got_every:?}"
                    );

                    let got_public = scan_identity_in(text, list, fp, dest, scwd);
                    let want_public: Vec<_> =
                        want_every.into_iter().filter(|h| !h.repeat).collect();
                    assert_eq!(
                        got_public, want_public,
                        "[{label}] scan_identity_in parity failed on {text:?}"
                    );
                }
            }
        });
    }
}
