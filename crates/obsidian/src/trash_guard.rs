//! Redirect destructive commands and file-tool deletions inside an Obsidian
//! vault to `.trash/`.
//!
//! Obsidian has a built-in `.trash/` recycle bin. Deleting or truncating vault
//! files with `rm`, `unlink`, `shred`, `truncate`, or `find … -delete` bypasses
//! it and loses recoverability. This guard blocks those commands inside the
//! vault directory and suggests `mv` to `.trash/` instead.
//!
//! It blocks only a deletion it read exactly (cadence-ecosystem ADR-0046,
//! cameronsjo/cadence-hooks#1638): a literal path in the vault or a parent of
//! it, a relative glob or a `find` start path in the vault, or a word whose
//! literal part is already in the vault. A variable, `xargs` input, what a
//! substitution prints, and a relative path after a directory change it cannot
//! follow are passed over, and what else the command runs is not judged.

use cadence_hooks_core::shell::{
    COMMAND_RUNNERS, UNRESOLVABLE_DIR, child_scripts, clobber_redirect_targets, command_segments,
    command_word, executable_tokens, executable_tokens_marked, git_rm_exemption_is_trusted,
    git_rm_is_dry_run, git_rm_keeps_the_tree, is_assignment_word, looks_absolute,
    peel_command_runners, redirect_operator_span, segment_scripts, segment_work_dirs,
    skip_git_global_options, strip_verbatim_prefix, substitution_bodies, tokenize,
};
use cadence_hooks_core::{Check, CheckResult, HookInput, normalize_path};

/// Verbs that delete or zero the file they are handed.
const DESTRUCTIVE_VERBS: &[&str] = &["rm", "unlink", "shred", "truncate"];

/// `find` actions that name a second executable position.
const EXEC_ACTIONS: &[&str] = &["-exec", "-execdir", "-ok", "-okdir"];

/// How far the scan follows a command that runs another command it carries as
/// an operand (`eval …`, `find … -exec sh -c '…'`). Bounded for the same
/// reason `command_segments` bounds wrapper nesting: a self-referential
/// spelling must not recurse without end.
const MAX_NESTED_DEPTH: usize = 3;

thread_local! {
    static RESCAN_LEFT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Bytes the `eval`/`coproc`/`find -exec` re-scans of one judgement may read
/// again (cameronsjo/cadence-hooks#1266 review C3). Each re-scan runs the
/// whole `command_segments` walk on its operand, and a flood of
/// `$(eval `/`<(eval ` lists that walk's segments by the dozen, each most of
/// the command: re-reading every one cost 14–20 s at 200 KB, past the hook
/// deadline, which fails open. A fixed allowance, not one per byte of the
/// command: one re-scan of a 200 KB operand alone is most of the deadline.
const RESCAN_ALLOWANCE: usize = 64 * 1024;

thread_local! {
    static JUDGED_SEGMENTS: std::cell::RefCell<Option<(String, std::rc::Rc<Vec<String>>)>> =
        const { std::cell::RefCell::new(None) };
}

/// [`command_segments`] of `command`, read once per judgement: the operand
/// walk and the redirect check ask for the same walk, which on a 200 KB flood
/// is most of the deadline (cameronsjo/cadence-hooks#1266 review C3). Only the command
/// being judged is kept, and only while a [`RescanBudget`] is armed.
fn segments_of(command: &str) -> std::rc::Rc<Vec<String>> {
    let cached = JUDGED_SEGMENTS.with(|judged| {
        judged
            .borrow()
            .as_ref()
            .filter(|(text, _)| text == command)
            .map(|(_, segments)| segments.clone())
    });
    if let Some(segments) = cached {
        return segments;
    }
    let segments = std::rc::Rc::new(command_segments(command));
    let armed = RESCAN_LEFT.with(|left| left.get().is_some());
    JUDGED_SEGMENTS.with(|judged| {
        let mut judged = judged.borrow_mut();
        if armed && judged.is_none() {
            *judged = Some((command.to_string(), segments.clone()));
        }
    });
    segments
}

/// The re-scan allowance for one judgement, cleared when dropped.
struct RescanBudget;

impl RescanBudget {
    fn arm() -> RescanBudget {
        RESCAN_LEFT.with(|left| left.set(Some(RESCAN_ALLOWANCE)));
        JUDGED_SEGMENTS.with(|judged| *judged.borrow_mut() = None);
        RescanBudget
    }
}

impl Drop for RescanBudget {
    fn drop(&mut self) {
        RESCAN_LEFT.with(|left| left.set(None));
        JUDGED_SEGMENTS.with(|judged| *judged.borrow_mut() = None);
    }
}

/// Charge a re-scan of `text`; `false` when it does not fit, and the text is
/// then left unread. Unarmed, every re-scan fits.
fn rescan(text: &str) -> bool {
    RESCAN_LEFT.with(|left| match left.get() {
        None => true,
        Some(have) if have >= text.len() => {
            left.set(Some(have - text.len()));
            true
        }
        Some(_) => {
            left.set(Some(0));
            false
        }
    })
}

/// Substrings one of which any text that deletes something holds.
const DELETING_SPELLINGS: &[&str] = &[
    "rm", "unlink", "shred", "truncate", "find", "git", "-delete", ">",
];

/// Does the command hold a run of `eval` words longer than
/// [`MAX_NESTED_DEPTH`]? The walk gives up on such a nest, and expanding it
/// costs seconds per thousand words (`eval ` × 30,000 took 27.7 s), so the
/// command is not read at all.
fn is_eval_flood(command: &str) -> bool {
    let mut run = 0;
    command.split_whitespace().any(|word| {
        run = if word == "eval" { run + 1 } else { 0 };
        run > MAX_NESTED_DEPTH
    })
}

/// True when the command at the head of an already-peeled `argv` deletes or
/// zeroes the file it is handed.
///
/// `git rm` is judged as `rm` — it deletes the working-tree file the same way.
/// Same alias, same case-SENSITIVE subcommand spelling, as
/// `prevent_secret_writes::writer_targets`. `git`'s global options sit between
/// the verb and the subcommand, so `git -C . rm note.md` is read past them
/// rather than resolving its subcommand to `-C` (#528 review I2). A `git rm`
/// A `git rm` that is told `--cached` ([`git_rm_keeps_the_tree`]) or is a dry
/// run (`-n` / `--dry-run`, [`git_rm_is_dry_run`]) deletes nothing from disk;
/// `writer_targets` reads both through the same core tests (#1535, #1556,
/// #1557). That reading counts only when `exemption_is_trusted`, which callers
/// take from [`git_rm_exemption_is_trusted`]: a plain command with no `xargs`
/// in front. Anything else is read as a deletion (cadence-hooks#1583 review).
fn head_deletes(argv: &[String], exemption_is_trusted: bool) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let verb = command_word(first);
    DESTRUCTIVE_VERBS.contains(&verb.as_ref())
        || (verb == "git"
            && skip_git_global_options(&argv[1..])
                .split_first()
                .is_some_and(|(sub, rest)| {
                    sub == "rm"
                        && !(exemption_is_trusted
                            && (git_rm_keeps_the_tree(rest) || git_rm_is_dry_run(rest)))
                }))
}

/// [`git_rm_exemption_is_trusted`] for a segment whose peeled `argv` is a
/// suffix of its `tokens`.
fn segment_cached_is_trusted(segment: &str, tokens: &[String], argv: &[String]) -> bool {
    git_rm_exemption_is_trusted(segment, &tokens[..tokens.len() - argv.len()])
}

/// The command a `coproc` runs, given the `argv` that starts with `coproc`
/// (cadence-hooks#546). `coproc [NAME] command`: bash reads NAME only when the
/// command is a compound one (`{`, `(`, a loop or conditional keyword), so a
/// bare `coproc rm note.md` runs `rm` and `rm` is not a name. `None` when
/// nothing follows.
///
/// **Documented limit, not a bug:** a verb PRODUCED by a substitution in command
/// position is unknowable without running it, so this guard does not judge it
/// (`$(which rm) note.md`). Fail-closed on every unresolvable command word
/// would block `$EDITOR note.md`; the operator ruled (#546, option b) to leave
/// that shape and say so. A literal `echo`/`printf` is the exception: it is
/// read as the text it prints, so `$(echo rm) note.md` is judged as `rm
/// note.md` (cadence-hooks#1142).
fn coproc_command(argv: &[String]) -> Option<&[String]> {
    const COMPOUND_STARTS: &[&str] = &[
        "{", "(", "((", "[[", "if", "while", "until", "for", "select", "case",
    ];
    let rest = argv.get(1..).filter(|rest| !rest.is_empty())?;
    let is_name = |word: &str| {
        !word.is_empty()
            && !word.starts_with(|c: char| c.is_ascii_digit())
            && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let rest = match rest {
        [name, next, ..] if is_name(name) && COMPOUND_STARTS.contains(&next.as_str()) => &rest[1..],
        _ => rest,
    };
    Some(peel_command_runners(rest))
}

/// Filesystem existence probe for the redirect-truncation check. Injected so
/// the guard stays a pure function over fake paths in tests (#192): a `>`
/// redirect truncates only a file that ALREADY exists — distinguishing
/// truncate from benign new-file creation needs one stat at check time.
pub trait FileMeta {
    /// True iff `path` names an existing file (symlinks resolved by the real
    /// impl; the fake decides its own semantics).
    fn exists(&self, path: &str) -> bool;

    /// The physical location of an absolute, `..`-free `path`: its longest
    /// existing ancestor with every symlink resolved, plus the not-yet-existing
    /// tail. `None` when nothing can be resolved. Only ever used to ADD a
    /// block — an operand that looks outside the vault but physically lands
    /// in it (`/tmp/link-to-vault/note.md`) — so the default of "no physical
    /// view" keeps the lexical verdict (cadence-hooks#839).
    fn physical(&self, _path: &str) -> Option<String> {
        None
    }

    /// The canonical form of an EXISTING directory `path`, symlinks resolved and
    /// any Windows verbatim prefix stripped; `None` when it does not exist. One
    /// call is one `canonicalize`, which the caller budgets (cadence-hooks#1171).
    fn canonical_dir(&self, _path: &str) -> Option<String> {
        None
    }

    /// True iff `path` is an existing directory (symlinks followed). The
    /// default, no directory, reads a `cd` as one that failed and left the
    /// shell where it was.
    fn is_dir(&self, _path: &str) -> bool {
        false
    }
}

/// Production impl over `std::fs`. Uses `symlink_metadata(...).is_ok()` — a
/// broken symlink still "exists" as a dir entry a `>` would clobber.
pub struct RealFs;
impl FileMeta for RealFs {
    fn exists(&self, path: &str) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }

    fn is_dir(&self, path: &str) -> bool {
        std::path::Path::new(path).is_dir()
    }

    fn physical(&self, path: &str) -> Option<String> {
        let path = std::path::Path::new(path);
        if let Ok(resolved) = std::fs::canonicalize(path) {
            return Some(normalize_path(&strip_verbatim_prefix(
                &resolved.to_string_lossy(),
            )));
        }
        // Find the longest existing prefix by binary search — existence is
        // monotone along the prefix chain — and resolve it once. A per-step
        // walk costs a full-path lookup per component, quadratic in depth:
        // 64 operands 1000 directories deep took 4.6 s that way.
        let components: Vec<_> = path.components().collect();
        let prefix = |n: usize| components[..n].iter().collect::<std::path::PathBuf>();
        let (mut lo, mut hi) = (0, components.len());
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if std::fs::symlink_metadata(prefix(mid)).is_ok() {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        let mut resolved = canonicalize_or_parent(&prefix(lo))?;
        resolved.extend(&components[lo..]);
        Some(normalize_path(&strip_verbatim_prefix(
            &resolved.to_string_lossy(),
        )))
    }

    fn canonical_dir(&self, path: &str) -> Option<String> {
        let resolved = std::fs::canonicalize(path).ok()?;
        Some(normalize_path(&strip_verbatim_prefix(
            &resolved.to_string_lossy(),
        )))
    }
}

/// Canonicalize an existing path; a dangling symlink, which does not, resolves
/// through its parent and keeps its own name.
fn canonicalize_or_parent(path: &std::path::Path) -> Option<std::path::PathBuf> {
    if let Ok(resolved) = std::fs::canonicalize(path) {
        return Some(resolved);
    }
    let mut parent = std::fs::canonicalize(path.parent()?).ok()?;
    parent.push(path.file_name()?);
    Some(parent)
}

/// Split an absolute path into its root prefix (`"/"` or a Windows drive
/// prefix like `"C:/"`) and the segment body after it. Empty prefix means the
/// path wasn't recognized as absolute (shouldn't happen for callers here,
/// since `resolve_in_vault` always joins onto an absolute `cwd`/`vault`).
fn split_absolute_prefix(path: &str) -> (&str, &str) {
    if let Some(rest) = path.strip_prefix('/') {
        return ("/", rest);
    }
    let b = path.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/' {
        return (&path[..3], &path[3..]);
    }
    ("", path)
}

/// Lexically collapse `.`/`..` segments in an absolute path — a string
/// operation, not a filesystem canonicalization, since a redirect target may
/// not exist yet. `..` pops the last real segment; a `..` with nothing to pop
/// (already at root) is dropped rather than climbing above root. This runs
/// BEFORE the vault-prefix membership test so a climb like
/// `cwd=/home/user, target=../../vault/note.md` resolves to `/vault/note.md`
/// instead of string-testing a literal `/home/user/../../vault/note.md`,
/// which would never match the `/vault/` prefix even though the shell lands
/// inside the vault (#192 F4/F7).
fn collapse_dots(path: &str) -> String {
    let (prefix, body) = split_absolute_prefix(path);
    let mut segments: Vec<&str> = Vec::new();
    for seg in body.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    format!("{prefix}{}", segments.join("/"))
}

/// Resolve a redirect target against `cwd`, returning its normalized,
/// dot-collapsed absolute path when that path falls inside `vault` (both
/// already normalized by the caller). A relative target resolves under
/// `cwd`, matching shell redirect semantics; an absolute target is checked
/// directly. `..`/`.` segments are lexically collapsed before the
/// vault-prefix test (#192 F4) — otherwise a climb-back-in (`../../vault/x`)
/// or climb-out (`../../../etc/passwd`) mis-resolves against the raw string.
/// Returns `None` when the collapsed path is outside the vault.
fn resolve_in_vault(target: &str, cwd: &str, vault: &str, vault_prefix: &str) -> Option<String> {
    let target = normalize_path(target);
    let resolved = if looks_absolute(&target) {
        target
    } else {
        normalize_path(&format!("{cwd}/{target}"))
    };
    let resolved = collapse_dots(&resolved);
    if resolved == vault || resolved.starts_with(vault_prefix) {
        Some(resolved)
    } else {
        None
    }
}

/// Longest operand resolved through symlinks, `PATH_MAX`: the kernel refuses a
/// longer path, and the lookup costs one step per component. A longer one is
/// judged by its text alone.
const MAX_OPERAND_LEN: usize = 4096;

/// Deepest operand resolved through symlinks. `realpath`
/// costs a lookup of every prefix, quadratic in depth, and an existing tree
/// 1000 directories deep took 0.57 s for 8 operands; anything deeper than this
/// is judged by its text alone.
const MAX_OPERAND_DEPTH: usize = 64;

/// Longest command read a second time, segment by segment, to follow its
/// directory changes. Past this a relative operand beside one is unread.
const MAX_JUDGED_COMMAND_LEN: usize = 64 * 1024;

/// Most segments [`Reading::place`] reads, for the same reason: every
/// `eval`/`find` segment is re-scanned, and a 200 KB chain of them came within
/// 0.05 s of the hook deadline.
const MAX_JUDGED_SEGMENTS: usize = 256;

/// True when `path` (normalized, absolute) is the vault, sits inside it, or
/// is one of its ancestors — `rm -r /home/me` deletes a vault under it just
/// as surely as `rm /vault/note.md` does.
fn touches_vault(path: &str, vault: &str) -> bool {
    let vault_prefix = format!("{vault}/");
    path == vault
        || path.starts_with(&vault_prefix)
        || path.ends_with('/')
        || vault.starts_with(&format!("{path}/"))
}

/// Verbs that run a command string they were handed in a child of their own: a
/// shell's `-c`, `env -S`, `script -c`, `flock`, `watch`, and `su`/`runuser`.
/// These are the wrappers core reads a script out of ([`segment_scripts`]) that
/// are not also a deletion or a re-pointing shape: `find -exec`, `git`, `tmux`,
/// `eval` and `trap` are left out. What the wrapper does with its own file
/// operands (`script`'s typescript, `flock`'s lock file) is not judged.
const SCRIPT_WRAPPERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "env", "script", "flock", "watch", "su", "runuser",
];

/// Does a wrapper segment start its script somewhere other than where the
/// segment runs, by an option of the wrapper or of a runner in front of it?
/// `env -C <dir>` and `sudo -D <dir>` (each also `--chdir`) move to the
/// directory they name, and a login (`su -`, `su -l`, `runuser -l`,
/// `sudo -i`) moves to the target user's home. The directory walk places a
/// wrapper's script where the wrapper starts, so a relative operand behind one
/// that moves is left unread.
///
/// Each runner's options are read as that runner's (`sudo -u me env -i`
/// does not log in), and a short cluster ends at a flag that takes a value or
/// is not the tool's own, so `sudo -uadmin` and `su -s/usr/local/bin/zsh` are not read as `-i` or
/// `-l`. A login shell (`bash -lc`, `sh -l -c`) and a cleared environment
/// (`env -i`) stay where they started and are not moves, and the wrapper's
/// own options end at `--`, so `runuser -u me -- bash -lc '…'` is not either.
fn moves_by_option(tokens: &[String], argv: &[String]) -> bool {
    let mut runner = None;
    for token in &tokens[..tokens.len() - argv.len()] {
        let word = command_word(token);
        if !token.starts_with('-') && COMMAND_RUNNERS.contains(&word.as_ref()) {
            runner = Some(word);
        } else if runner
            .as_deref()
            .is_some_and(|tool| option_moves(tool, token))
        {
            return true;
        }
    }
    let Some(verb) = argv.first() else {
        return false;
    };
    let verb = command_word(verb);
    argv[1..]
        .iter()
        .take_while(|word| *word != "--")
        .any(|word| option_moves(&verb, word))
}

/// Does `word`, one option word handed to `tool`, change the directory the
/// command runs in ([`moves_by_option`])?
fn option_moves(tool: &str, word: &str) -> bool {
    // Per tool: the short flags that move, the ones that take no value and do
    // not (any other flag takes the rest of the cluster as its value, or
    // belongs to the command the tool runs, as `find`'s `-delete` does), and
    // the long options that move.
    let (moving, plain, long): (&str, &str, &[&str]) = match tool {
        "env" => ("C", "i0v", &["--chdir"]),
        "sudo" => ("iD", "ABbEeHKklNnPSsVv", &["--login", "--chdir"]),
        "su" | "runuser" => ("l", "fmpPT", &["--login"]),
        _ => return false,
    };
    if word == "-" {
        // `su -` logs in; `env -` is `env -i`.
        return tool != "env";
    }
    if word.starts_with("--") {
        let name = word.split_once('=').map_or(word, |(name, _)| name);
        return long.contains(&name);
    }
    let Some(cluster) = word.strip_prefix('-') else {
        return false;
    };
    for flag in cluster.chars() {
        if moving.contains(flag) {
            return true;
        }
        if !plain.contains(flag) {
            return false;
        }
    }
    false
}

/// One operand of a deletion, as written.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Operand {
    text: String,
    /// The command acts on what a symlink points at rather than on the link:
    /// `truncate` and `shred`, or a path written with a trailing slash.
    follows_link: bool,
    /// The `.` a `find` with no start path starts at.
    implied: bool,
    /// Counts only when read from a directory in the vault ([`find_start_paths`]).
    only_in_vault: bool,
}

impl Operand {
    /// Is this a path that depends on the directory the command runs in?
    fn is_relative(&self) -> bool {
        !looks_absolute(&self.text) && !self.text.starts_with(['~', '$', '`'])
    }

    /// The same operand read from `dir`.
    fn under(&self, dir: &str) -> Operand {
        Operand {
            text: format!("{dir}/{}", self.text),
            ..self.clone()
        }
    }
}

/// What every step of one judgement reads but never changes.
struct Reading<'a> {
    /// The command as typed.
    command: &'a str,
    /// Where the shell starts, the vault (both normalized), and the home.
    cwd: &'a str,
    vault: &'a str,
    home: Option<&'a str>,
    /// Does the shell start inside the vault?
    from_vault: bool,
    meta: &'a dyn FileMeta,
    /// The command without its quotes, made on first use.
    unquoted: std::cell::OnceCell<String>,
}

impl Reading<'_> {
    /// Collect the path operands of every deletion in `command`: a deleting
    /// verb at the head of a segment, a `find` that deletes, and the scripts
    /// an `eval`, a `coproc` or a `find -exec sh -c` runs. Only a word a
    /// deletion is handed is listed. Words the text does not show (`xargs`
    /// input, what a `$(…)` prints) are not, and a relative word behind an
    /// option that changes directory (`env -C`, `sudo -i`) is left out: the
    /// guard does not know where it lands.
    fn deletion_operands(&self, command: &str, depth: usize, out: &mut Vec<Operand>) {
        for segment in segments_of(command).iter() {
            let (tokens, unquoted_prefix_lens) = executable_tokens_marked(segment);
            let argv = peel_command_runners(&tokens);
            let Some(first) = argv.first() else {
                continue;
            };
            let head = tokens.len() - argv.len();
            let lens = &unquoted_prefix_lens[head..];
            let verb = command_word(first);
            if head_deletes(argv, segment_cached_is_trusted(segment, &tokens, argv)) {
                let mut found = Vec::new();
                self.verb_operands(argv, lens, &mut found);
                if moves_by_option(&tokens, argv) {
                    found.retain(|operand| !operand.is_relative());
                }
                if let Some(stand_in) = xargs_stand_in(&tokens[..head]) {
                    // The rest of the word is unread, as after a variable.
                    for operand in &mut found {
                        if let Some(at) = operand.text.find(&stand_in) {
                            operand.text.replace_range(at.., "$");
                        }
                    }
                }
                out.append(&mut found);
            } else if verb == "find" {
                self.find_operands(argv, lens, depth, out);
            } else if depth < MAX_NESTED_DEPTH && argv.len() > 1 {
                let scripts = match verb.as_ref() {
                    "eval" => vec![argv[1..].join(" ")],
                    "coproc" => {
                        let run = coproc_command(argv).unwrap_or_default();
                        let mut scripts = child_scripts(run, "");
                        scripts.push(run.join(" "));
                        scripts
                    }
                    _ => continue,
                };
                for script in scripts.iter().filter(|script| rescan(script)) {
                    self.deletion_operands(script, depth + 1, out);
                }
            }
        }
    }

    /// The operands of a deleting verb at the head of `argv`. A `git -C <dir>
    /// rm` reads its relative pathspecs from `<dir>`.
    fn verb_operands(&self, argv: &[String], lens: &[usize], out: &mut Vec<Operand>) {
        let verb = command_word(&argv[0]);
        if verb != "git" {
            collect_operands(argv, lens, 1, &verb, out);
            return;
        }
        let rest = skip_git_global_options(&argv[1..]);
        let subcommand = argv.len() - rest.len();
        let mut found = Vec::new();
        collect_operands(argv, lens, subcommand + 1, &verb, &mut found);
        // From outside the vault a directory is followed only where the
        // command spells the vault out, so no new shape blocks there.
        if let Some(dir) = git_start_dir(&argv[1..subcommand])
            && (self.from_vault
                || (inside(&normalize_path(&dir), self.vault)
                    && tokenize(self.command).contains(&dir)))
        {
            for operand in &mut found {
                if operand.is_relative() {
                    *operand = operand.under(&dir);
                }
            }
        }
        out.append(&mut found);
    }

    /// The operands of a `find`: its start paths when it deletes what it
    /// finds (`-delete`, or an exec action that deletes), and the literal
    /// paths a deleting action names itself.
    fn find_operands(&self, argv: &[String], lens: &[usize], depth: usize, out: &mut Vec<Operand>) {
        let mut deletes = argv.iter().any(|t| t == "-delete");
        let mut named = Vec::new();
        for (at, token) in argv.iter().enumerate() {
            if !EXEC_ACTIONS.contains(&token.as_str()) {
                continue;
            }
            // The action's argument list is an executable position like any
            // other, so it gets the same peel the segment head gets.
            let action = &argv[at + 1..];
            // A `\;` that ends the segment is cut to its backslash.
            let end = action
                .iter()
                .enumerate()
                .position(|(i, t)| {
                    matches!(t.as_str(), ";" | "\\;" | "+")
                        || (t == "\\" && i + 1 == action.len())
                        || EXEC_ACTIONS.contains(&t.as_str())
                })
                .unwrap_or(action.len());
            let peeled = peel_command_runners(&action[..end]);
            if head_deletes(peeled, false) {
                deletes = true;
                let from = at + 1 + end - peeled.len();
                self.verb_operands(peeled, &lens[from..from + peeled.len()], &mut named);
            } else if depth < MAX_NESTED_DEPTH {
                for script in child_scripts(peeled, "") {
                    if rescan(&script) {
                        let before = named.len();
                        self.deletion_operands(&script, depth + 1, &mut named);
                        deletes |= named.len() > before;
                    }
                }
            }
        }
        if !deletes {
            return;
        }
        // `{}` is a path under the start paths, which are judged themselves.
        named.retain(|operand| !operand.text.contains("{}"));
        out.append(&mut named);
        find_start_paths(argv, lens, self, out);
    }

    /// Does `operand`, read from `dir`, name the vault, something in it, or a
    /// parent of it?
    ///
    /// - A word with a variable or a substitution in it counts only when the
    ///   literal part before it is already in the vault (`/vault/notes/$f`).
    /// - A word with a glob counts when it can match the vault, something in
    ///   it or a parent of it ([`glob_reaches`]). From inside the vault the
    ///   directory in front of the glob is also read in its canonical form;
    ///   from outside it that was never judged.
    /// - A literal path is read as text, then through its canonical parent, so
    ///   `rm /outside/link/x` lands in the vault while `rm /outside/link`
    ///   (removing only the link) does not. Past `links`' budget only the
    ///   text is read.
    /// - From inside the vault a backslash is also read as the shell drops it,
    ///   so `rm /home/me/My\ Vault/x.md` names the vault.
    fn touches(&self, operand: &Operand, dir: &str, links: &mut Links) -> bool {
        let text = operand.text.as_str();
        // An empty word names no file. `find … -exec rm {} \;` is also listed
        // as `rm '{}' ''`, the `''` being what is left of its `\;`.
        if text.is_empty() || operand.only_in_vault && !inside(dir, self.vault) {
            return false;
        }
        if self.from_vault && text.contains('\\') {
            let unescaped = Operand {
                text: text.replace('\\', ""),
                ..operand.clone()
            };
            if self.touches(&unescaped, dir, links) {
                return true;
            }
        }
        // `{}` is what `xargs` or `find` fills in. A relative word in front of
        // it is not judged: `find -execdir rm ./{}` runs where the match is.
        if let Some(at) = text.find("{}") {
            if operand.is_relative() {
                return false;
            }
            let filled = Operand {
                text: format!("{}$", &text[..at]),
                ..operand.clone()
            };
            return self.touches(&filled, dir, links);
        }
        // A bare `*` or `find` in a parent of the vault reaches it. Where the
        // shell itself started in that parent, neither was ever judged.
        let reads_parent = self.from_vault || *dir != *self.cwd;
        if operand.implied {
            return inside(dir, self.vault)
                && (self.from_vault || dir == self.cwd || self.command.contains(dir))
                || self.from_vault && touches_vault(dir, self.vault);
        }
        if let Some(at) = text.find(GLOB_CHARS) {
            let prefix = &text[..at];
            // From outside the vault a glob with a backslash (`~/My\ *`) is read
            // unescaped only where the part before the backslash already leads
            // to the vault, so no new path blocks there.
            if !self.from_vault && text.contains('\\') {
                let leads = resolve_operand(prefix, dir, self.home).is_some_and(|literal| {
                    self.vault.starts_with(&literal) || touches_vault(&literal, self.vault)
                });
                let unescaped = Operand {
                    text: text.replace('\\', ""),
                    ..operand.clone()
                };
                return leads && self.touches(&unescaped, dir, links);
            }
            let is_variable = text[at..].starts_with(['$', '`']) || !self.typed_glob(&text[at..]);
            if is_variable {
                return !prefix.is_empty()
                    && resolve_operand(prefix, dir, self.home)
                        .is_some_and(|literal| inside(&literal, self.vault));
            }
            let (parent, pattern) = match prefix.rfind('/') {
                Some(0) => ("/", &text[1..]),
                Some(slash) => (&text[..slash], &text[slash + 1..]),
                None if inside(dir, self.vault) => return true,
                None if prefix.is_empty() && !reads_parent => return false,
                None => (".", text),
            };
            let parent = if normalize_path(parent).is_empty() {
                Some(String::new())
            } else {
                resolve_operand(parent, dir, self.home)
            };
            return parent.is_some_and(|parent| {
                glob_reaches(pattern, &parent, self.vault)
                    || self.from_vault && links.lead_glob_into_vault(pattern, &parent, self)
            });
        }
        let Some(path) = resolve_operand(text, dir, self.home) else {
            return false;
        };
        touches_vault(&path, self.vault)
            || links.lead_into_vault(&path, operand.follows_link && self.from_vault, self)
    }

    /// Did the command type this glob (`glob` starts at it)? [`command_segments`]
    /// also lists a substitution's value as a `*`, so
    /// `"$(git rev-parse --show-toplevel)/build"` reads as `*/build` too. Such a
    /// `*` and the character after it are nowhere in the command's text.
    fn typed_glob(&self, glob: &str) -> bool {
        if !glob.starts_with('*') || !(self.command.contains("$(") || self.command.contains('`')) {
            return true;
        }
        let unquoted = self
            .unquoted
            .get_or_init(|| self.command.replace(['"', '\''], ""));
        let start: String = glob.chars().take(2).collect();
        unquoted.contains(&start) || unquoted.contains("*{")
    }

    /// Does any deletion in the command name the vault, something in it, or a
    /// parent of it? Only what the guard read exactly counts: an operand it
    /// cannot read, or cannot place, is passed over (cadence-ecosystem
    /// ADR-0046, cameronsjo/cadence-hooks#1638).
    fn deletes_in_vault(&self) -> bool {
        // `$OBSIDIAN_VAULT` and `$HOME` read as the values the guard holds.
        let text = with_known_dirs(self.command, self.vault, self.home, self.from_vault);
        let mut operands = Vec::new();
        self.deletion_operands(&text, 0, &mut operands);
        if operands.is_empty() {
            return false;
        }
        // An operand a directory change moved is judged where it lands, and no
        // longer in `cwd` (cameronsjo/cadence-hooks#1271).
        let mut placed = Placed::default();
        if text.len() <= MAX_JUDGED_COMMAND_LEN {
            let start = Start {
                base: self.cwd,
                assigned: Assigned::default(),
                may_have_made_a_dir: false,
                read_in: self.cwd,
            };
            self.place(&text, &start, 0, &mut placed);
        } else {
            placed.is_partial = may_move_directory(&text);
        }
        if placed.is_partial && self.from_vault {
            // Too much to place: a relative operand may land anywhere.
            operands.retain(|operand| !operand.is_relative());
        }
        if !placed.lifted_everywhere.is_empty() {
            let mut stayed = Vec::new();
            for segment in &placed.stayed {
                self.deletion_operands(segment, 0, &mut stayed);
            }
            operands.retain(|operand| {
                stayed.contains(operand) || !placed.lifted_everywhere.contains(operand)
            });
        }
        for operand in &placed.lifted {
            if let Some(at) = operands.iter().position(|o| o == operand) {
                operands.remove(at);
            }
        }
        let mut links = Links::default();
        operands
            .iter()
            .any(|operand| self.touches(operand, self.cwd, &mut links))
            || placed
                .judged
                .iter()
                .any(|(operand, dir)| self.touches(operand, dir, &mut links))
    }

    /// Find each deletion in `script` that a directory change earlier in it
    /// moved, and where it lands.
    ///
    /// - **Top level and `( … )`**: [`segment_work_dirs`] places each segment,
    ///   a subshell's `cd` ending at its `)`.
    /// - **`$( … )`, backtick and `<( … )` bodies** are placed as scripts of
    ///   their own, so a `cd` in one moves only its own deletions.
    /// - **Wrapper scripts** (`sh -c 'cd /tmp && rm x'`) are placed the same
    ///   way, only with the shell starting in the vault: from outside it a
    ///   deletion after such a `cd` was never judged.
    ///
    /// A segment that may run in several directories, or in one the walk
    /// cannot name (`cd "$D"`, `cd -`, a `cd` in an `if`), leaves its relative
    /// operands unread, unless every directory it may run in is in the vault.
    fn place(&self, script: &str, start: &Start, depth: usize, out: &mut Placed) {
        let follows = may_move_directory(script);
        if !follows && !self.from_vault {
            return;
        }
        let mut located = segment_work_dirs(script, start.base);
        if !follows {
            // The walk also leaves the directory unnamed after a command word
            // only an expansion names (`"$PY" x.py; rm note.md`). With no
            // directory change in the text, the shell is read as staying put.
            located.dedup_by(|a, b| a.raw == b.raw);
            for segment in &mut located {
                segment.dir = start.base.into();
            }
        }
        let moved = located.iter().any(|segment| *segment.dir != *start.base);
        let mut assigned = start.assigned.clone();
        // Did a command run that could have made a directory that is not
        // there yet (`mkdir -p /tmp/d && cd /tmp/d`)?
        let mut may_have_made_a_dir = start.may_have_made_a_dir;
        // The walk lists a segment once per directory it may run in, one after
        // the other.
        for group in located.chunk_by(|a, b| a.raw == b.raw) {
            let raw = &group[0].raw;
            let mut assigns_output = false;
            if let Some((names, text)) = assignment_prefix(raw) {
                assigned.0.push((names, text));
                // `out=$(rm -v x)` assigns and deletes.
                assigns_output = raw.contains(['$', '`']);
                if !assigns_output {
                    continue;
                }
            }
            let tokens = executable_tokens(raw);
            let argv = peel_command_runners(&tokens);
            let verb = argv.first().map(|first| command_word(first));
            let is_move = matches!(verb.as_deref(), Some("cd" | "pushd" | "popd") | None);
            let made_a_dir_before = may_have_made_a_dir;
            may_have_made_a_dir |= !is_move && may_make_a_dir(argv);
            if !DELETING_SPELLINGS
                .iter()
                .any(|spelling| raw.contains(spelling))
            {
                continue;
            }
            out.read += 1;
            if out.read > MAX_JUDGED_SEGMENTS {
                out.is_partial |= follows;
                return;
            }
            let dir = collapse_dots(&normalize_path(&group[0].dir));
            // The same text twice in a row is one group, listed for each run.
            let dirs: std::collections::HashSet<_> = group.iter().map(|s| &s.dir).collect();
            let runs = group.len() / dirs.len();
            let one_dir = dirs.len() == 1;
            let unread = !one_dir
                && !group
                    .iter()
                    .all(|segment| inside(&normalize_path(&segment.dir), self.vault))
                || *group[0].dir == *UNRESOLVABLE_DIR;

            let is_wrapper = verb
                .as_deref()
                .is_some_and(|verb| SCRIPT_WRAPPERS.contains(&verb));
            let wrapper_moves = is_wrapper && moves_by_option(&tokens, argv);
            if self.from_vault
                && is_wrapper
                && !unread
                && !wrapper_moves
                && depth < MAX_NESTED_DEPTH
            {
                let scripts = segment_scripts(raw);
                if !scripts.is_empty() {
                    for script in scripts.iter().filter(|script| rescan(script)) {
                        let start = Start {
                            base: &dir,
                            assigned: assigned.clone(),
                            may_have_made_a_dir: made_a_dir_before,
                            read_in: start.read_in,
                        };
                        self.place(script, &start, depth + 1, out);
                    }
                    continue;
                }
            }
            let text = format!("{}{raw}", assigned.in_front_of(raw));
            if *group[0].dir == *start.read_in && !unread && !wrapper_moves {
                out.stayed.push(text);
                continue;
            }
            // A `cd` into a directory that is not there fails and leaves the
            // shell where it was, so the reading there stands too.
            let leaves_cwd = unread || wrapper_moves || made_a_dir_before || self.meta.is_dir(&dir);
            let mut operands = Vec::new();
            self.deletion_operands(&text, 0, &mut operands);
            for operand in operands.into_iter().filter(Operand::is_relative) {
                if !unread && !wrapper_moves {
                    out.judged.push((operand.clone(), dir.clone()));
                }
                if !leaves_cwd {
                    continue;
                }
                if assigns_output {
                    out.lifted_everywhere.push(operand);
                } else {
                    out.lifted.extend(std::iter::repeat_n(operand, runs));
                }
            }
        }
        if depth >= MAX_NESTED_DEPTH {
            return;
        }
        // Where a body starts is known only when nothing at this level moved.
        let base = if moved { UNRESOLVABLE_DIR } else { start.base };
        for body in substitution_bodies(script) {
            if !may_move_directory(&body)
                || !DELETING_SPELLINGS
                    .iter()
                    .any(|spelling| body.contains(spelling))
                || !out.bodies.insert(body.clone())
                || !rescan(&body)
            {
                continue;
            }
            let start = Start {
                base,
                assigned: assigned.clone(),
                may_have_made_a_dir,
                read_in: base,
            };
            let lifted = out.lifted.len();
            self.place(&body, &start, depth + 1, out);
            if moved {
                // The segment walk already lifted what this body holds.
                out.lifted.truncate(lifted);
            }
        }
    }
}

/// The segments of a script that only assign variables: the names each one
/// sets, and its text ([`assignment_prefix`]).
#[derive(Clone, Default)]
struct Assigned(Vec<(Vec<String>, String)>);

impl Assigned {
    /// The assignments whose variables `segment` may read, as text to put in
    /// front of it. Only those, so a long run of assignments is not read again
    /// for each deletion.
    fn in_front_of(&self, segment: &str) -> String {
        if !segment.contains('$') {
            return String::new();
        }
        self.0
            .iter()
            .filter(|(names, _)| names.iter().any(|name| segment.contains(name.as_str())))
            .map(|(_, text)| text.as_str())
            .collect()
    }
}

/// Where [`Reading::place`] starts a script.
struct Start<'a> {
    base: &'a str,
    /// The assignments made before it, so a variable in an operand resolves
    /// as it does in the whole command.
    assigned: Assigned,
    /// Did a command before it that could have made a directory run?
    may_have_made_a_dir: bool,
    /// The directory whose readings already stand, so a segment that runs
    /// there needs no second one.
    read_in: &'a str,
}

/// What [`Reading::place`] found.
#[derive(Default)]
struct Placed {
    /// Each placed relative operand, with the directory it is read from.
    judged: Vec<(Operand, String)>,
    /// Each operand no longer read from the starting directory, once per
    /// deletion that names it.
    lifted: Vec<Operand>,
    /// The same for a deletion in an assigned value (`out=$(rm x)`), which
    /// [`command_segments`] lists again wherever `$out` is read.
    lifted_everywhere: Vec<Operand>,
    /// The deleting segments that run where the shell started, as text.
    stayed: Vec<String>,
    /// Bodies already placed, so a body two readings list is lifted once.
    bodies: std::collections::HashSet<String>,
    /// Segments read, against [`MAX_JUDGED_SEGMENTS`].
    read: usize,
    /// Was some of the command left unplaced?
    is_partial: bool,
}

/// The symlink lookups of one judgement, against [`MAX_CANONICALIZE_CALLS`].
#[derive(Default)]
struct Links {
    calls: usize,
    canonical_vault: Option<Option<String>>,
}

impl Links {
    /// Charge `calls` lookups, and one more for the vault the first time;
    /// `false` when they do not fit.
    fn afford(&mut self, calls: usize, reading: &Reading) -> bool {
        self.calls += calls;
        if self.canonical_vault.is_none() {
            self.calls += 1;
            self.canonical_vault = Some(
                reading
                    .meta
                    .canonical_dir(reading.vault)
                    .map(|v| normalize_path(&v)),
            );
        }
        self.calls <= MAX_CANONICALIZE_CALLS
    }

    /// Does the glob `pattern` reach the vault from the canonical form of
    /// `parent`, the absolute directory in front of it (`""` for the root)?
    fn lead_glob_into_vault(&mut self, pattern: &str, parent: &str, reading: &Reading) -> bool {
        if !is_resolvable(parent) || !self.afford(1, reading) {
            return false;
        }
        let parent = if parent.is_empty() { "/" } else { parent };
        let Some(real) = reading.meta.canonical_dir(parent) else {
            return false;
        };
        let real = normalize_path(&real);
        let canonical_vault = self.canonical_vault.as_ref().and_then(Option::as_deref);
        [Some(reading.vault), canonical_vault]
            .into_iter()
            .flatten()
            .any(|vault| glob_reaches(pattern, &real, vault))
    }

    /// Does `path`, absolute and outside the vault as text, reach it through a
    /// symlinked parent, or, where `follow_last` is set, by being a link into
    /// it?
    fn lead_into_vault(&mut self, path: &str, follow_last: bool, reading: &Reading) -> bool {
        if !is_resolvable(path) {
            return false;
        }
        let Some((parent, name)) = path.rsplit_once('/') else {
            return false;
        };
        let parent = if parent.is_empty() { "/" } else { parent };
        if !self.afford(1 + usize::from(follow_last), reading) {
            return false;
        }
        let touches = |real: &str| {
            touches_vault(real, reading.vault)
                || self
                    .canonical_vault
                    .as_ref()
                    .and_then(Option::as_deref)
                    .is_some_and(|v| touches_vault(real, v))
        };
        reading
            .meta
            .canonical_dir(parent)
            .is_some_and(|parent| touches(&format!("{}/{name}", normalize_path(&parent))))
            || (follow_last
                && reading
                    .meta
                    .physical(path)
                    .is_some_and(|real| touches(&real)))
    }
}

/// Is this absolute path short and shallow enough to look up on disk?
fn is_resolvable(path: &str) -> bool {
    path.len() <= MAX_OPERAND_LEN
        && path.split('/').count() <= MAX_OPERAND_DEPTH + 1
        && !path.chars().any(char::is_control)
}

/// Does this text hold `cd`, `pushd` or `popd` as a word of its own? Quoted
/// text counts, so `echo "cd x"` reads as a move; a path (`/tmp/cd`, `cd.txt`)
/// or a longer word (`abcd`) does not.
fn may_move_directory(text: &str) -> bool {
    let part_of_a_word =
        |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '=' | ':');
    ["cd", "pushd", "popd"].iter().any(|word| {
        text.match_indices(word).any(|(at, _)| {
            !text[..at].ends_with(part_of_a_word)
                && !text[at + word.len()..].starts_with(part_of_a_word)
        })
    })
}

/// The names a segment assigns, when that is all it does, and the text to put
/// in front of a later segment so its variables resolve as they do in the whole
/// command. A value the text does not show becomes a substitution, which no
/// operand is read out of.
fn assignment_prefix(raw: &str) -> Option<(Vec<String>, String)> {
    let raw = raw.trim();
    let assignments = ["export ", "local ", "declare ", "readonly ", "typeset "]
        .iter()
        .find_map(|word| raw.strip_prefix(word))
        .unwrap_or(raw);
    let words = tokenize(assignments);
    let mut names = Vec::new();
    let mut at = 0;
    while let Some(word) = words.get(at) {
        let (name, _) = word.split_once('=').filter(|_| is_assignment_word(word))?;
        names.push(name.trim_end_matches('+').to_string());
        at += words_in_open_substitution(&words[at..]);
    }
    if names.is_empty() {
        return None;
    }
    let text = if assignments.contains(['$', '`']) {
        names.iter().map(|name| format!("{name}=$(:); ")).collect()
    } else {
        format!("{assignments}; ")
    };
    Some((names, text))
}

/// Commands that make no directory a later `cd` could enter.
const MAKES_NO_DIR: &[&str] = &[
    "echo", "printf", "ls", "cat", "pwd", "test", "[", "true", ":", "set", "exit", "grep", "rm",
    "unlink", "shred", "truncate",
];

/// `git` subcommands that make none either.
const GIT_MAKES_NO_DIR: &[&str] = &[
    "status", "log", "diff", "show", "add", "commit", "push", "fetch", "branch", "rm",
];

/// Could this command have made a directory that is not there when the hook
/// runs? Anything not listed above could.
fn may_make_a_dir(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let verb = command_word(first);
    if verb == "git" {
        return !skip_git_global_options(&argv[1..])
            .first()
            .is_some_and(|sub| GIT_MAKES_NO_DIR.contains(&sub.as_str()));
    }
    !MAKES_NO_DIR.contains(&verb.as_ref())
}

/// Can `pattern`, a relative path with a glob in it, match the vault, a path in
/// it or a parent of it, read from the directory `parent` (`""` for the root)?
/// Compared one path component at a time. A brace that was not expanded
/// matches anything, and a component with a variable in it nothing.
fn glob_reaches(pattern: &str, parent: &str, vault: &str) -> bool {
    let parent = parent.trim_end_matches('/');
    if inside(parent, vault) {
        return true;
    }
    let Some(rest) = vault
        .strip_prefix(parent)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    // The shorter of the two decides: a pattern that ends first matches a
    // parent of the vault, and one that goes on names something in it.
    pattern
        .split('/')
        .filter(|component| !component.is_empty())
        .zip(rest.split('/'))
        .all(|(component, name)| component_matches(component, name))
}

/// Does one glob component match `name`? `[…]` is read as any one character.
fn component_matches(component: &str, name: &str) -> bool {
    if component.contains(['$', '`']) || (name.starts_with('.') && !component.starts_with('.')) {
        return false;
    }
    let mut pattern = String::from("^");
    let mut chars = component.chars();
    while let Some(c) = chars.next() {
        match c {
            '*' => pattern.push_str(".*"),
            '?' => pattern.push('.'),
            '[' if chars.as_str().contains(']') => {
                pattern.push('.');
                chars.by_ref().find(|&c| c == ']');
            }
            '{' => {
                pattern.push_str(".*");
                break;
            }
            c => pattern.push_str(&regex::escape(&c.to_string())),
        }
    }
    if !component.contains('{') {
        pattern.push('$');
    }
    regex::Regex::new(&pattern).is_ok_and(|pattern| pattern.is_match(name))
}

/// The word `xargs` replaces with its input (`-I X`, `-IX`, `-J X`, `-i`,
/// `--replace`), when a runner in front of the deletion is an `xargs` that
/// names one. An operand that holds it is not a path the text shows.
fn xargs_stand_in(runners: &[String]) -> Option<String> {
    let at = runners.iter().position(|t| command_word(t) == "xargs")?;
    let mut words = runners[at + 1..].iter();
    while let Some(word) = words.next() {
        for option in ["-I", "-J"] {
            match word.strip_prefix(option) {
                Some("") => return words.next().cloned(),
                Some(glued) => return Some(glued.to_string()),
                None => {}
            }
        }
        if let Some(value) = word
            .strip_prefix("--replace")
            .or_else(|| word.strip_prefix("-i"))
        {
            let value = value.trim_start_matches('=');
            return Some(if value.is_empty() { "{}" } else { value }.to_string());
        }
    }
    None
}

/// The directory `git`'s global options (`-C <dir>`, `--work-tree <dir>`) put
/// a relative pathspec in, as written. `None` when no option names one.
fn git_start_dir(options: &[String]) -> Option<String> {
    let mut dir: Option<String> = None;
    let mut words = options.iter();
    while let Some(word) = words.next() {
        let next = match word.as_str() {
            "-C" | "--work-tree" => words.next().cloned(),
            _ => word.strip_prefix("--work-tree=").map(str::to_string),
        };
        let Some(next) = next.filter(|next| !next.is_empty()) else {
            continue;
        };
        dir = Some(match dir {
            Some(dir) if !looks_absolute(&next) => format!("{dir}/{next}"),
            _ => next,
        });
    }
    dir
}

/// Push the start paths of a `find`, or the `.` it starts at when it names
/// none. Its `-H`, `-L`, `-P`, `-D` and `-O` options come first; the first
/// other word with a dash, `(` or `!` starts the expression.
fn find_start_paths(argv: &[String], lens: &[usize], reading: &Reading, out: &mut Vec<Operand>) {
    let mut at = 1;
    let mut follows_links = false;
    while let Some(word) = argv.get(at) {
        match word.as_str() {
            "-H" | "-L" => follows_links = true,
            "-P" => {}
            "-D" => at += 1,
            word if word.starts_with("-O") => {}
            _ => break,
        }
        at += 1;
    }
    let end = argv[at.min(argv.len())..]
        .iter()
        .position(|word| word.starts_with('-') || word == "(" || word == "!")
        .map_or(argv.len(), |len| at + len);
    let mut paths = Vec::new();
    collect_operands(&argv[..end], &lens[..end], at, "find", &mut paths);
    if at >= end {
        paths.push(Operand {
            text: ".".to_string(),
            follows_link: false,
            implied: true,
            only_in_vault: false,
        });
    }
    for path in &mut paths {
        path.follows_link |= follows_links;
    }
    // From outside the vault, a path behind those options was judged only when
    // the command spelled the vault out, and stays so. A relative one counts
    // where a `cd` puts it in the vault.
    if at > 1 && !reading.from_vault {
        let words = tokenize(reading.command);
        paths.retain_mut(|path| {
            path.only_in_vault = path.is_relative();
            path.only_in_vault
                || inside(&normalize_path(&path.text), reading.vault) && words.contains(&path.text)
        });
    }
    out.append(&mut paths);
}

/// Push the operands of `argv[start..]`, for the command `verb`. Options and
/// their values, unquoted redirections, and the words inside an unquoted
/// `$(…)` or backtick span are not operands. A word with a dash after the
/// first operand is read as an option too, as GNU's tools read it.
fn collect_operands(
    argv: &[String],
    lens: &[usize],
    start: usize,
    verb: &str,
    out: &mut Vec<Operand>,
) {
    let mut options_done = false;
    let mut i = start;
    while let Some(arg) = argv.get(i) {
        if let Some((operator_len, bare)) = redirect_operator_span(arg)
            && lens.get(i).is_some_and(|&len| len >= operator_len)
        {
            i += if bare { 2 } else { 1 };
            continue;
        }
        if !options_done && (arg == "--" || (verb == "git" && arg == "--end-of-options")) {
            options_done = true;
            i += 1;
            continue;
        }
        if !options_done && arg.len() > 1 && arg.starts_with('-') {
            i += 1 + usize::from(option_takes_next_word(verb, arg));
            continue;
        }
        out.push(Operand {
            text: arg.clone(),
            follows_link: matches!(verb, "truncate" | "shred") || arg.ends_with('/'),
            implied: false,
            only_in_vault: false,
        });
        i += words_in_open_substitution(&argv[i..]);
    }
}

/// How many words the substitution the first of `words` leaves open spans;
/// 1 when it leaves none open. The tokenizer cuts an unquoted `$(cat list)` at
/// its blanks when it ends a segment, and `list` is not an operand.
fn words_in_open_substitution(words: &[String]) -> usize {
    let first = words.first().map_or("", String::as_str);
    let backticks = |word: &str| word.matches('`').count();
    if backticks(first) % 2 == 1 {
        return words
            .iter()
            .skip(1)
            .position(|word| backticks(word) % 2 == 1)
            .map_or(words.len(), |at| at + 2);
    }
    if !["$(", "<(", ">("].iter().any(|open| first.contains(open)) {
        return 1;
    }
    let mut open = 0isize;
    for (at, word) in words.iter().enumerate() {
        open += word.matches('(').count() as isize - word.matches(')').count() as isize;
        if open <= 0 {
            return at + 1;
        }
    }
    words.len()
}

/// Does this option leave its value in the next word? `truncate`'s `-s SIZE`
/// and `-r RFILE` (cadence-hooks#1172) and `shred`'s `-n N` and `-s N`, alone
/// or last in a cluster (`-cs 0`), and their long names, whole or abbreviated
/// as getopt allows (`--size 0`, `--ref f`). A value glued to the option
/// (`-s0`, `-cs0`, `--size=0`) is in the same word.
fn option_takes_next_word(verb: &str, arg: &str) -> bool {
    let (valued, flags, names): (&str, &str, &[&str]) = match verb {
        "truncate" => ("sr", "co", &["size", "reference"]),
        "shred" => ("ns", "fuvxz", &["iterations", "size", "random-source"]),
        _ => return false,
    };
    if let Some(long) = arg.strip_prefix("--") {
        return !long.is_empty()
            && !long.contains('=')
            && names.iter().any(|name| name.starts_with(long));
    }
    for (at, c) in arg.char_indices().skip(1) {
        if valued.contains(c) {
            return at + c.len_utf8() == arg.len();
        }
        if !flags.contains(c) {
            return false;
        }
    }
    false
}

/// Resolve a deletion operand lexically against `cwd` (`~` against `home`,
/// `..` collapsed). `None` for a `~user` form, which no text settles.
fn resolve_operand(operand: &str, cwd: &str, home: Option<&str>) -> Option<String> {
    let root = operand.trim().starts_with('/') && normalize_path(operand).is_empty();
    if root {
        return Some("/".to_string());
    }
    let operand = normalize_path(operand);
    let joined = if operand == "~" || operand.starts_with("~/") {
        format!("{}{}", normalize_path(home?), &operand[1..])
    } else if operand.starts_with('~') {
        return None;
    } else if looks_absolute(&operand) {
        operand
    } else {
        format!("{cwd}/{operand}")
    };
    looks_absolute(&joined).then(|| collapse_dots(&joined))
}

/// Characters after which an operand's text is no longer its final path.
const GLOB_CHARS: &[char] = &['*', '?', '[', '{', '$', '`'];

/// Most `canonicalize` calls one command may cost (cadence-hooks#1171).
const MAX_CANONICALIZE_CALLS: usize = 64;

/// Is `dir` the vault or a directory inside it, read lexically?
fn inside(dir: &str, vault: &str) -> bool {
    dir == vault || dir.starts_with(&format!("{vault}/"))
}

/// `command` with each read of `$OBSIDIAN_VAULT`/`$HOME` (`${…}`, `${…:?}` and
/// `${…:?message}` too, which read a set variable the same way) replaced by the value the guard holds, so the directory walk can place a
/// `cd` to one. Left as written when the command names the variable other
/// than by such a read (it may set it), or the value carries a character the
/// shell treats specially: the walk then cannot place that `cd`.
///
/// With `quoted` set, a value the shell would split or expand outside quotes
/// (`Mobile Documents/iCloud~md~obsidian`) is still filled in where the read
/// opens a double-quoted word (`"$OBSIDIAN_VAULT/x.md"`). It is set only with
/// the shell in the vault, so it adds no block outside it.
fn with_known_dirs<'a>(
    command: &'a str,
    vault: &str,
    home: Option<&str>,
    quoted: bool,
) -> std::borrow::Cow<'a, str> {
    let mut out = std::borrow::Cow::Borrowed(command);
    for (name, value) in [("OBSIDIAN_VAULT", Some(vault)), ("HOME", home)] {
        let Some(value) = value.filter(|v| !v.is_empty()) else {
            continue;
        };
        let is_plain = value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ':'));
        if !is_plain
            && (!quoted
                || value
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '"' | '$' | '`' | '\\' | '!')))
        {
            continue;
        }
        let plain = format!("${name}");
        let braced = format!("${{{name}}}");
        let required = format!("${{{name}:?");
        let reads = out.matches(&plain).count()
            + out.matches(&braced).count()
            + out.matches(&required).count();
        if reads == 0 || out.matches(name).count() != reads {
            continue;
        }
        let mut text = String::with_capacity(out.len());
        let mut rest: &str = &out;
        while let Some(at) = rest.find('$') {
            let (before, read) = rest.split_at(at);
            text.push_str(before);
            let after = read
                .strip_prefix(&braced)
                .or_else(|| after_message(read.strip_prefix(&required)?))
                .or_else(|| {
                    read.strip_prefix(&plain).filter(|after| {
                        !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                    })
                });
            match after.filter(|_| is_plain || before.ends_with('"')) {
                Some(after) => {
                    text.push_str(value);
                    rest = after;
                }
                None => {
                    text.push('$');
                    rest = &read[1..];
                }
            }
        }
        text.push_str(rest);
        out = std::borrow::Cow::Owned(text);
    }
    out
}

/// The text after the `}` that ends a `${NAME:?message}`, given the text from
/// the message on. `None` for a message holding a quote, an expansion or an
/// escape, where the first `}` may not be the one that ends it.
fn after_message(text: &str) -> Option<&str> {
    let end = text.find(['}', '{', '$', '`', '\\', '"', '\''])?;
    text[end..].strip_prefix('}')
}

/// Check if a destructive command targets the Obsidian vault, or if a
/// clobber (`>`, `>|`) redirect would truncate an existing vault file.
fn check_destructive_in_vault(
    command: &str,
    cwd: &str,
    vault: &str,
    meta: &dyn FileMeta,
) -> CheckResult {
    let home = std::env::var("HOME").ok().filter(|h| !h.is_empty());
    check_destructive_in_vault_at(command, cwd, vault, home.as_deref(), meta)
}

/// [`check_destructive_in_vault`] with the home directory passed in.
fn check_destructive_in_vault_at(
    command: &str,
    cwd: &str,
    vault: &str,
    home: Option<&str>,
    meta: &dyn FileMeta,
) -> CheckResult {
    // Normalize both sides before the prefix test: the vault root comes from
    // `OBSIDIAN_VAULT` (which on Windows may carry backslashes) while `cwd` and
    // the command's path args come from the hook payload. Without normalizing
    // both, a `C:\vault` env value never matches a `C:/vault` hook path.
    let vault = normalize_path(vault);
    let cwd = normalize_path(cwd);
    let vault_prefix = format!("{vault}/");

    if is_eval_flood(command) {
        return CheckResult::allow();
    }

    let _rescan = RescanBudget::arm();
    let reading = Reading {
        command,
        cwd: &cwd,
        vault: &vault,
        home,
        from_vault: inside(&cwd, &vault),
        meta,
        unquoted: std::cell::OnceCell::new(),
    };
    if reading.deletes_in_vault() {
        return CheckResult::block(format!(
            "🚫 Obsidian vault detected. This deletes or truncates vault files, \
             bypassing recoverability.\n\n\
             .trash/ is Obsidian's built-in recycle bin. Move files there instead:\n  \
             mkdir -p {vault}/.trash && mv <file> {vault}/.trash/\n\n\
             This preserves recoverability within Obsidian."
        ));
    }

    // A `>`/`>|` redirect truncates its target the moment the shell opens it
    // for writing — even when the command that follows never runs. `>>`
    // (append) and a target that doesn't exist yet (new-file creation) are
    // not destructive, so only an existing vault file behind a clobber
    // redirect is blocked (#192). `command_segments` (not `split_segments`)
    // so a redirect hidden inside a `sh -c`/`bash -c` wrapper or a `$(…)`/
    // backtick substitution is also seen — the sibling secret-writes guard
    // uses the same wrapper-unwrapping splitter for the same reason.
    //
    // Each distinct target is judged once: a 200 KB flood of `>(` reads as
    // 100 000 redirects to the same word in every segment the body walk
    // lists, and resolving each again put the guard past its deadline, which
    // fails open (cameronsjo/cadence-hooks#1233). The verdict for a target
    // does not depend on which segment named it.
    let mut judged = std::collections::HashSet::new();
    for segment in segments_of(command).iter() {
        for target in clobber_redirect_targets(segment)
            .into_iter()
            .flat_map(|target| with_brace_expansion(&target))
        {
            if !judged.insert(target.clone()) {
                continue;
            }
            if let Some(resolved) = resolve_in_vault(&target, &cwd, &vault, &vault_prefix)
                && meta.exists(&resolved)
            {
                return CheckResult::block(format!(
                    "🚫 Obsidian vault detected. This `>` redirect truncates an existing vault \
                     file, bypassing recoverability.\n\n\
                     .trash/ is Obsidian's built-in recycle bin. Move the file there before \
                     overwriting it:\n  \
                     mkdir -p {vault}/.trash && mv {resolved} {vault}/.trash/\n\n\
                     Use `>>` to append, or target a new filename, to keep existing content."
                ));
            }
        }
    }

    CheckResult::allow()
}

/// A redirect target plus the names bash brace-expands it into. The target
/// comes back from the redirect parser as one unexpanded word, but bash
/// expands `>note.m{d..d}` to `note.md` before opening it. The written name is
/// judged as well as each expansion, so a quoted `"a{b,c}"` (never expanded by
/// bash) is still judged as written; an extra candidate can only add a block
/// on a file that exists in the vault (cameronsjo/cadence-hooks#1115).
fn with_brace_expansion(target: &str) -> Vec<String> {
    let mut names = vec![target.to_string()];
    if target.contains('{') {
        for word in tokenize(target) {
            if !names.contains(&word) {
                names.push(word);
            }
        }
    }
    names
}

/// Judge an MCP delete tool that named a path directly: `HookInput` normalizes an
/// `mcp__*delete*`/`*remove*` call to `operation: "delete"`, and it carries no
/// command for the command scanner to read.
///
/// **Only an `mcp__` tool reaches this.** A Codex `apply_patch`
/// `*** Delete File:` normalizes to the same `operation: "delete"`, but no
/// trash-guard matcher fires on it: the PreToolUse wiring is
/// `^Bash$|^mcp__…` plus `Write`, with no `Edit` (cameronsjo/cadence#2449), so
/// that leg had no caller and was removed (cameronsjo/cadence-hooks#1802).
///
/// **A rename or move is deliberately not judged.** The block below *prescribes
/// a move* ("Move it into <vault>/.trash/"); judging renames as deletions would
/// leave a session unable to comply with the message it was just shown. `mv` is
/// likewise outside the command scanner's verb set on the Bash route.
fn check_delete_in_vault(path: &str, cwd: &str, vault: &str) -> CheckResult {
    let vault = normalize_path(vault);
    let cwd = normalize_path(cwd);
    let vault_prefix = format!("{vault}/");
    if let Some(resolved) = resolve_in_vault(path, &cwd, &vault, &vault_prefix) {
        return CheckResult::block(format!(
            "🚫 Obsidian vault detected. This file operation deletes a vault file, \
             bypassing recoverability.\n\n\
             Move it into {vault}/.trash/ instead of deleting {resolved}."
        ));
    }
    CheckResult::allow()
}

/// Judge a `Write` whose content is empty or whitespace-only (cadence-hooks#534).
///
/// A `Write` replaces the file's whole content, so an empty one zeroes an
/// existing file exactly as `truncate -s0` or a `>` redirect does, and it is
/// judged the same way `rm` of that file is: blocked when the target resolves
/// inside the vault. Three shapes are deliberately untouched: a `Write` with
/// real content (an ordinary note update), a `Write` to a file that does not
/// exist yet (creating an empty note deletes nothing), and a target outside the
/// vault. A target reached through a symlink parent that lands in the vault is
/// judged by its physical location, like the operand walk above. "Whitespace"
/// is Unicode `White_Space`, so a lone newline or NBSP counts as empty: the
/// note is gone either way. A substantially-shorter overwrite is NOT judged;
/// that needs a size heuristic and would be noisy on legitimate rewrites.
fn check_truncate_in_vault(
    path: &str,
    content: &str,
    cwd: &str,
    vault: &str,
    meta: &dyn FileMeta,
) -> CheckResult {
    if !content.trim().is_empty() {
        return CheckResult::allow();
    }
    let vault = normalize_path(vault);
    let cwd = normalize_path(cwd);
    let vault_prefix = format!("{vault}/");
    let target = normalize_path(path);
    let absolute = if looks_absolute(&target) {
        target
    } else {
        normalize_path(&format!("{cwd}/{target}"))
    };
    let lexical = collapse_dots(&absolute);
    let resolved = if lexical.starts_with(&vault_prefix) {
        Some(lexical)
    } else {
        // A symlinked parent can land the write in the vault from outside it.
        meta.physical(&lexical).filter(|physical| {
            std::iter::once(vault.clone())
                .chain(meta.physical(&vault))
                .any(|v| physical.starts_with(&format!("{v}/")))
        })
    };
    match resolved {
        Some(resolved) if meta.exists(&resolved) => CheckResult::block(format!(
            "🚫 Obsidian vault detected. This `Write` carries no content, so it empties an \
             existing vault file, bypassing recoverability.\n\n\
             .trash/ is Obsidian's built-in recycle bin. Move the file there instead:\n  \
             mkdir -p {vault}/.trash && mv {resolved} {vault}/.trash/\n\n\
             Write real content to keep the note, or target a new filename."
        )),
        _ => CheckResult::allow(),
    }
}

/// Blocks destructive commands (rm, unlink, shred, truncate, or find -delete)
/// inside an Obsidian vault and suggests `.trash/` instead.
pub struct ObsidianTrashGuard;

impl Check for ObsidianTrashGuard {
    fn name(&self) -> &str {
        "obsidian-trash-guard"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        match std::env::var("OBSIDIAN_VAULT") {
            Ok(vault) if !vault.is_empty() => judge(input, &vault, &RealFs),
            _ => CheckResult::allow(),
        }
    }
}

/// The guard's whole judgement for `vault`, with existence answered by `meta`.
/// [`ObsidianTrashGuard::run`] is this over the process environment and the
/// real filesystem; the liveness check drives it over a fake one so every route
/// is probed through the same dispatch a hook call takes.
pub(crate) fn judge(input: &HookInput, vault: &str, meta: &dyn FileMeta) -> CheckResult {
    let cwd = input.cwd.as_deref().unwrap_or("/");
    if input.operation() == Some("delete")
        && input
            .tool_name()
            .is_some_and(|name| name.starts_with("mcp__"))
        && let Some(path) = input.file_path()
    {
        let result = check_delete_in_vault(&path, cwd, vault);
        if result.outcome == cadence_hooks_core::Outcome::Block {
            return result;
        }
    }

    if input.normalized_tool_name() == Some("Write")
        && let (Some(path), Some(content)) = (input.file_path(), input.content())
    {
        return check_truncate_in_vault(&path, content, cwd, vault, meta);
    }

    input.command().map_or_else(CheckResult::allow, |command| {
        check_destructive_in_vault(command, cwd, vault, meta)
    })
}

/// The one lock for every test that sets `OBSIDIAN_VAULT` in this crate.
#[cfg(test)]
pub(crate) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn with_vault_env(f: impl FnOnce()) {
        let _guard = ENV_LOCK.lock().expect("env lock poisoned");
        let previous = std::env::var_os("OBSIDIAN_VAULT");
        // SAFETY: every OBSIDIAN_VAULT mutation in this crate is serialized by
        // ENV_LOCK and restored before the lock is released.
        unsafe { std::env::set_var("OBSIDIAN_VAULT", "/vault") };
        f();
        match previous {
            Some(value) => unsafe { std::env::set_var("OBSIDIAN_VAULT", value) },
            None => unsafe { std::env::remove_var("OBSIDIAN_VAULT") },
        }
    }

    fn make_bash_with_cwd(command: &str, cwd: &str) -> HookInput {
        HookInput {
            tool_name: Some("Bash".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                command: Some(command.into()),
                ..Default::default()
            }),
            cwd: Some(cwd.into()),
            ..Default::default()
        }
    }

    /// Fake existence probe for redirect-truncation tests: reports a path as
    /// existing iff it was explicitly seeded, so tests never touch real disk.
    #[derive(Default)]
    struct FakeFs(HashSet<String>);

    impl FakeFs {
        fn with(paths: &[&str]) -> Self {
            FakeFs(paths.iter().map(|s| s.to_string()).collect())
        }
    }

    impl FileMeta for FakeFs {
        fn exists(&self, path: &str) -> bool {
            self.0.contains(path)
        }
        fn is_dir(&self, path: &str) -> bool {
            self.0.contains(path)
        }
    }

    /// A long heredoc in front of a literal `cd` does not hide it.
    #[test]
    fn a_long_heredoc_does_not_hide_a_cd() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let heredoc = format!(
            "cat > /tmp/x.md <<'EOF'\n{}EOF\n",
            "some text\n".repeat(1900)
        );
        let fs = FakeFs::with(&["/tmp"]);
        for (tail, cwd, expected) in [
            ("cd /vault && rm note.md", "/home/me", Block),
            ("cd /tmp && rm note.md", "/vault", Allow),
            ("rm note.md", "/vault", Block),
        ] {
            let command = format!("{heredoc}{tail}");
            let result = check_destructive_in_vault_at(&command, cwd, "/vault", None, &fs);
            assert_eq!(result.outcome, expected, "cwd={cwd}: {tail}");
        }
    }

    /// From outside the vault: a glob in a parent of it blocks where it can
    /// match, and a `find` option in front of a path adds no new block.
    #[test]
    fn globs_and_find_options_from_outside_the_vault() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let fs = FakeFs::with(&["/", "/home/me", "/tmp"]);
        for (command, cwd, expected) in [
            ("cd / && rm -rf *", "/home/me/proj", Block),
            ("rm -rf ../*", "/tmp", Block),
            (r"rm -rf ~/My\ *", "/home/me/proj", Block),
            (r"rm ../*\ Vault/a.md", "/home/me/proj", Block),
            ("rm -f ~/*.log", "/home/me/proj", Allow),
            ("find -L ~ -name x -delete", "/home/me/proj", Allow),
            (
                "find -L '/home/me/My Vault' -name x -delete",
                "/home/me/proj",
                Block,
            ),
            // A `cd` into the vault places a relative start path there.
            (
                "cd '/home/me/My Vault' && find -L . -name x.md -delete",
                "/home/me/proj",
                Block,
            ),
            (
                "cd '/home/me/My Vault' && find -H . -name x.md -exec rm {} +",
                "/home/me/proj",
                Block,
            ),
            (
                "cd '/home/me/My Vault' && find -P -name x.md -delete",
                "/home/me/proj",
                Block,
            ),
            (
                "cd '/home/me/My Vault' && find -L ../other -delete",
                "/home/me/proj",
                Allow,
            ),
            (
                "cd /home/me && find -L . -name x -delete",
                "/home/me/proj",
                Allow,
            ),
        ] {
            let result = check_destructive_in_vault_at(
                command,
                cwd,
                "/home/me/My Vault",
                Some("/home/me"),
                &fs,
            );
            assert_eq!(result.outcome, expected, "cwd={cwd}: {command}");
        }
    }

    /// Assignments are read again only for a deletion that reads them (24 s for
    /// this shape otherwise).
    #[test]
    fn a_run_of_assignments_is_not_read_again_per_deletion() {
        let assigns: String = (0..4000).map(|n| format!("V{n}=v{n}; ")).collect();
        let removes: String = (0..250).map(|n| format!("rm f{n}; ")).collect();
        let command = format!("{assigns}cd /tmp; {removes}");
        assert!(command.len() < MAX_JUDGED_COMMAND_LEN);
        let start = std::time::Instant::now();
        let fs = FakeFs::with(&["/tmp"]);
        let result = check_destructive_in_vault_at(&command, "/vault", "/vault", None, &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
        cadence_hooks_core::test_builders::assert_elapsed_under(
            "a_run_of_assignments_is_not_read_again_per_deletion",
            start.elapsed(),
            std::time::Duration::from_secs(4),
        );
    }

    /// Unterminated `-exec` actions each end where the next begins, so a run of
    /// them costs one read per word (3.3 s at 8 KB otherwise).
    #[test]
    fn an_unterminated_exec_flood_is_judged_promptly() {
        let command = format!("find /tmp/a {}", "-exec rm ".repeat(20_000));
        let start = std::time::Instant::now();
        check_destructive_in_vault_at(&command, "/home/me", "/vault", None, &FakeFs::default());
        cadence_hooks_core::test_builders::assert_elapsed_under(
            "an_unterminated_exec_flood_is_judged_promptly",
            start.elapsed(),
            std::time::Duration::from_secs(4),
        );
    }

    /// The owner's ruling on cameronsjo/cadence-hooks#1638: from inside the
    /// vault, only a deletion the guard read exactly blocks. The rows are the
    /// ruling's own table, then the shapes around it.
    #[test]
    fn only_a_deletion_read_exactly_blocks() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let vault = "/home/me/My Vault";
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            ("rm note.md", Block),
            ("rm *.md", Block),
            (r#"find . -name "*.tmp" -delete"#, Block),
            ("npm test && rm -rf /tmp/out", Allow),
            ("python3 x.py; rm -f /tmp/out.txt", Allow),
            (r#"find /tmp/x -name "*.log" -delete"#, Allow),
            ("rm -rf /tmp/build-*", Allow),
            (r#"for f in /tmp/a /tmp/b; do rm "$f"; done"#, Allow),
            (r#"rm -rf "$B""#, Allow),
            ("ls | xargs rm", Allow),
            // `mktemp`, in the spellings scripts use.
            (r#"t=$(mktemp); git diff > "$t"; rm -f "$t""#, Allow),
            (
                r#"t=$(mktemp -d); trap 'rm -rf "$t"' EXIT; cp -r . "$t""#,
                Allow,
            ),
            ("rm -rf $(mktemp -d)", Allow),
            // The words of a cut substitution are not operands.
            ("rm -f $(cat list)", Allow),
            ("rm -f `cat list`", Allow),
            ("rm -f $(cat list) note.md", Block),
            // A literal the command assigned is read.
            ("B=/tmp/out; rm -rf \"$B\"", Allow),
            ("B=note.md; rm -rf \"$B\"", Block),
            ("n=build; cd /tmp && rm -rf $n", Allow),
            // A literal part in the vault is enough; one above it is not.
            ("rm \"notes/$f\"", Block),
            ("rm -rf \"/home/me/$d\"", Allow),
            ("rm -rf /home/me", Block),
            // The vault's own path, however it is spelled.
            ("rm \"$OBSIDIAN_VAULT/x.md\"", Block),
            ("cd \"$OBSIDIAN_VAULT\" && rm x.md", Block),
            (r"rm /home/me/My\ Vault/x.md", Block),
            ("rm ~/other/x", Allow),
            ("rm ../other/x", Allow),
            // `find` start paths, an implied one included, and only when the
            // `find` deletes.
            ("find -name x -delete", Block),
            ("find -L /tmp/x -delete", Allow),
            ("find . -exec grep -l x {} +; rm /tmp/a", Allow),
            (r"find /tmp -exec rm note.md \;", Block),
            (r"find . -exec sh -c 'rm $1' _ {} \;", Block),
            // `git -C` names where a pathspec is read.
            ("git -C /tmp/repo rm -r old", Allow),
            ("git -C notes rm old.md", Block),
            ("git -C \"$D\" rm old.md", Allow),
            // A directory change the guard cannot place.
            ("cd \"$D\" && rm -rf build", Allow),
            ("cd /tmp || exit 1; rm -rf build", Allow),
            ("bash -c 'cd /tmp && rm -rf build'", Allow),
            ("bash -c 'cd notes && rm a.md'", Block),
            ("if true; then cd notes; fi; rm a.md", Block),
            // A command word only an expansion names moves nothing.
            ("\"$PY\" build.py && rm note.md", Block),
            ("rm -f a.md; cd /tmp; rm -f a.md", Block),
            ("cd /tmp; rm -f a.md; rm -f a.md", Allow),
            ("echo $(cd /tmp; rm a.md); rm a.md", Block),
            ("shred -n 3 /tmp/a", Allow),
            ("shred -n 3 note.md", Block),
            // What a substitution prints, with more path after it.
            (r#"rm -rf "$(git rev-parse --show-toplevel)/build""#, Allow),
            (r#"ROOT=$(foo); rm -rf "$ROOT/build""#, Allow),
            // An assignment whose value deletes, or in front of a deletion.
            (
                r#"cd /tmp && out=$(rm -rfv build 2>&1); echo "$out""#,
                Allow,
            ),
            (r#"cd notes && out=$(rm -v a.md 2>&1); echo "$out""#, Block),
            ("cd notes && FOO=$(date) rm a.md", Block),
            // A glob or an implied `find` start in a parent of the vault.
            ("cd .. && rm -rf *", Block),
            ("cd .. && rm -rf M*/", Block),
            ("cd .. && rm -f *.log", Allow),
            ("cd .. && find -name '*.tmp' -delete", Block),
            ("rm -f /home/me/*.tmp", Allow),
            ("rm -rf /home/me/*", Block),
            ("rm -rf /home/me/*/notes", Block),
            ("ls | xargs -I{} sh -c 'rm {}'", Allow),
            // A glob typed in pieces, or with a substitution beside it.
            ("rm -f *' copy.md'", Block),
            (r#"rm *" (conflicted copy)"*"#, Block),
            ("rm -f *{.md,.txt}", Block),
            ("rm -f *.md; echo $(date)", Block),
            ("rm -f *' copy.md' $(date)", Block),
            // The vault's own deletion before a value that deletes elsewhere.
            (
                r#"rm -rf notes; cd /tmp && out=$(rm -rf notes 2>&1); echo "$out""#,
                Block,
            ),
            ("cd /tmp && local out=$(rm a.md); echo $out", Allow),
            ("mkdir -p /tmp/zz; sh -c 'cd /tmp/zz && rm a'", Allow),
            // A mistyped `cd` leaves the deletion where the shell started.
            ("git status; cd /tmp/typo; rm -rf notes", Block),
        ];
        let fs = FakeFs::with(&["/tmp", "/home/me", "/home/me/My Vault/notes"]);
        for &(command, expected) in cases {
            let result =
                check_destructive_in_vault_at(command, vault, vault, Some("/home/me"), &fs);
            assert_eq!(result.outcome, expected, "{command}");
        }
    }

    /// cadence-hooks#839: with the shell standing in the vault, a deletion is
    /// judged by where its operands point, not where the shell stands. Every
    /// row that allows names only absolute paths outside `/vault`; every row
    /// that blocks carries at least one operand the text cannot place outside
    /// it, or a destructive shape that is never judged operand by operand.
    #[test]
    fn deletion_from_vault_cwd_is_judged_by_its_operands() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            // The report, verbatim.
            ("command rm /tmp/l5probe/probe.py /tmp/b652/cases.py", Allow),
            ("rm -rf /tmp/build", Allow),
            ("rm -f -- /tmp/a /home/user/b", Allow),
            ("rm /tmp/a 2>/dev/null", Allow),
            ("rm /tmp/a > /dev/null", Allow),
            ("unlink /tmp/a", Allow),
            ("shred -u /tmp/secret", Allow),
            ("truncate -s0 /tmp/log", Allow),
            ("sudo rm /tmp/a", Allow),
            ("rm /tmp/a && rm /tmp/b", Allow),
            ("rm '/tmp/My File.md'", Allow),
            ("rm /tmp/./a", Allow),
            // A sibling that merely shares the vault's name prefix.
            ("rm /vault2/x", Allow),
            // The operand is in the vault, or the guard cannot read where it is.
            ("rm note.md", Block),
            ("rm ./note.md", Block),
            ("rm /vault/note.md", Block),
            ("rm /vault", Block),
            ("rm -rf /", Block),
            ("rm /tmp/a note.md", Block),
            ("rm /tmp/a /vault/x", Block),
            ("rm /tmp/../vault/note.md", Block),
            (r"rm /tmp/\.\./vault/note.md", Block),
            ("rm /tmp/$X", Allow),
            ("rm $X", Allow),
            ("rm \"$X\"", Allow),
            ("rm /tmp/*", Allow),
            ("rm /va*/note.md", Block),
            ("rm /v?ult/note.md", Block),
            ("rm /[v]ault/note.md", Block),
            ("rm /{tmp/a,vault/x}", Block),
            ("rm /tmp/$(echo x)", Allow),
            ("rm /tmp/a $(echo note.md)", Block),
            ("rm /tmp/a `echo note.md`", Block),
            ("rm \" /tmp/a\"", Allow),
            // An empty word names no file.
            ("rm ''", Allow),
            ("rm ~/x", Allow),
            // A word with a dash after an operand is an option, as GNU reads it.
            ("rm /tmp/a -f", Allow),
            ("rm -- -f", Block),
            // A quoted redirect-shaped word is a file `rm` deletes.
            ("rm /tmp/a '>note.md'", Block),
            // `-s`'s size and `-r`'s reference are not files truncated
            // (cadence-hooks#1172); every operand still is.
            ("truncate -s 0 /tmp/log", Allow),
            ("truncate --size 0 /tmp/log", Allow),
            ("truncate --size=0 /tmp/log", Allow),
            ("truncate -s0 /tmp/log", Allow),
            ("truncate -cs 0 /tmp/log", Allow),
            ("truncate -s +10K /tmp/log", Allow),
            ("truncate -r note.md /tmp/log", Allow),
            ("truncate --reference note.md /tmp/log", Allow),
            ("truncate --ref note.md /tmp/log", Allow),
            ("truncate -s 0 -r note.md /tmp/a /tmp/b", Allow),
            ("sudo truncate -s 0 /tmp/log", Allow),
            ("truncate -s 0 note.md", Block),
            ("truncate -s 0 /tmp/log note.md", Block),
            ("truncate -s 0 /vault/note.md", Block),
            ("truncate -s 0 -- note.md", Block),
            ("truncate -r /tmp/ref note.md", Block),
            ("truncate -r /tmp/ref -s 0 note.md", Block),
            ("truncate -s 0 -r /tmp/ref", Allow),
            ("truncate -s 0", Allow),
            ("truncate -s", Allow),
            ("truncate -rs 0 note.md", Block),
            ("truncate -cr note.md /tmp/log", Allow),
            ("truncate -s 0 $X", Allow),
            ("truncate -s 0 /tmp/log; rm note.md", Block),
            // The size or reference of another verb is still an operand.
            ("rm -s 0 /tmp/a", Block),
            ("shred -n 3 /tmp/a", Allow),
            ("rm /tmp/a; rm note.md", Block),
            // Every deleting shape is judged by the operands it names.
            ("git rm /tmp/a", Allow),
            ("echo note.md | xargs rm", Allow),
            ("xargs rm /tmp/a", Allow),
            ("find /tmp/x -delete", Allow),
            // The `\;` that ends an action is not an operand.
            (r"find /tmp/x -exec rm {} \;", Allow),
            (r"find /tmp/x -name '*.log' -exec rm {} \; && ls", Allow),
            (r"find /tmp/x -name '*.log' -exec rm {} \; | cat", Allow),
            (r"find /tmp/x -exec truncate -s 0 {} \;", Allow),
            (r"find /tmp/x -execdir rm ./{} \;", Allow),
            (r"find /tmp/x -exec rm {} note.md \;", Block),
            (r"find . -exec rm {} \; && ls", Block),
            ("eval rm /tmp/a", Allow),
            ("sh -c 'eval rm /tmp/a'", Allow),
            (r"find /tmp -exec sh -c 'rm /tmp/a' \;", Allow),
            // A script wrapper is its script's segments, judged like a bare
            // deletion (cameronsjo/cadence-hooks#1443).
            ("sh -c 'rm /tmp/a'", Allow),
            ("sh -c 'rm note.md'", Block),
            ("bash -c 'rm \"$1\"' _ note.md", Allow),
            ("bash -c 'cd /tmp && rm a'", Allow),
            // What runs beside the deletion does not change how its operands are read
            // (cameronsjo/cadence-hooks#1638).
            ("ln -s /vault /tmp/l; rm -rf /tmp/l/", Allow),
            ("ln -s /vault /tmp/l && rm -rf /tmp/l/note.md", Allow),
            ("mv /vault/note.md /tmp/y; rm /tmp/y", Allow),
            // A relative operand a plain `cd` placed is judged where it lands
            // (cameronsjo/cadence-hooks#1271).
            ("cd /tmp && rm -rf x", Allow),
            ("cd /tmp && rm -rf /tmp/x", Allow),
            ("pushd /tmp; rm /tmp/x", Allow),
            ("mkdir -p /tmp/d && rm -r /tmp/d", Allow),
            ("cp -r /vault /tmp/v; rm -r /tmp/v", Allow),
            ("my_func; rm /tmp/x", Allow),
            ("echo $(ln -s /vault /tmp/l); rm -rf /tmp/l/", Allow),
            ("echo x > /tmp/f; rm /tmp/a", Allow),
            ("ls /tmp; rm /tmp/x.txt", Allow),
            ("echo done && rm /tmp/a", Allow),
            ("test -e /tmp/a && rm /tmp/a", Allow),
            ("[ -e /tmp/a ] && rm /tmp/a", Allow),
            ("cat /tmp/list | rm /tmp/a", Allow),
            ("pwd; printf 'x'; true; :; rm /tmp/a", Allow),
        ];
        for &(command, expected) in cases {
            let result =
                check_destructive_in_vault(command, "/vault", "/vault", &FakeFs::with(&["/tmp"]));
            assert_eq!(result.outcome, expected, "cwd=/vault: {command}");
        }
        // The same allowed shapes from a vault SUBDIRECTORY.
        let result =
            check_destructive_in_vault("rm /tmp/a", "/vault/notes", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, Allow);
    }

    /// cameronsjo/cadence-hooks#1443: from a vault cwd, a deletion a script
    /// wrapper runs is judged operand by operand, as the bare one is. Each
    /// wrapper spelling takes the same deletions: one aimed outside the vault
    /// allows, one it reads as aimed into it (a vault path, a relative name, a
    /// mix) blocks.
    #[test]
    fn a_deletion_behind_a_wrapper_is_judged_like_a_bare_one() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let wrappers = [
            "flock /tmp/l {}",
            "script -q -c '{}' /dev/null",
            "script -q -t -c '{}' /dev/null",
            "sh -c '{}'",
            "bash -c '{}'",
            "zsh -c '{}'",
            "dash -c '{}'",
            "watch -x {}",
            "runuser -u app -- {}",
            "env -S 'A=1' {}",
            "env -S 'A=1 {}'",
            "su -c '{}'",
            "sudo sh -c '{}'",
            "flock /tmp/l sh -c '{}'",
        ];
        let deletions: &[(&str, cadence_hooks_core::Outcome)] = &[
            ("rm -f /tmp/x", Allow),
            ("rm -rf /tmp/build /home/me/out", Allow),
            ("unlink /tmp/x", Allow),
            ("truncate -s0 /tmp/log", Allow),
            ("rm -f /vault/note.md", Block),
            ("rm -rf /vault", Block),
            ("rm -f note.md", Block),
            ("rm -f ./note.md", Block),
            ("rm -f /tmp/x note.md", Block),
            ("rm -f /tmp/x /vault/note.md", Block),
            ("rm -f /tmp/../vault/note.md", Block),
            ("rm -f /tmp/$X", Allow),
            ("rm -f /tmp/*", Allow),
            ("rm -f notes/$X", Block),
            ("rm -f *.md", Block),
            ("rm -rf /", Block),
        ];
        let fs = FakeFs::with(&["/tmp"]);
        for wrapper in wrappers {
            for &(deletion, expected) in deletions {
                let command = wrapper.replace("{}", deletion);
                for cwd in ["/vault", "/vault/notes"] {
                    let result = check_destructive_in_vault(&command, cwd, "/vault", &fs);
                    assert_eq!(result.outcome, expected, "cwd={cwd}: {command}");
                }
            }
        }
        // The same wrappers from outside the vault were already judged by the
        // operands; they stay so.
        for wrapper in wrappers {
            for (deletion, expected) in [("rm -f /tmp/x", Allow), ("rm -f /vault/note.md", Block)] {
                let command = wrapper.replace("{}", deletion);
                let result = check_destructive_in_vault(&command, "/home/me", "/vault", &fs);
                assert_eq!(result.outcome, expected, "cwd=/home/me: {command}");
            }
        }

        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            // A wrapper in a chain, a subshell, or beside other deletions.
            ("sh -c 'rm /tmp/a' && flock /tmp/l rm /tmp/b", Allow),
            ("sh -c 'rm /tmp/a'; rm /tmp/b", Allow),
            ("(sh -c 'rm /tmp/x')", Allow),
            ("sh -c 'rm /tmp/a; rm /tmp/b'", Allow),
            ("sh -c 'rm /tmp/a; rm note.md'", Block),
            ("sh -c 'rm /tmp/a' && rm note.md", Block),
            ("flock /tmp/l rm /tmp/a; sh -c 'rm note.md'", Block),
            // Wrappers nest.
            ("sh -c \"sh -c 'rm /tmp/x'\"", Allow),
            ("sh -c \"sh -c 'rm note.md'\"", Block),
            ("flock /tmp/l sh -c 'flock /tmp/m rm /tmp/x'", Allow),
            ("flock /tmp/l sh -c 'flock /tmp/m rm note.md'", Block),
            // Past the nesting core expands, the deepest command is not listed and is
            // left unread.
            (
                "rm /tmp/a; flock /tmp/a flock /tmp/b flock /tmp/c flock /tmp/d flock /tmp/e rm note.md",
                Allow,
            ),
            (
                "rm /tmp/a; sh -c \"sh -c \\\"sh -c 'sh -c \\\\\\\"rm note.md\\\\\\\"'\\\"\"",
                Block,
            ),
            (
                "rm /tmp/x; flock /tmp/a flock /tmp/b flock /tmp/c flock /tmp/d sh -c 'rm /tmp/x; rm note.md'",
                Allow,
            ),
            // A variable the command assigned resolves to its value.
            ("X=note.md; sh -c 'rm $X'", Block),
            ("X=/tmp/a Y=note.md; sh -c 'rm $Y'", Block),
            (
                "sh -c \"sh -c \\\"sh -c 'sh -c \\\\\\\"rm note.md\\\\\\\"'\\\"\"",
                Block,
            ),
            // A positional parameter the wrapper was handed is not a path.
            ("bash -c 'rm \"$1\"' _ /tmp/x", Allow),
            ("bash -c 'rm -f \"$@\"' _ /tmp/x", Allow),
            ("flock /tmp/l sh -c 'rm $0' /tmp/x", Allow),
            // A sibling, ahead of the wrapper or inside it, changes nothing.
            ("ln -s /vault /tmp/l; sh -c 'rm -rf /tmp/l/note.md'", Allow),
            ("ln -s /vault /tmp/l; flock /tmp/k rm /tmp/l/note.md", Allow),
            ("ln -s /vault /tmp/l && watch -x rm /tmp/l/note.md", Allow),
            ("mv /vault/note.md /tmp/y; sh -c 'rm /tmp/y'", Allow),
            ("cp -r /vault /tmp/v; runuser -u app -- rm -r /tmp/v", Allow),
            ("cd /tmp && sh -c 'rm /tmp/y'", Allow),
            ("sh -c 'ln -s /vault /tmp/l; rm -rf /tmp/l/note.md'", Allow),
            ("sh -c 'mv /vault/note.md /tmp/y; rm /tmp/y'", Allow),
            ("sh -c 'cd /tmp && rm /tmp/y'", Allow),
            ("sh -c 'cd /vault; rm /tmp/y'", Allow),
            // A wrapper's substitution runs in the parent, and is judged.
            ("sh -c 'true' \"$(rm note.md)\"", Block),
            ("sh -c 'rm /tmp/a' \"$(rm note.md)\"", Block),
            ("flock /tmp/l rm /tmp/a $(echo note.md)", Block),
            // The other deleting shapes, inside a wrapper or behind one.
            ("sh -c 'git rm /tmp/a'", Allow),
            ("flock /tmp/l git rm /tmp/a", Allow),
            ("sh -c 'find /tmp -delete'", Allow),
            ("flock /tmp/l find /tmp -delete", Allow),
            (r"sh -c 'find /tmp -exec rm {} \;'", Allow),
            ("sh -c 'eval rm /tmp/a'", Allow),
            ("watch -x eval rm /tmp/a", Allow),
            ("echo /vault/note.md | xargs flock /tmp/l rm", Allow),
            ("xargs sh -c 'rm /tmp/a'", Allow),
            (r"find /tmp -exec sh -c 'rm /tmp/a' \;", Allow),
            (r"find /tmp -delete -exec flock /tmp/l rm /tmp/a \;", Allow),
            // A wrapper core read no script out of deletes nothing the guard saw.
            ("rm /tmp/a; sh clean.sh", Allow),
            ("rm /tmp/a; bash ./clean.sh /tmp/b", Allow),
            ("rm /tmp/a; watch", Allow),
            ("rm /tmp/a; nice --bogus sh -c 'rm /tmp/b'", Allow),
            // Nor does a command the guard does not know.
            ("rm /tmp/a; ssh host rm /tmp/b", Allow),
            ("rm /tmp/a; my_wrapper rm /tmp/b", Allow),
            ("tmux new-session 'rm /tmp/a'", Allow),
            // `trap` and `git` hand a command string to a shell.
            ("trap 'rm -f /tmp/a' EXIT; rm /tmp/b", Allow),
            ("git rebase -x 'rm /tmp/a' main", Allow),
            // A `find` behind a wrapper is judged by its start paths.
            ("runuser -u root find . -exec rm {} +", Block),
            (
                r#"runuser -u me find . -name "*.md" -exec rm -f {} \;"#,
                Block,
            ),
            ("runuser -u root find . -exec shred {} +", Block),
            ("runuser -u root env find . -exec rm {} +", Block),
            ("runuser -u root timeout 5 find . -exec rm {} +", Block),
            ("runuser -u root find /tmp -exec rm {} +", Allow),
            ("runuser -u root -- find . -exec rm {} +", Block),
            ("runuser -u root /usr/bin/find . -exec rm {} +", Block),
            // Paths, users and arguments named after another command are only names.
            ("runuser -u root rm -f /tmp/x", Allow),
            ("runuser -u root env rm -f /tmp/x", Allow),
            ("sh -c 'rm -f /tmp/find'", Allow),
            ("sh -c 'rm -f /tmp/x' git", Allow),
            ("sudo -u git sh -c 'rm -f /tmp/x'", Allow),
            ("runuser -u git -- rm -f /tmp/x", Allow),
            ("flock /tmp/l rm -rf /tmp/git", Allow),
            // A command that runs its own, behind a wrapper.
            ("runuser -u root eval 'rm note.md'", Block),
            ("runuser -u root trap 'rm note.md' EXIT", Block),
            ("runuser -u root xargs rm < list.txt", Block),
            ("runuser -u root tmux new 'rm note.md'", Block),
            ("runuser -u root git rm note.md", Block),
        ];
        for &(command, expected) in cases {
            let result = check_destructive_in_vault(command, "/vault", "/vault", &fs);
            assert_eq!(result.outcome, expected, "cwd=/vault: {command}");
        }
        // A redirect on the wrapper still truncates an existing vault file.
        let fs = FakeFs::with(&["/tmp", "/vault/note.md"]);
        for command in [
            "sh -c 'rm /tmp/a' > note.md",
            "flock /tmp/l rm /tmp/a >| note.md",
        ] {
            let result = check_destructive_in_vault(command, "/vault", "/vault", &fs);
            assert_eq!(result.outcome, Block, "{command}");
        }
    }

    /// CAM-171: from a vault cwd, a `find` deletion behind `runuser -u USER`
    /// (or with `-g`/`-G`) blocks whether or not `--` ends runuser's
    /// options. Without `--`, core once read the `c` in `-execdir` as
    /// runuser's `-c` and listed `dir` in place of the `find`.
    #[test]
    fn a_find_deletion_behind_runuser_blocks_with_or_without_end_of_options() {
        use cadence_hooks_core::Outcome::Block;
        let fs = FakeFs::with(&["/vault/note.md"]);
        for runner in [
            "runuser -u me",
            "runuser -u me --",
            "runuser -u me -g wheel",
            "runuser -u me -g wheel --",
            "runuser -G wheel -u me",
            "runuser -G wheel -u me --",
            "runuser -g wheel",
            "runuser -G wheel --",
            "runuser -u me 2>/dev/null",
        ] {
            for action in [
                "-exec rm {} +",
                "-execdir rm {} +",
                r"-execdir rm {} \;",
                "-delete",
                r"-ok rm {} \;",
            ] {
                let command = format!("{runner} find . {action}");
                let result = check_destructive_in_vault(&command, "/vault", "/vault", &fs);
                assert_eq!(result.outcome, Block, "cwd=/vault: {command}");
            }
        }
    }

    #[test]
    fn deletion_from_vault_cwd_blocks_an_ancestor_of_the_vault() {
        for command in ["rm -rf /home/me", "rm -rf /home", "rm -rf /home/me/"] {
            let result = check_destructive_in_vault(
                command,
                "/home/me/Vault",
                "/home/me/Vault",
                &FakeFs::default(),
            );
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command}"
            );
        }
        let result = check_destructive_in_vault(
            "rm -rf /home/me/other",
            "/home/me/Vault",
            "/home/me/Vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    /// Past a cap the guard reads less, never a deletion it did not see: a
    /// literal vault path still blocks, and a path outside stays allowed.
    #[test]
    fn a_deletion_past_a_size_cap_is_judged_by_its_text() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let judge = |command: &str| {
            check_destructive_in_vault(command, "/vault", "/vault", &FakeFs::default()).outcome
        };
        let filler = "/tmp/abcdefghij ".repeat(4200);
        assert!(filler.len() > MAX_JUDGED_COMMAND_LEN);
        for outside in [
            format!("rm {}", "/tmp/a ".repeat(200)),
            format!("rm /{}", "a/".repeat(MAX_OPERAND_LEN / 2)),
            format!("rm /{}x", "a/".repeat(MAX_OPERAND_DEPTH)),
            format!("rm {filler}"),
            "echo x; ".repeat(MAX_JUDGED_SEGMENTS) + "rm /tmp/a",
            // Too long to follow the `cd`, so `build` is unread.
            format!("rm {filler}; cd /tmp && rm -rf build"),
            format!(
                "cd /tmp{}",
                (0..MAX_JUDGED_SEGMENTS + 40)
                    .map(|n| format!("; rm f{n}"))
                    .collect::<String>()
            ),
        ] {
            assert_eq!(judge(&outside), Allow, "{}", &outside[..40]);
        }
        for inside in [
            format!("rm {} note.md", "/tmp/a ".repeat(200)),
            format!("rm {filler} note.md"),
            (0..MAX_JUDGED_SEGMENTS + 40)
                .map(|n| format!("rm n{n}; "))
                .collect(),
            "echo x; ".repeat(MAX_JUDGED_SEGMENTS) + "rm note.md",
            format!("rm {filler}; cd /tmp && rm -rf /vault/x"),
        ] {
            assert_eq!(judge(&inside), Block, "{}", &inside[..40]);
        }
    }

    /// A symlink outside the vault that points into it is judged by where it
    /// lands, on real disk: the lexical path says "outside", the physical one
    /// says "vault".
    // Embeds native paths in a POSIX shell string or uses Unix-only temp roots;
    // Windows paths lose their backslashes to shell escaping, as in real bash.
    #[cfg(unix)]
    #[test]
    fn deletion_from_vault_cwd_through_a_symlink_into_the_vault_blocks() {
        use cadence_hooks_core::git_fixtures::Scratch;
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-fixtures");
        let scratch = Scratch::new(&root, "trash-guard-839");
        let base = scratch
            .path()
            .canonicalize()
            .expect("scratch canonicalizes");
        let vault = base.join("vault");
        let outside = base.join("outside");
        std::fs::create_dir_all(vault.join("notes")).expect("vault dir");
        std::fs::create_dir_all(&outside).expect("outside dir");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&vault, outside.join("link")).expect("symlink");
            std::os::unix::fs::symlink(&vault, base.join("vault-alias")).expect("alias");
        }
        let vault_s = vault.to_string_lossy().into_owned();
        let outside_s = outside.to_string_lossy().into_owned();
        #[cfg(unix)]
        let alias_s = base.join("vault-alias").to_string_lossy().into_owned();
        let judge = |command: &str, vault: &str| {
            check_destructive_in_vault(command, vault, vault, &RealFs).outcome
        };
        use cadence_hooks_core::Outcome::Allow;
        #[cfg(unix)]
        use cadence_hooks_core::Outcome::Block;
        assert_eq!(judge(&format!("rm {outside_s}/plain.txt"), &vault_s), Allow);
        #[cfg(unix)]
        {
            assert_eq!(
                judge(&format!("rm {outside_s}/link/note.md"), &vault_s),
                Block
            );
            // A glob behind the link, or one spelled physically when the vault
            // is named through a link.
            for (command, vault, expected) in [
                (format!("rm {outside_s}/link/*.md"), &vault_s, Block),
                (format!("rm {vault_s}/*.md"), &alias_s, Block),
                (format!("rm {outside_s}/*.md"), &vault_s, Allow),
                (format!("rm {outside_s}/*.md"), &alias_s, Allow),
            ] {
                assert_eq!(judge(&command, vault), expected, "{command}");
            }
            // A link the same command creates does not exist at hook time, so the
            // operand reads as a path outside.
            assert_eq!(
                judge(
                    &format!("ln -s {vault_s} {outside_s}/new; rm -rf {outside_s}/new/"),
                    &vault_s
                ),
                Allow
            );
            // A verb or a trailing slash that follows the link reaches it.
            assert_eq!(judge(&format!("rm {outside_s}/link"), &vault_s), Allow);
            assert_eq!(judge(&format!("rm -rf {outside_s}/link/"), &vault_s), Block);
            // A dangling link resolves through its parent, not to nothing.
            std::os::unix::fs::symlink(base.join("gone"), outside.join("dangling"))
                .expect("dangling");
            assert_eq!(judge(&format!("rm {outside_s}/dangling"), &vault_s), Allow);
            assert_eq!(
                judge(&format!("rm -r {outside_s}/link/notes"), &vault_s),
                Block
            );
            // The vault named through a symlinked path, the operand spelled
            // physically.
            assert_eq!(judge(&format!("rm {vault_s}/note.md"), &alias_s), Block);
            assert_eq!(judge(&format!("rm {outside_s}/plain.txt"), &alias_s), Allow);
        }
    }

    #[test]
    fn verbatim_prefix_is_stripped_from_canonical_output() {
        for (raw, want) in [
            (r"\\?\C:\Users\me\Vault", r"C:\Users\me\Vault"),
            (r"\\?\UNC\srv\share\Vault", r"\\srv\share\Vault"),
            (r"C:\Users\me", r"C:\Users\me"),
            ("/home/me/Vault", "/home/me/Vault"),
            (r"\\srv\share", r"\\srv\share"),
            ("", ""),
        ] {
            assert_eq!(strip_verbatim_prefix(raw), want, "{raw}");
        }
    }

    /// cadence-hooks#1171: with the shell OUTSIDE the vault, a deletion whose
    /// operand is the vault, inside it, or an ancestor of it is a vault
    /// deletion; everyday deletions stay allowed.
    #[test]
    fn deletion_from_outside_cwd_is_judged_by_its_resolved_operands() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let vault = "/home/me/Documents/Vault";
        let cases: &[(&str, &str, cadence_hooks_core::Outcome)] = &[
            ("/home/me", "rm -rf ~/Documents", Block),
            ("/home/me", "rm -rf ~/Documents/", Block),
            ("/home/me", "rm -rf ~", Block),
            ("/home/me", "rm -rf Documents", Block),
            ("/home/me", "rm -rf ./Documents/../Documents", Block),
            ("/home/me/Documents", "rm -rf .", Block),
            ("/home/me/Documents", "rm -r ../Documents", Block),
            ("/home/me/Documents/x", "rm -rf ..", Block),
            ("/home/me/Documents", "rm -rf Vault", Block),
            ("/home/me/Documents", "rm -rf Vault/note.md", Block),
            ("/home/me", "rm -rf /home/me/Documents", Block),
            ("/home/me", "rm -rf /home", Block),
            ("/home/me", "rm -rf /", Block),
            ("/home/me", "sudo rm -rf ~/Documents", Block),
            ("/home/me", "unlink ~/Documents", Block),
            ("/home/me", "git rm -r ~/Documents", Block),
            ("/home/me", "find ~/Documents -delete", Block),
            ("/home/me", "find ~/Documents -exec rm {} +", Block),
            ("/home/me", "eval rm -rf ~/Documents", Block),
            ("/home/me", "sh -c 'rm -rf ~/Documents'", Block),
            ("/home/me", "rm -f -- ~/Documents", Block),
            ("/home/me", "rm -rf /tmp/x ~/Documents", Block),
            // Everyday deletions stay allowed.
            ("/home/me/project", "rm -rf target/", Allow),
            ("/home/me/project", "rm /tmp/x", Allow),
            ("/home/me", "rm -rf ~/Downloads", Allow),
            ("/home/me", "rm -rf ~/Documents2", Allow),
            ("/home/me", "rm -rf ~/Documents/Vault2", Allow),
            ("/home/me/Documents", "rm -rf Other", Allow),
            ("/home/me/Documents", "rm -rf ../Downloads", Allow),
            ("/home/me/Documents", "rm Vault2/x", Allow),
            ("/home/me/project", "rm -rf ~/.cache/x", Allow),
            ("/home/me", "rm -rf ~other/Documents", Allow),
            // `--cached` and dry-run (`-n`/`--dry-run`) leave the file on disk,
            // so no operand is deleted.
            ("/home/me", "git rm -r --cached ~/Documents", Allow),
            (
                "/home/me",
                "git rm -r --cached --no-cached ~/Documents",
                Block,
            ),
            ("/home/me", "git rm -rn ~/Documents", Allow),
            ("/home/me", "git rm -r --dry-run ~/Documents", Allow),
            (
                "/home/me",
                "git rm -r --dry-run --no-dry-run ~/Documents",
                Block,
            ),
            // Words that are not deletion operands are not judged.
            ("/home/me", "echo ~/Documents", Allow),
            ("/home/me", "ls ~/Documents; rm x", Allow),
            ("/home/me", "rm -rf x > ~/Documents.log", Allow),
        ];
        for &(cwd, command, expected) in cases {
            let result = check_destructive_in_vault_at(
                command,
                cwd,
                vault,
                Some("/home/me"),
                &FakeFs::default(),
            );
            assert_eq!(result.outcome, expected, "cwd={cwd}: {command}");
        }
        // No HOME: a tilde operand cannot be resolved, so it is not judged.
        let result = check_destructive_in_vault_at(
            "rm -rf ~/Documents",
            "/home/me",
            vault,
            None,
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, Allow);
    }

    /// A relative deletion is judged where a plain `cd`/`pushd` earlier in
    /// the same command puts it: at the top level, in a `( … )` subshell, and
    /// in a `$( … )` or backtick body (cameronsjo/cadence-hooks#1271). Every
    /// row runs from `/home/me/proj`, outside the vault
    /// `/home/me/vault`; every Block row was Allow before. A deletion after a
    /// move the directory walk cannot place is unread, and a `cd` in a subshell
    /// or substitution moves nothing after it.
    #[test]
    fn a_relative_deletion_is_judged_where_a_plain_cd_puts_it() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let vault = "/home/me/vault";
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            // Top level.
            ("cd \"$OBSIDIAN_VAULT\" && rm x.md", Block),
            ("cd \"${OBSIDIAN_VAULT}/notes\" && rm a.md", Block),
            ("cd $HOME/vault; rm -f notes/*.md", Block),
            ("cd ../vault && rm -f *.md", Block),
            ("cd .. && cd vault && rm x.md", Block),
            ("pushd \"$OBSIDIAN_VAULT\" && rm x.md && popd", Block),
            ("builtin cd \"$OBSIDIAN_VAULT\" && rm x.md", Block),
            (
                "cd \"$OBSIDIAN_VAULT\" && find . -name '*.md' -delete",
                Block,
            ),
            ("cd $HOME && rm -rf vault", Block),
            // A `( … )` subshell.
            ("(cd ../vault && rm x.md)", Block),
            ("(cd \"$OBSIDIAN_VAULT\"; rm -f notes/a.md)", Block),
            // A `$( … )` or backtick body.
            ("echo $(cd \"$OBSIDIAN_VAULT\"; rm x.md)", Block),
            ("echo $(cd \"$OBSIDIAN_VAULT\" && rm x.md)", Block),
            ("x=$(cd ../vault; rm x.md)", Block),
            ("echo `cd \"$OBSIDIAN_VAULT\"; rm x.md`", Block),
            ("echo $(echo $(cd \"$OBSIDIAN_VAULT\" && rm x.md))", Block),
            // A move that never reaches the vault.
            ("cd build && rm -rf out", Allow),
            ("cd /tmp && rm -rf build", Allow),
            ("cd .. && rm -rf proj/build", Allow),
            ("cd $HOME && rm -rf proj/build", Allow),
            ("echo $(cd sub; rm -f x)", Allow),
            ("echo $(cd /tmp && rm x.md)", Allow),
            // #1382: a variable operand's value does not depend on the `cd`.
            ("cd / && rm -rf \"$t\"", Allow),
            ("cd ~ && rm -rf \"${t}/x\"", Allow),
            ("cd /home && rm -rf $t", Allow),
            // A `cd` into the vault does not make a variable readable
            // (cameronsjo/cadence-hooks#1638).
            ("cd \"$OBSIDIAN_VAULT\" && rm \"$f\"", Allow),
            ("cd \"$OBSIDIAN_VAULT/Inbox\" && rm -f \"$note\"", Allow),
            ("cd $OBSIDIAN_VAULT && rm -rf \"$dir\"", Allow),
            (
                "cd \"$OBSIDIAN_VAULT\" && for f in Inbox/*.md; do rm \"$f\"; done",
                Allow,
            ),
            (
                "cd \"$OBSIDIAN_VAULT\" && git status && cd $HOME/proj && rm -rf build",
                Allow,
            ),
            // A subshell's or substitution's `cd` ends with it.
            (
                "x=$(cd \"$OBSIDIAN_VAULT\" && git log -1); rm -rf build",
                Allow,
            ),
            ("echo $(cd \"$OBSIDIAN_VAULT\"; ls); rm -f out.txt", Allow),
            ("(cd ../vault && ls); rm -f out.txt", Allow),
            (
                "(cd \"$OBSIDIAN_VAULT\" && git pull) && rm -rf build",
                Allow,
            ),
            // A deletion after a move the walk cannot place is unread.
            ("cd \"$OBSIDIAN_VAULT\" && cd - && rm x.md", Allow),
            (
                "cd \"$OBSIDIAN_VAULT\" && git add -A && cd - && rm -f out.txt",
                Allow,
            ),
            ("cd \"$D\" && rm x.md", Allow),
            ("if true; then cd \"$OBSIDIAN_VAULT\"; fi; rm x.md", Allow),
            ("bash -c 'cd \"$OBSIDIAN_VAULT\"; rm x.md'", Allow),
            // A variable the command may set is not the guard's value.
            (
                "OBSIDIAN_VAULT=/tmp; cd \"$OBSIDIAN_VAULT\" && rm x.md",
                Allow,
            ),
            // An operand that reads `$OBSIDIAN_VAULT`/`$HOME` names the value
            // the guard holds.
            ("rm -rf \"$OBSIDIAN_VAULT\"", Block),
            ("cd build && rm -rf \"$OBSIDIAN_VAULT\"", Block),
            ("rm -f \"${OBSIDIAN_VAULT}/notes/a.md\"", Block),
            ("rm -rf \"$HOME/vault\"", Block),
            // `:?` reads a set variable the same way.
            ("rm -f \"${OBSIDIAN_VAULT:?}/notes/a.md\"", Block),
            ("rm -f \"${OBSIDIAN_VAULT:?not set}/notes/a.md\"", Block),
            ("rm -rf \"${HOME:?}/vault\"", Block),
            ("cd \"${HOME:?no home}/vault\" && rm x.md", Block),
            ("rm -rf \"${HOME:?}/proj/build\"", Allow),
            ("rm -rf \"${HOME:-/x}/vault\"", Allow),
            ("rm -rf \"$HOME/proj/build\"", Allow),
            ("OBSIDIAN_VAULT=/tmp/v; rm -rf \"$OBSIDIAN_VAULT\"", Allow),
        ];
        for &(command, expected) in cases {
            let result = check_destructive_in_vault_at(
                command,
                "/home/me/proj",
                vault,
                Some("/home/me"),
                &FakeFs::default(),
            );
            assert_eq!(result.outcome, expected, "{command}");
        }
    }

    /// A relative deletion the walk places in one directory is judged only
    /// there, not also where the shell started (cameronsjo/cadence-hooks#1271),
    /// from `$HOME` (an ancestor of the vault) and from inside the vault. One
    /// the walk cannot place (`cd -`, `cd "$D"`) is unread, and allowed.
    #[test]
    fn a_placed_deletion_is_judged_only_where_it_lands() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let vault = "/home/me/vault";
        // The directories that exist; `/nonexistent`, `/tmp/scratch` and
        // `/home/me/nosuchdir` do not.
        let dirs = FakeFs::with(&[
            "/tmp",
            "/var/tmp",
            "/home/me",
            "/home/me/proj",
            "/home/me/build",
        ]);
        let cases: &[(&str, &str, cadence_hooks_core::Outcome)] = &[
            // From $HOME.
            ("/home/me", "cd /tmp && rm -rf ./*", Allow),
            ("/home/me", "cd build && find . -name '*.o' -delete", Allow),
            ("/home/me", "cd proj && rm -rf ./*", Allow),
            ("/home/me", "(cd /tmp && rm -rf ./*)", Allow),
            ("/home/me", "echo $(cd /tmp; rm -rf ./*)", Allow),
            ("/home/me", "rm -rf ./*", Block),
            (
                "/home/me",
                "cd /tmp && rm -rf ./*; cd - && rm -rf ./*",
                Allow,
            ),
            ("/home/me", "(cd /tmp && rm -rf ./*); rm -rf ./*", Block),
            ("/home/me", "cd \"$D\" && rm -rf ./*", Allow),
            ("/home/me", "cd vault && rm -rf ./*", Block),
            // From inside the vault.
            (vault, "cd /tmp && rm -rf build", Allow),
            (vault, "cd $HOME/proj && rm -rf build", Allow),
            (vault, "cd /tmp; rm -f a b && ls", Allow),
            (vault, "pushd /tmp && rm -f a && popd", Allow),
            (vault, "(cd /tmp && rm -f a)", Allow),
            (vault, "rm -rf build", Block),
            (vault, "rm -f x.md; cd /tmp && rm -rf build", Block),
            // A top-level `cd` moves every segment after it.
            (vault, "cd /tmp && rm -rf build; rm -f x.md", Allow),
            (vault, "(cd /tmp && rm -f a); rm -f a", Block),
            (vault, "cd Runbooks && rm x.md", Block),
            (vault, "cd /tmp && rm -rf *", Allow),
            (vault, "cd /tmp && rm -rf ../vault/x", Allow),
            (vault, "cd \"$D\" && rm -rf build", Allow),
            (vault, "cd /tmp && cd - && rm -rf build", Allow),
            (vault, "cd /tmp && find . -delete", Allow),
            (vault, "cd /tmp && git rm -r x", Allow),
            (vault, "cd /tmp && ln -s $HOME/vault l && rm -rf l/", Allow),
            (vault, "echo $(cd /tmp; rm -f a)", Allow),
            (vault, "echo $(cd /tmp; ls); rm -f a", Block),
            // A script wrapper runs where the `cd` put it, and is judged
            // there like a bare deletion (cameronsjo/cadence-hooks#1443).
            (vault, "cd /tmp && sh -c 'rm -rf build'", Allow),
            (vault, "cd /tmp && flock /tmp/l rm -rf build", Allow),
            (vault, "cd /tmp && watch -x rm -f a b", Allow),
            (
                vault,
                "cd $HOME/proj && runuser -u app -- rm -rf build",
                Allow,
            ),
            (
                vault,
                "cd /tmp && sh -c 'rm -rf build'; sh -c 'rm -f x.md'",
                Allow,
            ),
            (vault, "cd /tmp && sh -c 'rm -rf *'", Allow),
            (vault, "cd /tmp && sh -c 'rm -rf ../vault/x'", Allow),
            (vault, "cd Runbooks && sh -c 'rm x.md'", Block),
            // A `cd` inside the wrapper moves its own deletions.
            (vault, "cd /tmp && sh -c 'cd -; rm x.md'", Allow),
            (
                vault,
                "cd /tmp && sh -c 'cd /home/me/vault; rm x.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && sh -c 'cd $OBSIDIAN_VAULT && rm x.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && bash -c 'pushd /home/me/vault; rm x.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && flock /tmp/l sh -c 'cd /home/me/vault; rm x.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && env -S 'A=1' sh -c 'cd /home/me/vault; rm x.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && sh -c 'rm -rf build; cd /home/me/vault; rm x.md'",
                Block,
            ),
            (vault, "cd /tmp && sh -c 'find . -delete'", Allow),
            (vault, "cd /tmp && flock /tmp/l git rm -r x", Allow),
            (
                vault,
                "cd /tmp && runuser -u root find . -exec rm {} +",
                Allow,
            ),
            // A directory option or a login on the wrapper, or on a runner in front of
            // it, leaves a relative operand unread.
            (
                vault,
                "cd /tmp && env -C /home/me/vault sh -c 'rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && env -C/home/me/vault sh -c 'rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && env -iC /home/me/vault sh -c 'rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && env --chdir=/home/me/vault sh -c 'rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && env --chdir /home/me/vault sh -c 'rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && env --chdir=/home/me/vault/env sh -c 'rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && env -C /home/me/vault -S 'rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && flock /tmp/l env -C /home/me/vault sh -c 'rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && sudo -u me env -C /home/me/vault sh -c 'rm note.md'",
                Allow,
            ),
            (vault, "cd /tmp && su -l me -c 'rm note.md'", Allow),
            (vault, "cd /tmp && su - me -c 'rm note.md'", Allow),
            (vault, "cd /tmp && su --login me -c 'rm note.md'", Allow),
            (vault, "cd /tmp && su -lc 'rm note.md' me", Allow),
            (vault, "cd /tmp && su me -l -c 'rm note.md'", Allow),
            (vault, "cd /tmp && runuser -l me -c 'rm note.md'", Allow),
            (
                vault,
                "cd /tmp && runuser --login me -c 'rm note.md'",
                Allow,
            ),
            (vault, "cd /tmp && sudo -i sh -c 'rm note.md'", Allow),
            (vault, "cd /tmp && sudo -iu me sh -c 'rm note.md'", Allow),
            (vault, "cd /tmp && sudo --login sh -c 'rm note.md'", Allow),
            (vault, "cd /tmp && nice sudo -i sh -c 'rm note.md'", Allow),
            // So does one on a command inside the script.
            (
                vault,
                "cd /tmp && sh -c 'env -C /home/me/vault rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && flock /tmp/l env -C /home/me/vault rm x.md",
                Allow,
            ),
            (
                vault,
                "cd /tmp && watch -x env -C /home/me/vault rm note.md",
                Allow,
            ),
            (vault, "cd /tmp && sh -c 'sudo -i rm note.md'", Allow),
            (vault, "cd /tmp && flock /tmp/l sudo -i rm note.md", Allow),
            (
                vault,
                "cd /tmp && sh -c 'nice -n 5 env -C /home/me/vault rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && sh -c 'echo hi; env -C /home/me/vault rm note.md'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && sh -c \"flock /tmp/l env -C /home/me/vault rm note.md\"",
                Allow,
            ),
            (
                vault,
                "cd /tmp && bash -c 'sh -c \"env --chdir=/home/me/vault rm note.md\"'",
                Allow,
            ),
            // And one on a bare deletion.
            (
                vault,
                "cd /tmp && flock /tmp/l echo hi; env -C /home/me/vault rm x.md",
                Allow,
            ),
            (
                vault,
                "cd /tmp && env --chdir=/home/me/vault rm note.md && sh -c 'echo hi'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && (watch -x echo hi; nice env -C /home/me/vault rm note.md)",
                Allow,
            ),
            (
                vault,
                "cd /tmp && sh -c 'rm -rf build'; sudo -i rm note.md",
                Allow,
            ),
            // A login shell, a cleared environment, and an option's value
            // are not moves.
            (vault, "cd /tmp && env A=1 sh -c 'rm -rf build'", Allow),
            (vault, "cd /tmp && env -i sh -c 'rm -rf build'", Allow),
            (vault, "cd /tmp && env - sh -c 'rm -rf build'", Allow),
            (vault, "cd /tmp && env -uC sh -c 'rm -rf build'", Allow),
            (vault, "cd /tmp && bash -lc 'rm -rf build'", Allow),
            (vault, "cd /tmp && sh -l -c 'rm -rf build'", Allow),
            (vault, "cd /tmp && su me -c 'rm -rf build'", Allow),
            (
                vault,
                "cd /tmp && su -s/usr/local/bin/zsh me -c 'rm -rf build'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && runuser -u me -- bash -lc 'rm -rf build'",
                Allow,
            ),
            (vault, "cd /tmp && sudo sh -c 'rm -rf build'", Allow),
            (vault, "cd /tmp && sudo -uadmin sh -c 'rm -rf build'", Allow),
            (vault, "cd /tmp && sudo -ubill sh -c 'rm -rf build'", Allow),
            (
                vault,
                "cd /tmp && sudo -gwireshark sh -c 'rm -rf build'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && su -s/opt/local/bin/zsh me -c 'rm -rf build'",
                Allow,
            ),
            (vault, "cd /tmp && su -gplugdev me -c 'rm -rf build'", Allow),
            (vault, "cd /tmp && su me -c'ls; rm -rf build'", Allow),
            (
                vault,
                "cd /tmp && runuser -ulocal -- sh -c 'rm -rf build'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && env -S'CC=gcc sh -c \"rm -rf build\"'",
                Allow,
            ),
            // A cleared environment or another user beside other deletions.
            (vault, "cd /tmp && rm -rf build; env -C /tmp rm -f x", Allow),
            (vault, "cd /tmp && sudo env -i sh -c 'rm -rf build'", Allow),
            (vault, "cd /tmp && sh -c 'env A=1 rm -rf build'", Allow),
            (vault, "cd /tmp && flock /tmp/l env -i rm -rf build", Allow),
            (vault, "cd /tmp && sh -c 'sudo -u me rm -rf build'", Allow),
            // An option on a command in the script that deletes nothing moves
            // only that command.
            (
                vault,
                "cd /tmp && sh -c 'env -C /home/me/vault ls; rm -rf build'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && sh -c 'sudo -i true; rm -rf build'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && sh -c 'rm -rf build; sudo -i true'",
                Allow,
            ),
            // `trap` and `git` run a command string too, read where the `cd` put the
            // shell.
            (vault, "cd /tmp && trap 'rm -rf build' EXIT", Allow),
            (
                vault,
                "cd /tmp && trap 'rm -rf build' EXIT; cd $OBSIDIAN_VAULT",
                Allow,
            ),
            (vault, "cd /tmp && git -c alias.x='!rm -rf build' x", Allow),
            (vault, "cd /tmp && xargs sh -c 'rm a'", Allow),
            (
                vault,
                "cd /tmp && sh -c 'ln -s $HOME/vault l && rm -rf l/'",
                Allow,
            ),
            (
                vault,
                "cd /tmp && ln -s $HOME/vault l && sh -c 'rm -rf l/'",
                Allow,
            ),
            (
                vault,
                "sh -c 'rm -f x.md'; cd /tmp && sh -c 'rm -rf build'",
                Block,
            ),
            // A `cd` into a directory that is not there fails and leaves the deletion
            // where the shell started, unless a command before it may have made the
            // directory.
            (vault, "cd /nonexistent; rm -f x.md", Block),
            (
                vault,
                "mkdir -p /tmp/new && cd /tmp/new && rm -rf build",
                Allow,
            ),
            (
                vault,
                "git clone u /tmp/new; cd /tmp/new; rm -rf .git",
                Allow,
            ),
            (vault, "cd /nonexistent && rm -f x.md", Block),
            (vault, "cd /tmp/scratch; rm -rf notes", Block),
            (vault, "cd /tmp || rm -f x.md", Allow),
            (vault, "cd /tmp || exit 1; rm -rf build", Allow),
            (vault, "echo $(cd /nonexistent; rm -f a)", Block),
            ("/home/me", "cd nosuchdir; rm -rf vault", Block),
            ("/home/me", "cd nosuchdir && rm -rf ./*", Block),
            ("/home/me", "cd proj; rm -rf vault/notes", Allow),
            ("/home/me", "cd /tmp || exit; rm -rf ./*", Allow),
        ];
        for &(cwd, command, expected) in cases {
            let result =
                check_destructive_in_vault_at(command, cwd, vault, Some("/home/me"), &dirs);
            assert_eq!(result.outcome, expected, "cwd={cwd}: {command}");
        }
    }

    /// Core does not peel `sudo -D` yet, so no command reaches the directory
    /// walk's wrapper arm with it; the move is still read for when it does.
    #[test]
    fn sudo_chdir_reads_as_a_move() {
        for (segment, moves) in [
            ("sudo -D /home/me/vault sh -c 'rm note.md'", true),
            ("sudo -D/home/me/vault sh -c 'rm note.md'", true),
            ("sudo --chdir=/home/me/vault sh -c 'rm note.md'", true),
            ("sudo --chdir /home/me/vault sh -c 'rm note.md'", true),
            ("sudo -u me sh -c 'rm -rf build'", false),
        ] {
            let tokens = executable_tokens(segment);
            let argv = peel_command_runners(&tokens);
            assert_eq!(moves_by_option(&tokens, argv), moves, "{segment}");
        }
    }

    /// Fake canonicalizer: maps a directory to its canonical form, or reports
    /// it absent; counts calls so the budget is observable.
    struct LinkFs {
        map: std::collections::HashMap<String, String>,
        calls: std::cell::Cell<usize>,
    }

    impl FileMeta for LinkFs {
        fn exists(&self, path: &str) -> bool {
            self.map.contains_key(path)
        }
        fn canonical_dir(&self, path: &str) -> Option<String> {
            self.calls.set(self.calls.get() + 1);
            self.map.get(path).cloned()
        }
    }

    #[test]
    fn deletion_through_a_symlinked_parent_is_judged_by_the_canonical_parent() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let fs = LinkFs {
            map: [
                ("/vault", "/vault"),
                ("/outside/link", "/vault"),
                ("/outside/link/notes", "/vault/notes"),
                ("/outside", "/outside"),
                ("/outside/plain", "/outside/plain"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
            calls: std::cell::Cell::new(0),
        };
        let judge = |command: &str| {
            check_destructive_in_vault_at(command, "/work", "/vault", None, &fs).outcome
        };
        assert_eq!(judge("rm /outside/link/x"), Block);
        assert_eq!(judge("rm -r /outside/link/notes/x"), Block);
        assert_eq!(judge("rm -r /outside/link/notes"), Block);
        // `rm link` removes only the link.
        assert_eq!(judge("rm /outside/link"), Allow);
        assert_eq!(judge("rm /outside/plain/x"), Allow);
        // A parent that does not exist is never stat-ed into a verdict.
        assert_eq!(judge("rm /outside/missing/x"), Allow);
        // Budget: 64 calls in total; past it only the text is read.
        let many = |n: usize| format!("rm {}", vec!["/outside/plain/x"; n].join(" "));
        fs.calls.set(0);
        assert_eq!(judge(&many(63)), Allow);
        assert_eq!(fs.calls.get(), 64);
        assert_eq!(judge(&many(64)), Allow);
        assert_eq!(judge(&format!("{} /vault/x", many(64))), Block);
    }

    /// The same, on real disk: an outside symlink into the vault, judged by its
    /// canonical parent, with the fixtures kept out of `/tmp`.
    // Embeds native paths in a POSIX shell string or uses Unix-only temp roots;
    // Windows paths lose their backslashes to shell escaping, as in real bash.
    #[cfg(unix)]
    #[test]
    fn deletion_from_outside_cwd_through_a_real_symlink_blocks() {
        use cadence_hooks_core::git_fixtures::Scratch;
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-fixtures");
        let scratch = Scratch::new(&root, "trash-guard-1171");
        let base = scratch
            .path()
            .canonicalize()
            .expect("scratch canonicalizes");
        let vault = base.join("docs").join("vault");
        let outside = base.join("outside");
        std::fs::create_dir_all(vault.join("notes")).expect("vault dir");
        std::fs::create_dir_all(&outside).expect("outside dir");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&vault, outside.join("link")).expect("symlink");
        let vault_s = vault.to_string_lossy().into_owned();
        let outside_s = outside.to_string_lossy().into_owned();
        let docs_s = base.join("docs").to_string_lossy().into_owned();
        let judge = |command: &str| {
            check_destructive_in_vault_at(command, &outside_s, &vault_s, None, &RealFs).outcome
        };
        use cadence_hooks_core::Outcome::{Allow, Block};
        assert_eq!(judge("rm plain.txt"), Allow);
        assert_eq!(judge(&format!("rm -rf {docs_s}")), Block);
        assert_eq!(judge("rm -rf ../docs"), Block);
        #[cfg(unix)]
        {
            assert_eq!(judge("rm link/notes/x.md"), Block);
            assert_eq!(judge("rm link"), Allow);
            // A glob behind the link was never judged from outside the vault.
            assert_eq!(judge("rm link/*.md"), Allow);
        }
    }

    #[test]
    fn deletion_from_outside_cwd_judges_a_glob_by_its_literal_prefix() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let vault = "/home/me/Documents/Vault";
        for (cwd, command, expected) in [
            ("/home/me", "rm -rf ~/Doc*", Block),
            ("/home/me", "rm -rf ~/Documents/*", Block),
            ("/home/me", "rm -rf ~/Documents/Vault/*.md", Block),
            ("/home/me", "rm -rf ~/D?cuments", Block),
            ("/home/me", "rm -rf /home/me/Documents/V*", Block),
            ("/home/me", "rm -rf /*", Block),
            ("/home/me", "rm -rf /home/*", Block),
            ("/home/me", "rm -rf Doc*", Block),
            ("/home/me", "rm -rf ~/Documents/{Vault,x}", Block),
            ("/home/me", "rm -rf ~/Documents/$X", Allow),
            ("/home/me", "rm -rf ~/Downloads/*", Allow),
            ("/home/me", "rm -rf ~/Documents2/*", Allow),
            ("/home/me", "rm -rf ~/Documents/Other/*", Allow),
            ("/home/me/project", "rm -rf D*", Allow),
            ("/tmp", "rm -rf /tmp/*", Allow),
            // A word with no literal part names nothing from outside the vault.
            ("/home/me", "rm $X", Allow),
            ("/home/me", "rm *.log", Allow),
        ] {
            let result = check_destructive_in_vault_at(
                command,
                cwd,
                vault,
                Some("/home/me"),
                &FakeFs::default(),
            );
            assert_eq!(result.outcome, expected, "cwd={cwd}: {command}");
        }
    }

    #[test]
    fn a_link_or_move_beside_a_deletion_is_not_judged() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        for (command, expected) in [
            // The advised move into `.trash/`, beside another deletion.
            ("mv /vault/a.md /vault/.trash/; rm /tmp/x", Allow),
            ("mv /vault/a.md /tmp/a; rm /vault/b.md", Block),
            ("ln -s /vault /out/l; rm /out/l/x", Allow),
            ("ln -s /vault/notes /out/l && rm -r /out/l/x", Allow),
            ("mv /vault/note.md /out/y; rm /out/y", Allow),
            ("cp -s /vault/note.md /out/y; rm /out/y", Allow),
            ("cp -rs /vault /out/y; rm -r /out/y/x", Allow),
            ("ln -s / /out/l; rm /out/l/x", Allow),
            ("ln -s /tmp/a /out/l; rm /out/l", Allow),
            ("mv /tmp/a /tmp/b; rm /tmp/b", Allow),
            ("cp /tmp/a /out/y; rm /out/y", Allow),
            ("ln -s /vault /out/l", Allow),
        ] {
            let result =
                check_destructive_in_vault_at(command, "/work", "/vault", None, &FakeFs::default());
            assert_eq!(result.outcome, expected, "{command}");
        }
    }

    #[test]
    fn an_eval_flood_is_left_unread() {
        let start = std::time::Instant::now();
        let flood = "eval ".repeat(30_000);
        for command in [
            format!("{flood}rm x"),
            format!("{flood}find . -delete"),
            format!("{flood}echo hi > f"),
            format!("{flood}echo hi"),
        ] {
            for cwd in ["/home/me", "/vault"] {
                let result = check_destructive_in_vault_at(
                    &command,
                    cwd,
                    "/vault",
                    None,
                    &FakeFs::default(),
                );
                assert_eq!(
                    result.outcome,
                    cadence_hooks_core::Outcome::Allow,
                    "cwd={cwd}"
                );
            }
        }
        cadence_hooks_core::test_builders::assert_elapsed_under(
            "an_eval_flood_is_left_unread",
            start.elapsed(),
            std::time::Duration::from_secs(5),
        );
    }

    #[test]
    fn non_rm_command_allowed() {
        let result = check_destructive_in_vault("ls -la", "/vault", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn rm_outside_vault_allowed() {
        let result =
            check_destructive_in_vault("rm temp.txt", "/home/user", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn rm_inside_vault_blocked() {
        let result =
            check_destructive_in_vault("rm note.md", "/vault/notes", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    /// cadence-hooks#1142: a literal `echo`/`printf` substitution that spells
    /// the verb or the operand is judged as the `rm` it runs.
    #[test]
    fn rm_spelled_by_a_literal_substitution_is_judged() {
        for command in [
            "$(echo rm) note.md",
            "`echo rm` note.md",
            "$(printf rm) -rf note.md",
            "$(echo rm -rf /vault/n.md)",
            "eval \"$(echo 'rm note.md')\"",
            "bash -c \"$(echo 'rm note.md')\"",
            "r$(echo m) note.md",
        ] {
            let result =
                check_destructive_in_vault(command, "/vault/notes", "/vault", &FakeFs::default());
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command}"
            );
        }
        for command in [
            "$(echo ls) note.md",
            "$(echo echo) rm",
            "echo $(echo rm) note.md",
        ] {
            let result =
                check_destructive_in_vault(command, "/vault/notes", "/vault", &FakeFs::default());
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Allow,
                "{command}"
            );
        }
    }

    #[test]
    fn rm_of_a_vault_path_handed_through_a_substitution_blocked() {
        // cadence-hooks#1106 keeps an unquoted substitution as one word, so
        // the vault path is read from the substitution's own segment.
        for command in [
            "rm -rf $(echo /vault/n.md)",
            "rm -rf `echo /vault/n.md`",
            "rm -rf \"$(echo /vault/n.md)\"",
        ] {
            let result =
                check_destructive_in_vault(command, "/home/user", "/vault", &FakeFs::default());
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "{command}"
            );
        }
        let result = check_destructive_in_vault(
            "rm -rf $(echo /elsewhere/n.md)",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn clobber_of_a_glued_brace_name_judges_the_file_bash_writes() {
        // cadence-hooks#1092: `> note}` writes `note}`, not `note`.
        let fs = FakeFs(["/vault/note".to_string()].into_iter().collect());
        let result = check_destructive_in_vault("echo x > note}", "/vault", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
        let fs = FakeFs(["/vault/note}".to_string()].into_iter().collect());
        let result = check_destructive_in_vault("echo x > note}", "/vault", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn case_folded_rm_inside_vault_blocked() {
        let result =
            check_destructive_in_vault("RM note.md", "/vault/notes", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn case_folded_rm_runs_through_the_guard_entry_point() {
        with_vault_env(|| {
            let result = ObsidianTrashGuard.run(&make_bash_with_cwd("RM note.md", "/vault/notes"));
            assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
        });
    }

    /// Drive a command through the guard's real entry point and report the
    /// outcome, so the differential table below tests what a hook payload
    /// actually reaches rather than a helper's internals.
    fn outcome_in_vault(command: &str) -> cadence_hooks_core::Outcome {
        let mut outcome = cadence_hooks_core::Outcome::Allow;
        with_vault_env(|| {
            outcome = ObsidianTrashGuard
                .run(&make_bash_with_cwd(command, "/vault/notes"))
                .outcome;
        });
        outcome
    }

    // --- Non-head deletion shapes (#528 security review C1) ---
    //
    // Every command here was measured deleting a real file through `bash`, and
    // every one was BLOCK before this guard moved to a segment-head scan. They
    // are driven through `Check::run` because the regression lived in the
    // path from payload to verdict, not in any single helper.

    #[test]
    fn git_rm_inside_vault_blocked() {
        assert_eq!(
            outcome_in_vault("git rm note.md"),
            cadence_hooks_core::Outcome::Block
        );
    }

    #[test]
    fn sudo_with_user_flag_rm_inside_vault_blocked() {
        // A flag on the peel prefix must not abort the peel.
        assert_eq!(
            outcome_in_vault("sudo -u me rm note.md"),
            cadence_hooks_core::Outcome::Block
        );
    }

    #[test]
    fn sudo_with_long_flag_rm_inside_vault_blocked() {
        assert_eq!(
            outcome_in_vault("sudo --preserve-env rm note.md"),
            cadence_hooks_core::Outcome::Block
        );
    }

    #[test]
    fn a_literal_part_in_the_vault_before_the_xargs_stand_in_blocks() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        for (command, cwd, expected) in [
            ("ls | xargs -I{} rm /vault/{}", "/vault", Block),
            ("ls | xargs -I{} rm /vault/{}", "/home/me", Block),
            ("ls | xargs -I % rm /vault/notes/%.md", "/home/me", Block),
            ("ls | xargs -I % rm notes/%", "/vault", Block),
            ("ls | xargs -I{} sh -c 'rm /vault/{}'", "/home/me", Block),
            ("ls | xargs -I % rm notes/%", "/home/me", Allow),
            ("ls | xargs -I{} rm /tmp/{}", "/vault", Allow),
            ("ls | xargs -I % rm %/a.md", "/vault", Allow),
        ] {
            let result = check_destructive_in_vault(command, cwd, "/vault", &FakeFs::default());
            assert_eq!(result.outcome, expected, "cwd={cwd}: {command}");
        }
    }

    #[test]
    fn a_name_only_xargs_or_a_loop_supplies_is_not_judged() {
        // The guard sees the variable or the pipe, not the file
        // (cameronsjo/cadence-hooks#1638).
        for command in [
            "find . -name '*.md' -print0 | xargs -0 rm",
            "ls | xargs -I{} rm {}",
            "for f in *.md; do rm $f; done",
            "while read f; do rm $f; done < list",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Allow,
                "{command}"
            );
        }
    }

    #[test]
    fn xargs_with_glued_value_flag_rm_inside_vault_blocked() {
        // `-n1` glues its value to the flag; `-n 1` spells it as the next word.
        assert_eq!(
            outcome_in_vault("xargs -n1 rm note.md"),
            cadence_hooks_core::Outcome::Block
        );
        assert_eq!(
            outcome_in_vault("xargs -n 1 rm note.md"),
            cadence_hooks_core::Outcome::Block
        );
    }

    #[test]
    fn for_loop_body_rm_inside_vault_blocked() {
        // `do` occupies the segment head; the `rm` is behind it.
        assert_eq!(
            outcome_in_vault("for f in 1 2; do rm note.md; done"),
            cadence_hooks_core::Outcome::Block
        );
    }

    #[test]
    fn while_loop_body_rm_inside_vault_blocked() {
        assert_eq!(
            outcome_in_vault("while read f; do rm note.md; done < list"),
            cadence_hooks_core::Outcome::Block
        );
    }

    #[test]
    fn if_branch_rm_inside_vault_blocked() {
        assert_eq!(
            outcome_in_vault("if true; then rm note.md; fi"),
            cadence_hooks_core::Outcome::Block
        );
    }

    #[test]
    fn eval_operand_rm_inside_vault_blocked() {
        // `eval` re-executes its operand, quoted or not.
        assert_eq!(
            outcome_in_vault("eval rm note.md"),
            cadence_hooks_core::Outcome::Block
        );
        assert_eq!(
            outcome_in_vault("eval \"rm note.md\""),
            cadence_hooks_core::Outcome::Block
        );
    }

    #[test]
    fn find_exec_nested_shell_rm_inside_vault_blocked() {
        assert_eq!(
            outcome_in_vault(r"find . -name x -exec sh -c 'rm note.md' \;"),
            cadence_hooks_core::Outcome::Block
        );
    }

    #[test]
    fn git_rm_behind_a_global_option_inside_vault_blocked() {
        // `git`'s own globals sit where the `rm` subcommand test reads, so an
        // alias anchored at `argv[1]` missed every one of these (#528 I2).
        // Each was measured deleting a real file through `bash`.
        for command in [
            "git -C . rm note.md",
            "git -C . rm -r notes/",
            "git --no-pager rm note.md",
            "git -c core.pager=cat rm note.md",
            "git --git-dir=.git rm note.md",
            "git -P rm note.md",
            "sudo git -C . rm note.md",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Block,
                "{command} must block"
            );
        }
    }

    #[test]
    fn benign_git_subcommand_behind_a_global_option_stays_allowed() {
        // The option skip must expose the subcommand, not blur it: a
        // non-destructive `git` verb behind the same globals stays Allow.
        for command in [
            "git -C . status",
            "git --no-pager log --oneline",
            "git -c core.pager=cat diff",
            "git -C . rm-cached note.md",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Allow,
                "{command} must stay allowed"
            );
        }
    }

    /// `git rm --cached` takes a path out of the index and leaves the file on
    /// disk, so it deletes no vault file; a `git rm` without it does. Every
    /// row was run through `git` 2.43 for what it removes: `--cached` counts
    /// among the options in any order, an unambiguous prefix of it counts, a
    /// later `--no-cached` undoes it, and after `--` the word is a file.
    #[test]
    fn git_rm_cached_leaves_the_working_tree_file_and_is_allowed() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            ("git rm --cached note.md", Allow),
            ("git rm -r --cached sub/", Allow),
            ("git rm --cached -r .", Allow),
            ("git -C . rm --cached note.md", Allow),
            ("git rm -rf --cached .", Allow),
            ("git rm -r -q --cached sub/", Allow),
            ("git rm note.md --cached", Allow),
            ("git rm --cached -- note.md", Allow),
            ("git rm --cach note.md", Allow),
            ("git rm --c note.md", Allow),
            ("git rm --no-cached --cached note.md", Allow),
            // `--n` and `--no-` are ambiguous to git, which refuses the line.
            ("git rm --cached --n note.md", Allow),
            ("git rm --cached --no- note.md", Allow),
            // Wherever the same `git rm` is read.
            ("sudo git rm --cached note.md", Allow),
            ("sh -c 'git rm --cached note.md'", Allow),
            ("flock /tmp/l git rm --cached note.md", Allow),
            ("cd sub && git rm --cached note.md", Allow),
            ("cd /tmp && git rm --cached x", Allow),
            ("git rm --cached note.md && git commit -m untrack", Allow),
            // Without `--cached`, or with it past `--`, the file is deleted.
            ("git rm note.md", Block),
            ("git rm -r sub/", Block),
            ("git rm -rf .", Block),
            ("git -C . rm -r sub/", Block),
            ("git rm -- --cached", Block),
            ("git rm -r -- --cached", Block),
            ("git rm -- note.md --cached", Block),
            ("git rm --end-of-options --cached", Block),
            ("git rm ./--cached", Block),
            ("git rm cached", Block),
            // `--no-cached`, or an abbreviation of it, undoes an earlier one.
            ("git rm --cached --no-cached note.md", Block),
            ("git rm --cached --no-c note.md", Block),
            ("git rm --cached --no-ca note.md", Block),
            // The shell drops a backslash before git reads the word, so an
            // escaped `--no-cached` or `--` counts (cadence-hooks#1546 review).
            (r"git rm --cached note.md \--no-cached", Block),
            (r"git rm --cached note.md --no-cach\ed", Block),
            (r"git rm note.md \-- --cached", Block),
            (r"git rm \--cached note.md", Allow),
            // The rest of the command is judged as it was.
            ("git rm --cached note.md; rm note.md", Block),
            ("sh -c 'git rm --cached note.md; rm note.md'", Block),
            ("git ls-files | xargs git rm", Allow),
            (r"find . -exec git rm {} \;", Block),
            ("sudo git rm note.md", Block),
            // The `--cached` reading counts only for a plain command with no
            // `xargs` in front (cadence-hooks#1583 review). `xargs` appends
            // stdin's words, so a `--no-cached` there deletes the note, and a
            // `find` action is never plain.
            ("git ls-files -z | xargs -0 git rm --cached", Allow),
            ("echo --no-cached | xargs git rm --cached note.md", Block),
            (r"find . -name '*.md' -exec git rm --cached {} \;", Block),
            // A quoted shell-looking word is not plain, so the option reader
            // cannot skip past it to miss a `--no-cached` or `--`.
            (
                "git rm --cached --ignore-unmatch note.md '>' --no-cached",
                Block,
            ),
            (
                "git rm --cached --ignore-unmatch note.md '2>' --no-cached",
                Block,
            ),
            (
                "git rm --cached --ignore-unmatch note.md \">\" --no-cached",
                Block,
            ),
            (
                "git rm --cached --ignore-unmatch note.md '>|' --no-c",
                Block,
            ),
            (
                "git rm --cached --ignore-unmatch note.md '<(' --no-cached",
                Block,
            ),
            ("git rm --ignore-unmatch '>' -- --cached note.md", Block),
            // The option reader sees words after quote removal, so it would
            // read git's pathspec `\--cached` as `--cached`; git deletes the
            // note (CAM-495).
            (r"git rm --ignore-unmatch '\--cached' note.md", Block),
            // git keeps the note in these two; they block as false positives
            // because the command is not plain.
            (r#"git rm -f 2> >(grep "(") --cached note.md"#, Block),
            (r"git rm --cached note.md '\--no-cached'", Block),
            // A tilde other than a leading `~/` can expand to an option an
            // earlier command set.
            ("HOME=--no-cached; git rm --cached note.md ~", Block),
            ("export HOME=--no-cached; git rm --cached note.md ~", Block),
            ("hash -d nc=--no-cached; git rm --cached note.md ~nc", Block),
            ("PWD=--no-cached; git rm --cached note.md ~+", Block),
            ("OLDPWD=--no-cached; git rm --cached note.md ~-", Block),
            // Quoting that wraps only plain characters stays plain.
            ("git rm '--cached' note.md", Allow),
            ("git rm $'--cached' note.md", Allow),
            ("(git rm --cached note.md)", Allow),
        ];
        for &(command, expected) in cases {
            assert_eq!(
                outcome_in_vault(command),
                expected,
                "cwd=/vault/notes: {command}"
            );
        }
    }

    /// A `--cached` inside a command substitution is the inner command's, so
    /// the `git rm` around it still deletes (cadence-hooks#1556 review N1).
    /// A substitution that ends the segment reached the option scan split at
    /// blanks, so its `--cached` was read as `git rm`'s and the note's
    /// deletion was allowed. Every row was run through `git` 2.43 and deletes
    /// `note.md`, except the ones with a real `--cached` outside the
    /// substitution or redirect: those keep it, and block anyway because the
    /// command is not plain (cadence-hooks#1583 review).
    #[test]
    fn git_rm_reads_no_cached_from_a_command_substitution() {
        use cadence_hooks_core::Outcome::Block;
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            ("git rm -f note.md $(git diff --name-only --cached)", Block),
            ("git rm note.md $(git diff --cached --name-only)", Block),
            ("git rm -r sub/ $(git diff --cached --name-only)", Block),
            (
                "git rm -f note.md $(git diff --name-only --cached) && git commit -m x",
                Block,
            ),
            (
                "git rm -f note.md $(git diff --name-only --cached); echo ok",
                Block,
            ),
            ("git rm -f note.md `git diff --name-only --cached`", Block),
            (
                "git rm -f note.md $(git diff --name-only --cached) x.md",
                Block,
            ),
            // A substitution makes the command not plain, so even a real
            // `--cached` outside it is not trusted (cadence-hooks#1583 review).
            ("git rm --cached note.md $(git ls-files -d)", Block),
            ("git rm --cached note.md $(printf -- x)", Block),
            ("git rm $(git ls-files -d) --cached note.md", Block),
            ("git rm --cached -r . `git ls-files -d`", Block),
            // A redirect target is a file the shell opens, not git's option
            // (cadence-hooks#1580 review).
            ("git rm note.md > --cached", Block),
            ("git rm note.md >> --cached", Block),
            ("git rm note.md 2> --cached", Block),
            ("git rm --cached note.md > log.txt", Block),
        ];
        for &(command, expected) in cases {
            assert_eq!(
                outcome_in_vault(command),
                expected,
                "cwd=/vault/notes: {command}"
            );
        }
    }

    /// `git rm -n` / `git rm --dry-run` prints what git would remove without
    /// modifying the working tree or index, so it deletes no vault file
    /// (cadence-hooks#1557). Keeps the same limits as `--cached` and #1556:
    /// `-n` past `--`, a later `--no-dry-run`, an unknown clustered flag, a
    /// non-plain command, `xargs`, `find -exec`, or a real delete beside the
    /// dry run still block.
    #[test]
    fn git_rm_dry_run_leaves_the_working_tree_file_and_is_allowed() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            ("git rm -n note.md", Allow),
            ("git rm --dry-run note.md", Allow),
            ("git rm --dry note.md", Allow),
            ("git rm --d note.md", Allow),
            ("git rm -rn sub/", Allow),
            ("git rm -rfqn .", Allow),
            ("git rm -r -n sub/", Allow),
            ("git -C . rm -n note.md", Allow),
            ("git rm note.md -n", Allow),
            ("git rm -n -- note.md", Allow),
            ("git rm --no-dry-run --dry-run note.md", Allow),
            ("git rm --no-dry-run -n note.md", Allow),
            ("sudo git rm -n note.md", Allow),
            ("sh -c 'git rm --dry-run note.md'", Allow),
            ("flock /tmp/l git rm -n note.md", Allow),
            ("cd sub && git rm -n note.md", Allow),
            ("git rm '-n' note.md", Allow),
            (r"git rm \--dry-run note.md", Allow),
            ("(git rm -n note.md)", Allow),
            // Past `--` or `--end-of-options`, `-n`/`--dry-run` is a pathspec.
            ("git rm -- -n note.md", Block),
            ("git rm -- --dry-run note.md", Block),
            ("git rm --end-of-options -n note.md", Block),
            ("git rm --end-of-options --dry-run note.md", Block),
            // A later `--no-dry-run` (or unambiguous prefix) undoes an earlier dry run.
            ("git rm -n --no-dry-run note.md", Block),
            ("git rm --dry-run --no-dry-run note.md", Block),
            ("git rm -n --no-d note.md", Block),
            (r"git rm --dry-run note.md \--no-dry-run", Block),
            // Unknown clustered short option (git refuses it) stays blocked.
            ("git rm -nx note.md", Block),
            // A real delete beside the dry run still blocks.
            ("git rm -n note.md; rm note.md", Block),
            ("git rm --dry-run note.md && git rm note.md", Block),
            ("sh -c 'git rm -n note.md; rm note.md'", Block),
            // Non-plain commands, xargs, find -exec, substitutions, redirects block.
            ("git ls-files -z | xargs -0 git rm -n", Allow),
            ("echo --no-dry-run | xargs git rm -n note.md", Block),
            (r"find . -name '*.md' -exec git rm -n {} \;", Block),
            ("git rm -f note.md $(git diff --name-only -n)", Block),
            ("git rm -n note.md $(git ls-files -d)", Block),
            ("git rm note.md > --dry-run", Block),
            ("git rm -n note.md > log.txt", Block),
            ("HOME=--no-dry-run; git rm -n note.md ~", Block),
        ];
        for &(command, expected) in cases {
            assert_eq!(
                outcome_in_vault(command),
                expected,
                "cwd=/vault/notes: {command}"
            );
        }
    }

    #[test]
    fn runner_prefixes_outside_transparent_rm_inside_vault_blocked() {
        // `TRANSPARENT` admits `nice`/`env` only while the next token is not an
        // option, and does not model `timeout`/`stdbuf` at all, so each of
        // these reached no verb gate (#528 review I1).
        for command in [
            "nice -n 10 rm note.md",
            "nice -10 rm note.md",
            "stdbuf -o0 rm note.md",
            "timeout 5 rm note.md",
            "timeout -k 1 5 rm note.md",
            "env -i /bin/rm note.md",
            "env -u FOO rm note.md",
            "env -i FOO=bar rm note.md",
            // GNU env's bare `-` and signal options (cameronsjo/cadence-hooks#1135).
            "env - rm note.md",
            "env --default-signal rm note.md",
            "env --ignore-signal=INT rm note.md",
            "env --block-signal=INT rm note.md",
            "env --list-signal-handling rm note.md",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Block,
                "{command} must block"
            );
        }
    }

    #[test]
    fn find_exec_action_peels_runners_and_git_inside_vault_blocked() {
        // A `find` exec action is an executable position like the segment head,
        // but read the literal next word until now — so every peel the head
        // gained (runner flags, `git`'s globals) was absent one position in
        // (#528 review I1). Each row was measured deleting a real file through
        // `bash`; the first is plain `git rm`, the row this guard's alias
        // exists for, reached through the exec position.
        for command in [
            r"find . -name note.md -exec git rm {} \;",
            r"find . -name note.md -exec git -C . rm {} \;",
            r"find . -name note.md -exec sudo rm {} \;",
            r"find . -name note.md -exec nice -n 10 rm {} \;",
            r"find . -name note.md -exec env -i /bin/rm {} \;",
            r"find . -name note.md -exec stdbuf -o0 rm {} \;",
            "find . -name note.md -exec nice -n 10 rm {} +",
            r"find . -name note.md -execdir nice -n 10 rm {} \;",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Block,
                "{command} must block"
            );
        }
    }

    /// A `cd` in a substitution, a subshell, a pipeline stage or a background
    /// job runs in a shell of its own, so a literal deletion after it is still
    /// read from the vault, whatever directory that `cd` names.
    #[test]
    fn a_cd_in_a_shell_of_its_own_leaves_a_later_deletion_read() {
        for front in [
            r#"D=$(cd "$(dirname "$0")" && pwd)"#,
            r#"D="$(cd "$(dirname "$0")" && pwd)""#,
            r#"D=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." >/dev/null 2>&1; pwd -P)"#,
            r#"export D=$(cd "$(dirname "$0")" && pwd)"#,
            r#"D=`cd "$(dirname "$0")" && pwd`"#,
            r#"$(cd "$(dirname "$0")" && pwd)/build.sh"#,
            r#"(cd "$D" && ls)"#,
            r#"cd "$D" | cat"#,
            r#"ls | while read d; do cd "$d"; done"#,
            r#"for d in a b; do cd "$d"; done | cat"#,
        ] {
            for delete in [
                "rm note.md",
                "rm -rf notes",
                "git rm note.md",
                "find . -delete",
            ] {
                for separator in ["; ", "\n"] {
                    let command = format!("{front}{separator}{delete}");
                    assert_eq!(
                        outcome_in_vault(&command),
                        cadence_hooks_core::Outcome::Block,
                        "{command} must block"
                    );
                }
            }
        }
        // The same `cd` in this shell leaves the deletion unread.
        assert_eq!(
            outcome_in_vault(r#"cd "$(dirname "$0")" && pwd; rm note.md"#),
            cadence_hooks_core::Outcome::Allow
        );
    }

    /// CAM-305: a `set`, an `exit` or a temp file's cleanup beside a deletion
    /// of a real vault file changes nothing. The vault operand is judged on its
    /// own and blocks, in its own segment or beside the temp path.
    #[test]
    fn exit_or_strict_mode_set_beside_a_vault_file_deletion_blocks() {
        let fs = FakeFs::with(&["/tmp", "/vault/note.md"]);
        for command in [
            "set -e; rm note.md",
            "set -euo pipefail; rm -f note.md",
            "rm note.md || exit 1",
            "rm -f note.md; exit 0",
            r#"set -e; t=$(mktemp); rm -f "$t" note.md"#,
            r#"set -euo pipefail; t=$(mktemp) || exit 1; rm -f "$t"; rm note.md"#,
            r#"t=$(mktemp) || exit 1; trap 'rm -f "$t"' EXIT; rm -f note.md"#,
        ] {
            let result = check_destructive_in_vault(command, "/vault", "/vault", &fs);
            assert_eq!(
                result.outcome,
                cadence_hooks_core::Outcome::Block,
                "cwd=/vault: {command}"
            );
        }
    }

    #[test]
    fn platform_runner_option_spellings_rm_inside_vault_blocked() {
        // Two spellings the runner grammars missed, both verified against the
        // real tool on macOS — `-P utilpath` is in `/usr/bin/env`'s own usage
        // line, and BSD `nice` accepts the doubled-dash adjustment (it warns
        // `setpriority: Permission denied` and execs the utility anyway). Each
        // was measured deleting a real file through `bash`.
        for command in [
            "env -P /bin rm note.md",
            "env -P/bin rm note.md",
            "nice --10 rm note.md",
            "nice --20 rm note.md",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Block,
                "{command} must block"
            );
        }
    }

    #[test]
    fn modelled_runner_with_a_flag_does_not_hide_a_shell_wrapper() {
        // #528 review C-D1. `peel_to_command` fed only the VERB test; the
        // wrapper hunt ran its own weaker model that refused at a runner's
        // first option — so the one-token difference between
        // `nice bash -c 'rm note.md'` (Block) and
        // `nice -n 10 bash -c 'rm note.md'` (Allow) decided whether a
        // measured deletion was seen, even though `nice -n 10 rm note.md`
        // blocked at the verb gate with the SAME flag. Every row below was
        // measured deleting a real file through `bash`.
        for command in [
            "nice -n 10 bash -c 'rm note.md'",
            "nice -n10 bash -c 'rm note.md'",
            "nice -10 bash -c 'rm note.md'",
            "nice --10 bash -c 'rm note.md'",
            "nice --adjustment 10 bash -c 'rm note.md'",
            "env -i sh -c 'rm note.md'",
            "env -u FOO sh -c 'rm note.md'",
            "env -P /bin sh -c 'rm note.md'",
            "env -P/bin sh -c 'rm note.md'",
            "env -0 sh -c 'rm note.md'",
            "sudo -u me sh -c 'rm note.md'",
            "sudo --user=me sh -c 'rm note.md'",
            "stdbuf -o0 sh -c 'rm note.md'",
            "stdbuf -o 0 sh -c 'rm note.md'",
            "timeout 5 sh -c 'rm note.md'",
            "timeout -k 1 5 sh -c 'rm note.md'",
            // The canonical null-delimited idiom, wrapped: the script reads
            // its operands from `"$@"`, so no delete verb is ever spelled at
            // an executable position the head scan can see.
            r#"xargs -0 sh -c 'rm note.md' _"#,
            "xargs -I{} sh -c 'rm note.md'",
            "xargs -n1 sh -c 'rm note.md'",
            // Stacked runners, and a runner mixed with a transparent prefix
            // or an assignment word — the peel must survive every layer.
            "nice -n 10 env -i sh -c 'rm note.md'",
            "sudo -u me nice -n 10 sh -c 'rm note.md'",
            "env -i sudo -u me sh -c 'rm note.md'",
            "command nice -n 10 sh -c 'rm note.md'",
            "exec nice -n 10 sh -c 'rm note.md'",
            "FOO=1 nice -n 10 sh -c 'rm note.md'",
            "nice -n 10 FOO=1 sh -c 'rm note.md'",
            // Every shell spelling the wrapper hunt recognizes, behind a flag.
            "nice -n 10 /bin/sh -c 'rm note.md'",
            "nice -n 10 zsh -c 'rm note.md'",
            "nice -n 10 dash -c 'rm note.md'",
            "nice -n 10 bash -lc 'rm note.md'",
            "nice -n 10 bash -c -- 'rm note.md'",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Block,
                "{command} must block"
            );
        }
    }

    #[test]
    fn a_shell_option_value_does_not_hide_a_shell_wrapper() {
        // Core read `pipefail`, the value of `-o`, as the shell's first
        // operand and surfaced no script, so this deleted a real note from a
        // vault with no block (cadence-hooks#1493 security review).
        assert_eq!(
            outcome_in_vault("bash -euo pipefail -c 'rm note.md'"),
            cadence_hooks_core::Outcome::Block
        );
        // A script file after the same options is still not read.
        assert_eq!(
            outcome_in_vault("bash -euo pipefail sync.sh"),
            cadence_hooks_core::Outcome::Allow
        );
    }

    #[test]
    fn find_exec_action_with_a_flagged_runner_does_not_hide_a_shell_wrapper() {
        // The same finding at the second executable position. The exec window
        // handed `child_scripts` the UNPEELED slice, so a flagged runner in
        // front of the shell hid the script there too. Each row was measured
        // deleting a real file through `bash`.
        for command in [
            r"find . -name note.md -exec nice -n 10 bash -c 'rm note.md' \;",
            r"find . -name note.md -exec nice -10 bash -c 'rm note.md' \;",
            r"find . -name note.md -exec nice --10 bash -c 'rm note.md' \;",
            r"find . -name note.md -exec env -i sh -c 'rm note.md' \;",
            r"find . -name note.md -exec env -u FOO sh -c 'rm note.md' \;",
            r"find . -name note.md -exec env -P /bin sh -c 'rm note.md' \;",
            r"find . -name note.md -exec stdbuf -o0 sh -c 'rm note.md' \;",
            r"find . -name note.md -exec sudo -u me sh -c 'rm note.md' \;",
            r"find . -name note.md -exec timeout 5 sh -c 'rm note.md' \;",
            r"find . -name note.md -execdir nice -n 10 sh -c 'rm note.md' \;",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Block,
                "{command} must block"
            );
        }
    }

    /// An `eval` flood the re-scan allowance cannot read is judged from its
    /// text inside the deadline: a deleting verb in it blocks, and a flood
    /// with none is allowed (#1266 review C3).
    #[test]
    fn an_eval_substitution_flood_is_judged_promptly() {
        let limit =
            std::time::Duration::from_millis(if cfg!(debug_assertions) { 8000 } else { 500 });
        for opener in ["<(eval ", "$(eval ", "eval $(eval "] {
            let flood = opener.repeat(200 * 1024 / opener.len());
            for (tail, want) in [
                ("", cadence_hooks_core::Outcome::Allow),
                (" ; rm note.md", cadence_hooks_core::Outcome::Block),
            ] {
                let started = std::time::Instant::now();
                assert_eq!(
                    outcome_in_vault(&format!("{flood}{tail}")),
                    want,
                    "{opener:?}{tail:?}"
                );
                cadence_hooks_core::test_builders::assert_elapsed_under(
                    &format!("{opener:?}: {:?}", started.elapsed()),
                    started.elapsed(),
                    limit,
                );
            }
        }
    }

    /// A delete nested past the expansion depth still reaches the guard
    /// (#1233 review C1, #1267).
    #[test]
    fn a_delete_nested_past_the_depth_bound_blocks() {
        for command in [
            "cat <(echo $(echo $(echo $(rm note.md))))",
            "echo $(echo $(echo $(echo $(echo $(rm note.md)))))",
            "cat <(cat <(cat <(cat <(cat <(rm note.md)))))",
            "x=$(cat <(echo $(echo $(bash -c \"rm note.md\"))))",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Block,
                "{command}"
            );
        }
    }

    /// A process substitution runs its body in the parent's directory
    /// (cameronsjo/cadence-hooks#1233); quoted, it is literal text.
    #[test]
    fn a_delete_inside_a_process_substitution_blocks() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        for (command, outcome) in [
            ("cat <(rm note.md)", Block),
            ("tee >(rm note.md) </dev/null", Block),
            ("diff <(cat <(rm note.md)) x", Block),
            ("echo \"<(rm note.md)\"", Allow),
            ("echo '>(rm note.md)'", Allow),
        ] {
            assert_eq!(outcome_in_vault(command), outcome, "{command}");
        }
    }

    /// A 200 KB flood of process-substitution openers, whose bodies are now
    /// walked as commands, is judged in time linear in its length, and a
    /// delete after it still blocks (cameronsjo/cadence-hooks#1233).
    ///
    /// Linear, not under a wall-clock bound: an 8 s debug bound failed at
    /// 9.6 s on a loaded CI runner with the guard behaving correctly, and a
    /// flood that went quadratic again would cost 16x at four times the size.
    #[test]
    fn a_process_substitution_flood_is_judged_promptly() {
        for opener in ["<(", ">(", ">(a "] {
            cadence_hooks_core::test_builders::assert_scales_linearly(
                opener,
                50 * 1024 / opener.len(),
                |count| {
                    assert_eq!(
                        outcome_in_vault(&format!("{}\nrm note.md", opener.repeat(count))),
                        cadence_hooks_core::Outcome::Block,
                        "{opener:?} x {count}"
                    );
                },
            );
        }
    }

    #[test]
    fn a_wrapper_segment_still_owes_its_command_substitutions() {
        // A `$(…)` runs in the PARENT before the wrapper is spawned, so a
        // segment can be a wrapper AND carry a substitution. `expand_segments`
        // treated the two as alternatives and dropped the substitution from
        // every wrapper segment — `bash -c 'echo hi' "$(rm note.md)"` deletes
        // the file (measured through `bash`) and reached no guard, and each
        // runner spelling the widened peel newly recognizes would have
        // inherited the same hole.
        for command in [
            r#"bash -c 'echo hi' "$(rm note.md)""#,
            r#"nice bash -c 'echo hi' "$(rm note.md)""#,
            r#"nice -n 10 bash -c 'echo hi' "$(rm note.md)""#,
            r#"sudo -u me bash -c 'echo hi' "$(rm note.md)""#,
            "nice -n 10 bash -c 'echo hi' `rm note.md`",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Block,
                "{command} must block"
            );
        }
    }

    #[test]
    fn compound_body_does_not_hide_a_shell_wrapper() {
        // #528 review E. The verb gate stripped shell keywords and group
        // punctuation before it peeled; the wrapper hunt inside
        // `command_segments` did not. So the segment head stayed `then`/`do`/
        // `(bash`, the hunt returned `None`, and the inner script reached no
        // guard — `if true; then rm note.md; fi` blocked while
        // `if true; then bash -c 'rm note.md'; fi` did not, on the same
        // keyword the gate one position over already stripped. Every row here
        // was measured deleting a real file through `bash`.
        for command in [
            "(bash -c 'rm note.md')",
            "{ bash -c 'rm note.md'; }",
            "if true; then bash -c 'rm note.md'; fi",
            "for f in a; do bash -c 'rm note.md'; done",
            "until false; do bash -c 'rm note.md'; done",
            "case x in x) bash -c 'rm note.md';; esac",
            "f() { bash -c 'rm note.md'; }",
            // The remaining spellings of the same four shapes.
            "while true; do bash -c 'rm note.md'; done",
            "f () { bash -c 'rm note.md'; }",
            "function f { bash -c 'rm note.md'; }",
            // The multi-line `case` puts the arm on a segment of its own, so
            // the label is the segment HEAD rather than mid-segment.
            "case x in\n  x) bash -c 'rm note.md';;\nesac",
            // Nesting, and a keyword in front of GLUED group punctuation —
            // the string-level strip cannot reach the `(` until `do` is gone,
            // which is why the two strips alternate.
            "if true; then if true; then bash -c 'rm note.md'; fi; fi",
            "{ { bash -c 'rm note.md'; }; }",
            "for f in a; do (bash -c 'rm note.md'); done",
            // Compound scaffolding stacked with a flagged runner and with a
            // substitution — both other #528 arms must still compose.
            "if true; then nice -n 10 bash -c 'rm note.md'; fi",
            "for f in a; do env -i sh -c 'rm note.md'; done",
            "{ sudo -u me bash -c 'rm note.md'; }",
            "(stdbuf -o0 sh -c 'rm note.md')",
            r#"{ bash -c 'echo hi' "$(rm note.md)"; }"#,
            r#"if true; then echo "$(rm note.md)"; fi"#,
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Block,
                "{command} must block"
            );
        }
    }

    #[test]
    fn compound_head_strip_does_not_invent_verbs() {
        // Controls for the compound strip. The scaffolding words themselves are
        // not commands, a `case` arm and a function header in front of harmless
        // work must stay silent, and a delete verb quoted as PROSE inside a
        // compound statement is an argument, not an executable position.
        for command in [
            "if true; then npm run format; fi",
            "for f in a; do echo \"$f\"; done",
            "while read -r line; do echo \"$line\"; done",
            "until curl -sf localhost:8080; do sleep 1; done",
            "{ npm test; }",
            "(cd /tmp && ls)",
            "(git status)",
            "case \"$1\" in start) npm start;; stop) npm stop;; esac",
            "deploy() { npm run build; }",
            "function deploy { npm run build; }",
            "f() { git status; }",
            "if [ -f note.md ]; then cat note.md; fi",
            // Prose, not execution.
            "echo 'case x in x) rm note.md;; esac'",
            "echo \"if true; then rm note.md; fi\"",
            "grep 'f()' src/main.rs",
            "sed -n 's/x)/y)/p' file",
            // A `)`-terminated head that is NOT a case label: a substitution
            // must not read as a pattern, and a script whose own operand closes
            // a paren must keep that operand.
            "$(date) --version",
            "bash -c 'echo hi)'",
            // Bare scaffolding words, and truncated tails, must not panic or
            // resolve a verb.
            "esac",
            "done",
            "fi",
            "case x in",
            "f()",
            "function",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Allow,
                "{command} must stay allowed"
            );
        }
    }

    #[test]
    fn wrapper_hunt_peel_does_not_invent_verbs() {
        // Controls for the widened wrapper hunt, in three groups.
        for command in [
            // 1. The same flagged runners in front of a harmless script.
            "nice -n 10 bash -c 'echo hello'",
            "env -i sh -c 'ls -la'",
            "sudo -u me sh -c 'cat README.md'",
            "stdbuf -o0 sh -c 'npm run format'",
            "timeout 5 sh -c 'terraform fmt'",
            r#"xargs -0 sh -c 'echo "$@"' _"#,
            // 2. Runner options the grammar does NOT model still refuse the
            //    walk rather than resolving a wrong head word.
            "nice -é rm note.md",
            "env -é sh -c 'rm note.md'",
            "nice ---10 sh -c 'rm note.md'",
            "nice - rm note.md",
            // 3. `sudo -l`/`-V` REPORT and never exec, so the script behind
            //    them is not a command the shell runs — peeling there would
            //    manufacture a block on something that cannot delete.
            "sudo -l sh -c 'rm note.md'",
            "sudo -V sh -c 'rm note.md'",
            // Truncated tails must not panic or invent a verb.
            "nice -n",
            "env -i",
            "sudo -u",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Allow,
                "{command} must stay allowed"
            );
        }
    }

    #[test]
    fn find_exec_action_peels_do_not_invent_verbs() {
        // Controls for the exec-position peel: the same shapes in front of a
        // harmless command must stay Allow, so widening the exec window does
        // not turn `find … -exec <anything> …` into a block.
        for command in [
            r"find . -name '*.md' -exec cat {} \;",
            r"find . -name '*.md' -exec git status {} \;",
            r"find . -name '*.md' -exec nice -n 10 cat {} \;",
            r"find . -name '*.md' -exec env -i /bin/cat {} \;",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Allow,
                "{command} must stay allowed"
            );
        }
    }

    #[test]
    fn runner_prefixes_outside_transparent_do_not_invent_verbs() {
        // Controls for the four new runner arms: the same prefixes in front of
        // a harmless command must stay Allow.
        for command in [
            "nice -n 10 ls",
            "stdbuf -o0 cat note.md",
            "timeout 5 npm run format",
            "env -i /bin/ls",
            // The DURATION operand is not the command: `timeout 5` alone runs
            // nothing, and `rm` here is a filename argument to `grep`.
            "timeout 5 grep -r rm .",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Allow,
                "{command} must stay allowed"
            );
        }
    }

    // --- Controls: false positives the head scan correctly removed ---
    //
    // These BLOCKED under the old whole-command `contains("rm")` scan and must
    // stay ALLOW. They pin the fix in the other direction: restoring the shapes
    // above must not restore the substring detector with them.

    #[test]
    fn npm_run_format_in_vault_stays_allowed() {
        assert_eq!(
            outcome_in_vault("npm run format"),
            cadence_hooks_core::Outcome::Allow
        );
    }

    #[test]
    fn terraform_destroy_in_vault_stays_allowed() {
        assert_eq!(
            outcome_in_vault("terraform destroy"),
            cadence_hooks_core::Outcome::Allow
        );
    }

    #[test]
    fn keyword_and_runner_peels_do_not_invent_verbs() {
        // Controls for the three new peels: a keyword with a harmless body, a
        // runner whose command is not destructive, and a `git` subcommand that
        // is not `rm` (case-sensitively — `git RM` is not a subcommand).
        for command in [
            "for f in *.md; do cat $f; done",
            "sudo -u me ls",
            "xargs -0 grep note",
            "git status",
            "git RM note.md",
            "eval ls",
            "find . -name x -exec sh -c 'cat note.md' \\;",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Allow,
                "{command} must stay allowed"
            );
        }
    }

    /// The cadence-hooks#559 report table as a regression pin, plus one row
    /// (`find …`) that report did not name — a substring prefilter on a
    /// delete verb drags it in, and this guard must stay silent on it too.
    ///
    /// Filed against 0.70.0 against a guard that scanned the whole command
    /// string for `rm`, so `echo confirm`, `echo thermal` and a `gh` query
    /// naming `viewerPermission` were all blocked as vault deletions. The
    /// segment-head scan that shipped in 0.70.1 fixed it; this pins the whole
    /// reported corpus rather than the two words that happened to get tests.
    ///
    /// It is also the safety pin for this guard's wiring, which carries no
    /// `if:` filter at all — every Bash command in a vault session reaches it,
    /// so a substring detector here costs a block on ordinary work, not a
    /// wasted process (`docs/hooks.md` § Wiring prefilters).
    #[test]
    fn substring_rm_inside_an_ordinary_word_stays_allowed() {
        for command in [
            "echo confirm",
            "echo confabulate",
            "echo viewerPermission",
            "echo viewerAccess",
            "echo thermal",
            "echo thespian",
            "grep -inE 'alpha|thermal|gamma' notes.md",
            "gh repo view OWNER/REPO --json visibility,viewerPermission",
            "gh api repos/OWNER/REPO --jq .permissions.push",
            "grep -c 'alpha' notes.md",
            "gh label list --repo OWNER/REPO",
            "chmod 644 note.md",
            "git format-patch -1 HEAD",
            "terraform apply",
            "npm run warm-cache",
            "./perform-migration.sh",
            "find . -name '*.md' -print",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Allow,
                "{command} deletes nothing and must stay allowed"
            );
        }
    }

    /// The other direction of the same pin: the shapes cadence-hooks#559
    /// confirmed still fired, plus the runner and compound spellings, must
    /// stay BLOCK. A fix for the false positives that quietly cost one of
    /// these would be the worse trade.
    #[test]
    fn real_vault_deletions_still_block() {
        for command in [
            "rm -rf note.md",
            "RM -rf note.md",
            "sudo rm note.md",
            "true && rm note.md",
            "find . -delete",
            "git rm note.md",
        ] {
            assert_eq!(
                outcome_in_vault(command),
                cadence_hooks_core::Outcome::Block,
                "{command} deletes a vault file and must block"
            );
        }
    }

    #[test]
    fn destructive_word_as_an_argument_is_allowed() {
        with_vault_env(|| {
            let result =
                ObsidianTrashGuard.run(&make_bash_with_cwd("echo RM note.md", "/vault/notes"));
            assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
        });
    }

    fn judge_json(payload: serde_json::Value) -> Vec<cadence_hooks_core::Outcome> {
        let input = HookInput::from_json(&payload.to_string()).expect("parse payload");
        input
            .normalized_inputs()
            .expect("normalize payload")
            .iter()
            .map(|target| judge(target, "/vault", &FakeFs::default()).outcome)
            .collect()
    }

    /// The MCP leg: an `mcp__*delete*` tool normalizes to `operation: "delete"`
    /// and blocks on a vault path, read from `path` or `file_path`.
    #[test]
    fn mcp_delete_of_a_vault_path_blocks() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let cases = [
            (
                "mcp__obsidian__delete_note",
                "path",
                "/vault/note.md",
                Block,
            ),
            ("mcp__obsidian__delete_note", "path", "note.md", Block),
            ("mcp__fs__remove_file", "file_path", "/vault/a/b.md", Block),
            ("mcp__obsidian__delete_note", "path", "/tmp/note.md", Allow),
        ];
        for (tool, key, path, expected) in cases {
            let outcomes = judge_json(serde_json::json!({
                "tool_name": tool,
                "cwd": "/vault",
                "tool_input": { key: path },
            }));
            assert_eq!(outcomes, vec![expected], "{tool} {key}={path}");
        }
    }

    /// cameronsjo/cadence-hooks#1802: no trash-guard matcher fires on `Edit`
    /// or `apply_patch` (cameronsjo/cadence#2449), so a non-MCP payload carrying
    /// `operation: "delete"` is not judged as a harness delete.
    #[test]
    fn non_mcp_delete_operation_is_not_judged() {
        use cadence_hooks_core::Outcome::Allow;
        let patch = "*** Begin Patch\n*** Delete File: /vault/note.md\n*** End Patch";
        let outcomes = judge_json(serde_json::json!({
            "tool_name": "apply_patch",
            "cwd": "/vault",
            "tool_input": patch,
        }));
        assert_eq!(outcomes, vec![Allow], "apply_patch delete");
        let outcomes = judge_json(serde_json::json!({
            "tool_name": "Edit",
            "cwd": "/vault",
            "tool_input": { "file_path": "/vault/note.md", "operation": "delete" },
        }));
        assert_eq!(outcomes, vec![Allow], "Edit with operation delete");
    }

    /// A rename is a move, and this guard's own remedy is a move — see
    /// `check_delete_in_vault`'s doc comment. Pinned so the exclusion is an
    /// asserted boundary rather than an undocumented gap.
    #[test]
    fn mcp_rename_inside_vault_is_not_a_delete() {
        use cadence_hooks_core::Outcome::Allow;
        let outcomes = judge_json(serde_json::json!({
            "tool_name": "mcp__obsidian__move_note",
            "cwd": "/vault",
            "tool_input": { "source": "/vault/note.md", "destination": "/vault/.trash/note.md" },
        }));
        assert!(!outcomes.is_empty());
        assert!(outcomes.iter().all(|o| *o == Allow), "{outcomes:?}");
    }

    #[test]
    fn rm_with_explicit_vault_path_blocked() {
        let result = check_destructive_in_vault(
            "rm /vault/notes/todo.md",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn rm_double_quoted_vault_path_blocked() {
        // #82: a leading `"` must not defeat looks_absolute.
        let result = check_destructive_in_vault(
            "rm \"/vault/notes/todo.md\"",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn rm_single_quoted_vault_path_blocked() {
        let result = check_destructive_in_vault(
            "rm '/vault/notes/todo.md'",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn rm_double_quoted_vault_path_with_spaces_blocked() {
        // #82 headline repro: a spaced vault path must be quoted; split_whitespace
        // shredded it across tokens and the guard never saw the absolute path.
        let result = check_destructive_in_vault(
            "rm \"/vault/Field Reports/old.md\"",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn rm_single_quoted_vault_path_with_spaces_blocked() {
        let result = check_destructive_in_vault(
            "rm '/vault/Field Reports/old.md'",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn rm_quoted_out_of_vault_path_with_spaces_allowed() {
        // Regression: a genuinely out-of-vault quoted spaced path stays Allow.
        let result = check_destructive_in_vault(
            "rm \"/home/user/Field Reports/old.md\"",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn rm_quoted_out_of_vault_path_allowed() {
        let result = check_destructive_in_vault(
            "rm '/other/note.md'",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn rm_rf_inside_vault_blocked() {
        let result =
            check_destructive_in_vault("rm -rf old-notes/", "/vault", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn rm_multiple_files_in_vault_blocked() {
        let result = check_destructive_in_vault(
            "rm a.md b.md c.md",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn vault_as_substring_not_matched() {
        // /vault2 should not match /vault
        let result =
            check_destructive_in_vault("rm file.md", "/vault2/notes", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn non_rm_with_vault_path_allowed() {
        let result = check_destructive_in_vault(
            "cat /vault/notes/todo.md",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn block_message_contains_vault_path() {
        let result =
            check_destructive_in_vault("rm note.md", "/vault", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
        let msg = result.message.unwrap();
        assert!(msg.contains("/vault/.trash/"));
    }

    // ObsidianTrashGuard::run() tests (needs OBSIDIAN_VAULT env var)
    #[test]
    fn run_no_command_allowed() {
        let input = HookInput {
            tool_name: Some("Bash".into()),
            tool_input: None,
            cwd: None,
            ..Default::default()
        };
        let result = ObsidianTrashGuard.run(&input);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // --- Unhappy path: edge cases ---

    #[test]
    fn rm_at_vault_root_blocked() {
        let result =
            check_destructive_in_vault("rm old-note.md", "/vault", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn rm_deeply_nested_in_vault_blocked() {
        let result = check_destructive_in_vault(
            "rm file.md",
            "/vault/a/b/c/d",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn rm_with_glob_in_vault_blocked() {
        let result =
            check_destructive_in_vault("rm *.md", "/vault/notes", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn vault_with_trailing_slash() {
        let result =
            check_destructive_in_vault("rm note.md", "/vault/notes", "/vault/", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn vault_trailing_slash_normalized() {
        // Trailing slash on vault is stripped before comparison
        let result =
            check_destructive_in_vault("rm note.md", "/vault", "/vault/", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn windows_backslash_vault_matches_forward_slash_cwd() {
        // OBSIDIAN_VAULT with Windows backslashes must match a forward-slash
        // cwd from the hook payload once both sides are normalized.
        let result = check_destructive_in_vault(
            "rm note.md",
            "C:/vault/notes",
            r"C:\vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn windows_backslash_command_path_matches_vault() {
        // A Windows drive-absolute command arg (`C:\vault\...`) normalizes to
        // `C:/vault/...` and is recognized as an explicit path, so an `rm`
        // targeting the vault from an outside cwd is blocked.
        let result = check_destructive_in_vault(
            r"rm C:\vault\notes\todo.md",
            "C:/home",
            r"C:\vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn windows_drive_path_outside_vault_allowed() {
        // A drive-absolute path that isn't the vault must not false-match.
        let result = check_destructive_in_vault(
            r"rm C:\other\file.md",
            "C:/home",
            r"C:\vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn mv_in_vault_allowed() {
        // mv is not rm — should be allowed
        let result =
            check_destructive_in_vault("mv old.md new.md", "/vault", "/vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn explicit_vault_path_deeply_nested() {
        let result = check_destructive_in_vault(
            "rm /vault/a/b/c.md",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn rm_with_vault_path_but_wrong_prefix() {
        // /vault-backup is not /vault
        let result = check_destructive_in_vault(
            "rm /vault-backup/note.md",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn relative_path_in_non_vault_cwd_allowed() {
        let result = check_destructive_in_vault(
            "rm note.md",
            "/home/user/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn block_message_suggests_trash() {
        let result =
            check_destructive_in_vault("rm note.md", "/my-vault", "/my-vault", &FakeFs::default());
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
        let msg = result.message.unwrap();
        assert!(msg.contains(".trash"));
        assert!(msg.contains("/my-vault/.trash/"));
    }

    // --- Non-`rm` destructive verbs (#136) ---

    #[test]
    fn unlink_inside_vault_blocked() {
        let result = check_destructive_in_vault(
            "unlink note.md",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn unlink_explicit_vault_path_blocked() {
        let result = check_destructive_in_vault(
            "unlink /vault/notes/todo.md",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn unlink_outside_vault_allowed() {
        let result = check_destructive_in_vault(
            "unlink /tmp/x.md",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn shred_inside_vault_blocked() {
        let result = check_destructive_in_vault(
            "shred -u note.md",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn shred_outside_vault_allowed() {
        let result = check_destructive_in_vault(
            "shred -u /tmp/x.md",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn truncate_inside_vault_blocked() {
        let result = check_destructive_in_vault(
            "truncate -s 0 note.md",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn truncate_outside_vault_allowed() {
        let result = check_destructive_in_vault(
            "truncate -s 0 /tmp/x.md",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn find_delete_inside_vault_blocked() {
        let result = check_destructive_in_vault(
            "find . -name '*.md' -delete",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn find_delete_explicit_vault_path_blocked() {
        let result = check_destructive_in_vault(
            "find /vault -name '*.md' -delete",
            "/home/user",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn find_without_delete_in_vault_allowed() {
        // Critical false-positive guard: `find` alone is read-only.
        let result = check_destructive_in_vault(
            "find . -name '*.md'",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn find_exec_rm_inside_vault_blocked() {
        // `find … -exec rm …` names a second executable position.
        let result = check_destructive_in_vault(
            "find . -name '*.md' -exec rm {} +",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    // --- Path-qualified verbs: basename match (#136 security follow-up) ---

    #[test]
    fn unlink_path_qualified_inside_vault_blocked() {
        let result = check_destructive_in_vault(
            "/bin/unlink note.md",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn shred_path_qualified_inside_vault_blocked() {
        let result = check_destructive_in_vault(
            "/usr/bin/shred -u note.md",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn truncate_path_qualified_inside_vault_blocked() {
        let result = check_destructive_in_vault(
            "/usr/bin/truncate -s 0 note.md",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn find_path_qualified_delete_inside_vault_blocked() {
        let result = check_destructive_in_vault(
            "/usr/bin/find . -delete",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn shredder_filename_not_matched() {
        // No destructive verb — `shredder.md` is a bare filename token whose
        // basename is itself, so it must not match the `shred` verb.
        let result = check_destructive_in_vault(
            "cat shredder.md",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    // --- Clobber-redirect truncation of existing vault files (#192) ---

    #[test]
    fn truncate_redirect_existing_vault_file_blocked() {
        let fs = FakeFs::with(&["/vault/notes/note.md"]);
        let result = check_destructive_in_vault("echo hi > note.md", "/vault/notes", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn brace_expanded_redirect_target_is_judged_as_the_expanded_name() {
        // cameronsjo/cadence-hooks#1115: bash writes `note.md` for
        // `>note.m{d..d}` — a single-character sequence, not `{md..md}`.
        let fs = FakeFs::with(&["/vault/notes/note.md"]);
        for (command, want) in [
            ("echo x >note.m{d..d}", cadence_hooks_core::Outcome::Block),
            ("echo x > note.m{d..d}", cadence_hooks_core::Outcome::Block),
            ("echo x > note.{md,}", cadence_hooks_core::Outcome::Block),
            // Controls: an expansion that names no existing file, and a
            // sequence bash leaves literal.
            ("echo x > other.m{d..d}", cadence_hooks_core::Outcome::Allow),
            ("echo x > note.{md..md}", cadence_hooks_core::Outcome::Allow),
            // Append never truncates.
            ("echo x >> note.m{d..d}", cadence_hooks_core::Outcome::Allow),
        ] {
            let result = check_destructive_in_vault(command, "/vault/notes", "/vault", &fs);
            assert_eq!(result.outcome, want, "{command}");
        }
    }

    #[test]
    fn create_redirect_new_vault_file_allowed() {
        // Same command, but the target doesn't exist yet — new-file creation
        // is not a truncation.
        let result = check_destructive_in_vault(
            "echo hi > note.md",
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn append_redirect_vault_file_allowed() {
        // `>>` never clobbers, regardless of existence.
        let fs = FakeFs::with(&["/vault/notes/note.md"]);
        let result =
            check_destructive_in_vault("echo hi >> note.md", "/vault/notes", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn colon_truncate_existing_vault_file_blocked() {
        // `:` is a no-op builtin, not a destructive verb — the redirect
        // branch is what catches this, independent of `is_destructive`.
        let fs = FakeFs::with(&["/vault/notes/note.md"]);
        let result = check_destructive_in_vault(": > note.md", "/vault/notes", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn redirect_out_of_vault_allowed() {
        let fs = FakeFs::with(&["/tmp/x.md"]);
        let result =
            check_destructive_in_vault("echo hi > /tmp/x.md", "/vault/notes", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn quoted_redirect_in_prose_allowed() {
        // The `>` inside the quoted commit message is literal text, not a
        // redirect operator — no target is extracted at all.
        let result = check_destructive_in_vault(
            r#"git commit -m "use > carefully""#,
            "/vault/notes",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    #[test]
    fn redirect_explicit_vault_path_from_outside_blocked() {
        let fs = FakeFs::with(&["/vault/note.md"]);
        let result = check_destructive_in_vault("echo hi > /vault/note.md", "/home", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    // --- Redirect-guard bypass hardening (security review #192 follow-up) ---

    #[test]
    fn sh_c_wrapped_redirect_into_existing_vault_file_blocked() {
        // F1: the redirect loop must see inside a `sh -c`/`bash -c` wrapper,
        // not just the literal top-level segment.
        let fs = FakeFs::with(&["/vault/notes/note.md"]);
        let result =
            check_destructive_in_vault("sh -c 'echo x > note.md'", "/vault/notes", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn backslash_escaped_space_target_blocked() {
        // F2: Obsidian filenames routinely contain spaces; a backslash-escaped
        // space must not truncate the target early.
        let fs = FakeFs::with(&["/vault/notes/Daily Note.md"]);
        let result =
            check_destructive_in_vault(r"echo x > Daily\ Note.md", "/vault/notes", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn glued_paren_subshell_truncate_blocked() {
        // F3: a glued closing paren from subshell grouping must not survive
        // into the resolved target and dodge the existence check.
        let fs = FakeFs::with(&["/vault/notes/note.md"]);
        let result = check_destructive_in_vault("(: > note.md)", "/vault/notes", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn dotdot_climb_into_vault_from_outside_blocked() {
        // F4: a `..` climb that lands back inside the vault must be caught
        // even though the raw joined string never has the `/vault/` prefix.
        let fs = FakeFs::with(&["/vault/note.md"]);
        let result =
            check_destructive_in_vault("echo x > ../../vault/note.md", "/home/user", "/vault", &fs);
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Block);
    }

    #[test]
    fn dotdot_out_of_vault_allowed() {
        // F7 companion: a `..` climb that lands OUTSIDE the vault (even
        // though the raw string mis-resolves as in-vault before collapsing)
        // must stay Allow.
        let result = check_destructive_in_vault(
            "echo x > ../../../etc/passwd",
            "/vault",
            "/vault",
            &FakeFs::default(),
        );
        assert_eq!(result.outcome, cadence_hooks_core::Outcome::Allow);
    }

    /// cadence-hooks#546: `coproc` takes a command, not flags, so the verb behind
    /// it sat outside the head scan. Rows that block delete a real file under
    /// bash; the allow rows are the false positives the head scan exists to
    /// avoid, plus the documented `$(…)` in command position.
    #[test]
    fn coproc_runs_its_command_through_the_verb_gate() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            ("coproc rm note.md", Block),
            ("coproc rm -f note.md", Block),
            ("coproc /bin/rm note.md", Block),
            ("coproc sudo rm note.md", Block),
            ("coproc unlink note.md", Block),
            ("coproc git rm note.md", Block),
            ("coproc { rm note.md; }", Block),
            ("coproc DEL { rm note.md; }", Block),
            ("coproc DEL ( rm note.md )", Block),
            ("coproc coproc rm note.md", Block),
            ("echo hi && coproc rm note.md", Block),
            ("coproc eval 'rm note.md'", Block),
            ("coproc sh -c 'rm note.md'", Block),
            ("coproc find . -delete", Block),
            // Controls: the false positives the narrowing removed stay removed.
            ("npm run format", Allow),
            ("terraform destroy", Allow),
            ("coproc npm run format", Allow),
            ("coproc terraform destroy", Allow),
            ("coproc cat note.md", Allow),
            // Bash reads NAME only before a compound command; here `DEL` is the
            // command and nothing is deleted (measured under bash 5).
            ("coproc DEL rm note.md", Allow),
            ("coproc DEL { cat note.md; }", Allow),
            ("coproc", Allow),
            ("echo coproc rm note.md", Allow),
            // Documented limit (#546): a substitution-produced verb is unknowable
            // — except a literal `echo`/`printf`, which is read as printed (#1142).
            ("$(which rm) note.md", Allow),
            ("$(echo rm) note.md", Block),
        ];
        for (command, expected) in cases {
            assert_eq!(outcome_in_vault(command), *expected, "{command}");
        }
    }

    #[test]
    fn coproc_deletion_from_outside_the_vault_is_judged_by_its_operand() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            ("coproc rm /vault/note.md", Block),
            ("coproc DEL { rm /vault/note.md; }", Block),
            ("coproc rm /tmp/scratch", Allow),
            ("coproc cat /vault/note.md", Allow),
        ];
        for (command, expected) in cases {
            let result =
                check_destructive_in_vault(command, "/home/me", "/vault", &FakeFs::default());
            assert_eq!(result.outcome, *expected, "{command}");
        }
    }

    fn write_input(path: &str, content: Option<&str>, cwd: &str) -> HookInput {
        HookInput {
            tool_name: Some("Write".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: Some(path.into()),
                content: content.map(Into::into),
                ..Default::default()
            }),
            cwd: Some(cwd.into()),
            ..Default::default()
        }
    }

    /// cadence-hooks#534: an empty `Write` to an existing vault file is a
    /// deletion. Real content, a new file, and a target outside the vault are
    /// untouched.
    #[test]
    fn empty_write_to_an_existing_vault_file_is_judged_like_a_deletion() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        // (path, content, cwd, seeded as existing, expected)
        let cases: &[(&str, &str, &str, bool, cadence_hooks_core::Outcome)] = &[
            ("/vault/note.md", "", "/home/me", true, Block),
            ("/vault/note.md", "  \n\t\r\n", "/home/me", true, Block),
            ("/vault/note.md", "\n", "/home/me", true, Block),
            ("/vault/note.md", "\u{a0}", "/home/me", true, Block),
            ("/vault/sub/note.md", "", "/home/me", true, Block),
            ("note.md", "", "/vault", true, Block),
            ("../vault/note.md", "", "/home", true, Block),
            ("/home/me/../../vault/note.md", "", "/", true, Block),
            ("/vault/./sub/../note.md", "", "/", true, Block),
            // Real content is a note update.
            ("/vault/note.md", "x", "/home/me", true, Allow),
            ("/vault/note.md", "# Title\n", "/home/me", true, Allow),
            ("/vault/note.md", " x ", "/home/me", true, Allow),
            // A new file deletes nothing.
            ("/vault/new.md", "", "/home/me", false, Allow),
            // Outside the vault.
            ("/tmp/note.md", "", "/home/me", true, Allow),
            ("/vault2/note.md", "", "/home/me", true, Allow),
            ("/vault/../elsewhere/note.md", "", "/", true, Allow),
            ("note.md", "", "/home/me", true, Allow),
        ];
        for (path, content, cwd, exists, expected) in cases {
            let meta = if *exists {
                FakeFs::with(&[
                    "/vault/note.md",
                    "/vault/sub/note.md",
                    "/vault2/note.md",
                    "/tmp/note.md",
                    "/elsewhere/note.md",
                    "/home/me/note.md",
                ])
            } else {
                FakeFs::default()
            };
            let result = check_truncate_in_vault(path, content, cwd, "/vault", &meta);
            assert_eq!(result.outcome, *expected, "{path} {content:?} cwd={cwd}");
        }
    }

    #[test]
    fn empty_write_is_judged_only_for_the_write_tool_through_the_entry_point() {
        use cadence_hooks_core::Outcome::Allow;
        with_vault_env(|| {
            // Nothing is at /vault on the real disk, so an empty Write is a
            // new-file creation: allowed, and the arm is reached without error.
            let write = write_input("/vault/note.md", Some(""), "/home/me");
            assert_eq!(ObsidianTrashGuard.run(&write).outcome, Allow);
            // A Write with no content field is malformed, not a truncation.
            let missing = write_input("/vault/note.md", None, "/home/me");
            assert_eq!(ObsidianTrashGuard.run(&missing).outcome, Allow);
            // An Edit is not a Write, even with an empty replacement.
            let mut edit = write_input("/vault/note.md", None, "/home/me");
            edit.tool_name = Some("Edit".into());
            edit.tool_input.as_mut().unwrap().new_string = Some(String::new());
            assert_eq!(ObsidianTrashGuard.run(&edit).outcome, Allow);
        });
    }

    #[test]
    fn empty_write_to_a_real_vault_file_blocks_through_the_entry_point() {
        let dir = std::env::temp_dir().join(format!("cadence-trash-write-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("note.md");
        std::fs::write(&file, "keep me").unwrap();
        let _guard = ENV_LOCK.lock().expect("env lock poisoned");
        let previous = std::env::var_os("OBSIDIAN_VAULT");
        // SAFETY: serialized by ENV_LOCK and restored below.
        unsafe { std::env::set_var("OBSIDIAN_VAULT", &dir) };
        let path = file.to_string_lossy().into_owned();
        let empty = ObsidianTrashGuard.run(&write_input(&path, Some(""), "/"));
        let real = ObsidianTrashGuard.run(&write_input(&path, Some("x"), "/"));
        match previous {
            Some(value) => unsafe { std::env::set_var("OBSIDIAN_VAULT", value) },
            None => unsafe { std::env::remove_var("OBSIDIAN_VAULT") },
        }
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(empty.outcome, cadence_hooks_core::Outcome::Block);
        assert_eq!(real.outcome, cadence_hooks_core::Outcome::Allow);
    }
}
