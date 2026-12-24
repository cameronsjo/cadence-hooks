//! Redirect destructive commands and file-tool deletions inside an Obsidian
//! vault to `.trash/`.
//!
//! Obsidian has a built-in `.trash/` recycle bin. Deleting or truncating vault
//! files with `rm`, `unlink`, `shred`, `truncate`, or `find … -delete` bypasses
//! it and loses recoverability. This guard blocks those commands inside the
//! vault directory and suggests `mv` to `.trash/` instead.

use cadence_hooks_core::shell::{
    COMMAND_RUNNERS, UNRESOLVABLE_DIR, carries_substitution, child_scripts,
    clobber_redirect_targets, command_segments, command_word, executable_tokens,
    executable_tokens_marked, git_rm_exemption_is_trusted, git_rm_is_dry_run,
    git_rm_keeps_the_tree, installs_trap_action, is_assignment_word, looks_absolute,
    peel_command_runners, redirect_operator_span, redirect_targets, segment_scripts,
    segment_work_dirs, skip_git_global_options, strip_verbatim_prefix, substitution_bodies,
    token_redirects, tokenize,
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

/// Destructive-command gate: shapes that delete or zero a vault file,
/// bypassing Obsidian's `.trash/`. Verbs are matched only where the shell runs
/// an executable, which is two positions — the segment head (after shell
/// keywords) and a `find` exec-family action — read through the SAME
/// [`peel_command_runners`]/[`head_deletes`] pair, plus an operand a command
/// re-executes (`eval`, `find … -exec sh -c`). A path-qualified invocation
/// (`/bin/unlink`) is caught, while prose or a filename argument such as
/// `echo RM` or `shredder.md` is not.
fn is_destructive(command: &str) -> bool {
    is_destructive_at(command, 0)
}

thread_local! {
    static RESCAN_LEFT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static RESCAN_SPENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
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

/// [`command_segments`] of `command`, read once per judgement: the
/// destructive test, the operand walk, the sibling check and the redirect
/// check each asked for the same walk, which on a 200 KB flood is most of
/// the deadline (cameronsjo/cadence-hooks#1266 review C3). Only the command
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
        RESCAN_SPENT.with(|spent| spent.set(false));
        JUDGED_SEGMENTS.with(|judged| *judged.borrow_mut() = None);
        RescanBudget
    }

    /// Whether the allowance ran out, leaving a re-scan unread.
    fn spent() -> bool {
        RESCAN_SPENT.with(std::cell::Cell::get)
    }
}

impl Drop for RescanBudget {
    fn drop(&mut self) {
        RESCAN_LEFT.with(|left| left.set(None));
        JUDGED_SEGMENTS.with(|judged| *judged.borrow_mut() = None);
    }
}

/// [`is_destructive_at`] on a script a segment re-executes, charged to the
/// re-scan allowance. Past it the script is not read: it counts as
/// destructive when its text could spell a deleting verb or a redirect
/// ([`DELETING_SPELLINGS`], the [`eval_flood`] rule), so the guard refuses
/// rather than grinding past its deadline.
fn rescanned_destructive(script: &str, depth: usize) -> bool {
    if rescan(script) {
        is_destructive_at(script, depth)
    } else {
        DELETING_SPELLINGS.iter().any(|verb| script.contains(verb))
    }
}

/// Charge a re-scan of `text`; `false`, and the allowance marked spent, when
/// it does not fit. Unarmed, every re-scan fits.
fn rescan(text: &str) -> bool {
    RESCAN_LEFT.with(|left| match left.get() {
        None => true,
        Some(have) if have >= text.len() => {
            left.set(Some(have - text.len()));
            true
        }
        Some(_) => {
            left.set(Some(0));
            RESCAN_SPENT.with(|spent| spent.set(true));
            false
        }
    })
}

/// Substrings that mark a deleting verb inside text the scan will not peel.
const DELETING_SPELLINGS: &[&str] = &[
    "rm", "unlink", "shred", "truncate", "find", "git", "-delete", ">",
];

/// A run of `eval` words longer than [`MAX_NESTED_DEPTH`] is a nest the walk
/// gives up on, and expanding it costs seconds per thousand words
/// (`eval ` × 30,000 took 27.7 s and the hook deadline fails OPEN). Read
/// linearly instead: `Some(true)` when the text past the run could carry a
/// deleting verb or a redirect (ambiguity blocks), `Some(false)` when it cannot, `None`
/// when there is no such run and the ordinary walk applies.
fn eval_flood(command: &str) -> Option<bool> {
    let mut run = 0;
    let mut start = None;
    for (offset, word) in word_offsets(command) {
        if word == "eval" {
            run += 1;
            if run > MAX_NESTED_DEPTH {
                start = Some(offset);
                break;
            }
        } else {
            run = 0;
        }
    }
    let start = start?;
    let rest = &command[start..];
    Some(DELETING_SPELLINGS.iter().any(|verb| rest.contains(verb)))
}

/// Whitespace-separated words with their byte offsets.
fn word_offsets(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.split_whitespace()
        .map(move |word| (word.as_ptr() as usize - text.as_ptr() as usize, word))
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

/// Worker for [`is_destructive`]; `depth` bounds the re-executed-operand walk.
fn is_destructive_at(command: &str, depth: usize) -> bool {
    for segment in segments_of(command).iter() {
        // Compound scaffolding first: `for f in *.md; do rm $f; done` segments
        // as `do rm $f`, `case x in x) rm $f;; esac` as `case x in x) rm $f`,
        // and `f() { rm $f; }` as `f() { rm $f` — so without this the head word
        // is `do`/`case`/`f()` and the `rm` behind it is never examined. The
        // wrapper hunt inside `command_segments` runs the SAME
        // `executable_tokens`, so a shell wrapper in those bodies is expanded
        // rather than hidden (#528 review E).
        let tokens = executable_tokens(segment);
        let argv = peel_command_runners(&tokens);
        if head_deletes(argv, segment_cached_is_trusted(segment, &tokens, argv)) {
            return true;
        }
        let Some(first) = argv.first() else {
            continue;
        };
        let verb = command_word(first);
        // `eval` re-executes its operand, so scan that operand as a command in
        // its own right — the head word of the segment is `eval`, and the verb
        // it runs is invisible to a head test.
        if verb == "eval" && depth < MAX_NESTED_DEPTH && argv.len() > 1 {
            let script = argv[1..].join(" ");
            if rescanned_destructive(&script, depth + 1) {
                return true;
            }
        }
        // `coproc` is a reserved word that runs a command, not a prefix with
        // flags, so the verb behind it is invisible to a head test. Its
        // operand is judged as a command in its own right, like `eval`'s.
        if verb == "coproc"
            && depth < MAX_NESTED_DEPTH
            && let Some(rest) = coproc_command(argv)
        {
            let script = rest.join(" ");
            if rescanned_destructive(&script, depth + 1) {
                return true;
            }
        }
        // `find … -delete` — `find` alone is read-only; only `-delete`
        // destroys. Exec-family actions name another executable position, so
        // inspect what follows the action rather than every operand in the
        // segment.
        if verb == "find" {
            if argv.iter().any(|token| token == "-delete") {
                return true;
            }
            for (i, token) in argv.iter().enumerate() {
                if !EXEC_ACTIONS.contains(&token.as_str()) {
                    continue;
                }
                // The action's argument list is an executable position like any
                // other, so it gets the SAME peel the segment head gets —
                // otherwise `-exec git rm {} \;` and `-exec nice -n 10 rm {} \;`
                // read their verb as `git`/`nice` and go unjudged.
                let action_argv = peel_command_runners(&argv[i + 1..]);
                // A `find` action is never a plain command (`{}`, `\;`), so
                // its `git rm --cached` is read as a deletion.
                if head_deletes(action_argv, false) {
                    return true;
                }
                // An exec action can name a shell instead of the verb itself
                // (`-exec sh -c 'rm …'`). `command_segments` only unwraps a
                // wrapper at the segment head, so the nested script is expanded
                // here, from the action's own argument list.
                //
                // The PEELED slice is handed over, so the verb test and the
                // wrapper test read the same window. `child_scripts` peels
                // again internally and the peel is idempotent, so this is
                // belt-and-suspenders rather than the only guard rope — but it
                // is the rope that does not depend on a callee's internals: a
                // reader here can see that `-exec nice -n 10 sh -c '…'` reaches
                // the wrapper hunt without going and checking what
                // `child_scripts` happens to strip today.
                if depth < MAX_NESTED_DEPTH
                    && child_scripts(action_argv, "")
                        .iter()
                        .any(|script| rescanned_destructive(script, depth + 1))
                {
                    return true;
                }
            }
        }
    }
    false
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
    /// default, no directory, keeps every deletion judged where the shell
    /// started: a `cd` into one that is not there fails and moves nothing.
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

/// Most operands one destructive command may carry and still be judged
/// operand by operand. Each one can cost a `canonicalize` walk, and the hook
/// deadline fails OPEN, so a command past this keeps the cwd verdict (block)
/// instead of racing the clock.
const MAX_JUDGED_OPERANDS: usize = 64;

/// Longest operand judged, `PATH_MAX`: the kernel refuses a longer path, and
/// the physical walk costs a lookup per component, so anything past this is
/// read as possibly inside the vault.
const MAX_OPERAND_LEN: usize = 4096;

/// Deepest operand judged. Resolving a path through symlinks (`realpath`)
/// costs a lookup of every prefix, quadratic in depth, and an existing tree
/// 1000 directories deep took 0.57 s for 8 operands; anything deeper than this
/// is read as possibly inside the vault.
const MAX_OPERAND_DEPTH: usize = 64;

/// Longest command judged operand by operand. A deletion anyone types is far
/// shorter; past this the cwd verdict (block) stands without a second
/// segmentation pass over the input.
const MAX_JUDGED_COMMAND_LEN: usize = 16 * 1024;

/// Most segments a command may carry and still be judged operand by operand,
/// for the same reason: every `eval`/`find` segment is re-scanned, and a
/// 200 KB chain of them came within 0.05 s of the hook deadline.
const MAX_JUDGED_SEGMENTS: usize = 256;

/// Characters that make an operand's target unknowable from its text: a
/// parameter, substitution, glob, brace, extglob, or escape the shell
/// expands before `rm` sees the word. The tokenizer has already removed
/// quoting, so a quoted `'*'` lands here too — an over-block, never a miss.
/// (A tilde needs no entry: only an absolute word is judged, and a word that
/// starts with `/` is never tilde-expanded.)
const UNRESOLVABLE_OPERAND_CHARS: &[char] =
    &['$', '`', '*', '?', '[', ']', '{', '}', '(', ')', '\\'];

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

/// Judge one operand of a deletion issued from inside the vault: `true` only
/// when it provably names a path outside it (cadence-hooks#839). Anything the
/// text cannot settle — a relative name (it resolves under the vault cwd), an
/// expansion, a `..` climb a symlink could redirect, a control character —
/// reads as inside.
fn operand_outside_vault(operand: &str, vault: &str, meta: &dyn FileMeta) -> bool {
    if operand.len() > MAX_OPERAND_LEN
        || !looks_absolute(operand)
        || operand.contains(UNRESOLVABLE_OPERAND_CHARS)
        || operand.chars().any(char::is_control)
    {
        return false;
    }
    let path = normalize_path(operand);
    if path.split('/').count() > MAX_OPERAND_DEPTH + 1
        || path.split('/').any(|segment| segment == "..")
    {
        return false;
    }
    let lexical = collapse_dots(&path);
    if touches_vault(&lexical, vault) {
        return false;
    }
    // A symlink outside the vault can point into it. Resolve both sides
    // physically, so neither a linked operand nor a vault reached through a
    // symlinked parent (`/var` → `/private/var`) slips past the prefix test.
    let physical_vault = meta.physical(vault);
    let vaults = std::iter::once(vault).chain(physical_vault.as_deref());
    match meta.physical(&lexical) {
        Some(physical) => !vaults
            .into_iter()
            .any(|v| touches_vault(&physical, v) || touches_vault(&lexical, v)),
        None => true,
    }
}

/// Verbs that neither touch the filesystem nor run another command, so a
/// segment made of one (with no output redirect) cannot change what a
/// sibling deletion's operand resolves to.
/// `exit` only ends the shell, so it can stop a later deletion from running
/// and never moves one (cameronsjo/cadence-hooks#1536). `set` is not here: a
/// few of its options do reach a deletion, so [`set_toggles_only_strict_mode`]
/// reads its arguments.
const INERT_VERBS: &[&str] = &[
    "echo", "printf", "true", ":", "ls", "cat", "pwd", "test", "[", "exit",
];

/// The `set` option letters that mean the same harmless thing in bash, zsh
/// and ksh: `e` (exit on error), `u` (fail on an unset variable), `x` and `v`
/// (trace to stderr), and `E` (bash: traps follow functions; zsh: `pushd`
/// prints less).
const STRICT_MODE_SET_LETTERS: &str = "euxvE";

/// The `set -o` names of those options, plus `pipefail`, as bash spells them.
/// zsh ignores case and `_` in a name (`ERR_EXIT`), so a name is compared in
/// that form.
const STRICT_MODE_SET_NAMES: &[&str] = &[
    "errexit", "nounset", "xtrace", "verbose", "errtrace", "pipefail",
];

/// Is this `set` one a script runs for strict mode, and nothing else
/// (cameronsjo/cadence-hooks#1536)? `set -euo pipefail`, `set -e`, `set +x`,
/// `set -o errexit`, and a bare `set` or `set -o` (which print) qualify: each
/// argument is a `-`/`+` cluster of [`STRICT_MODE_SET_LETTERS`], where a final
/// `o` takes the next argument as one of [`STRICT_MODE_SET_NAMES`].
///
/// Any other `set` keeps the verdict, because some options reach a deletion:
/// zsh's and ksh's `set -A t note.md` puts `note.md` in `$t`, so a variable
/// assigned from `mktemp` no longer holds the temp path at `rm -f "$t"`; and
/// bash's `set -P`, zsh's `set -w` and `set -o physical` make `cd link/..`
/// land beside the link's target instead of beside the link, so a deletion
/// placed by that `cd` moves. A positional argument or `--` keeps it too, as
/// does any letter not listed.
fn set_toggles_only_strict_mode(args: &[String]) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let Some(cluster) = arg.strip_prefix(['-', '+']) else {
            return false;
        };
        let (letters, names_next) = match cluster.strip_suffix('o') {
            Some(letters) => (letters, true),
            None => (cluster, false),
        };
        if (letters.is_empty() && !names_next)
            || !letters.chars().all(|c| STRICT_MODE_SET_LETTERS.contains(c))
        {
            return false;
        }
        if names_next
            && let Some(name) = args.next()
            && !STRICT_MODE_SET_NAMES.contains(&name.to_ascii_lowercase().replace('_', "").as_str())
        {
            return false;
        }
    }
    true
}

/// Does this command run only an [`INERT_VERBS`] verb, or a `set` that
/// toggles only strict mode ([`set_toggles_only_strict_mode`])?
fn runs_inert_verb(argv: &[String]) -> bool {
    argv.first().is_some_and(|first| {
        let verb = command_word(first);
        INERT_VERBS.contains(&verb.as_ref())
            || (verb == "set" && set_toggles_only_strict_mode(&argv[1..]))
    })
}

/// Is this non-deleting segment one that cannot reshape the filesystem before
/// a sibling deletion runs? An inert head ([`runs_inert_verb`]) with no output
/// redirect. Everything else — `ln`, `mv`, `cp`, `mkdir`, `cd`, `pushd`, a
/// shell wrapper, `find`, `eval`, a function call, an unknown command — is not.
fn is_inert_segment(argv: &[String], segment: &str) -> bool {
    runs_inert_verb(argv) && redirect_targets(segment).is_empty()
}

/// Commands that fill, read or send a fresh `mktemp` file and leave what its
/// deletion hits alone (cameronsjo/cadence-hooks#1536). Each runs in a process
/// of its own, so it cannot give the shell's variable another value, and none
/// moves an existing file into the fresh path, which would put a vault file
/// under the deletion. `mv`, `rsync`, `tee`, an interpreter and every other
/// command keep the block. `git` is on it only for
/// [`FRESH_TEMP_GIT_SUBCOMMANDS`].
const FRESH_TEMP_COMPANIONS: &[&str] = &[
    "gh", "curl", "jq", "yq", "grep", "egrep", "fgrep", "rg", "sed", "awk", "head", "tail", "wc",
    "sort", "uniq", "cut", "tr", "diff", "cmp", "date", "stat", "du",
];

/// The `git` subcommands among [`FRESH_TEMP_COMPANIONS`]: those that read,
/// commit or send. None moves or deletes a work-tree file, as `mv`, `rm`,
/// `clean`, `checkout` or `stash` can.
const FRESH_TEMP_GIT_SUBCOMMANDS: &[&str] = &[
    "add",
    "archive",
    "blame",
    "branch",
    "cat-file",
    "clone",
    "commit",
    "describe",
    "diff",
    "diff-tree",
    "fetch",
    "for-each-ref",
    "format-patch",
    "grep",
    "log",
    "ls-files",
    "ls-tree",
    "merge-base",
    "push",
    "remote",
    "rev-list",
    "rev-parse",
    "shortlog",
    "show",
    "status",
    "tag",
];

/// Is this segment one of the commands above, or an inert one, with every
/// output redirect into a fresh `mktemp` path or `/dev/null`? It leaves a
/// fresh path fresh, but a literal path beside it can still change (a `git
/// clone` can create a link), so [`deletions_all_outside_vault`] accepts it
/// only when every deletion in the command is of a fresh path. Behind `xargs`
/// its words are not all in view.
fn is_fresh_temp_companion(tokens: &[String], argv: &[String], segment: &str) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let verb = command_word(first);
    let named = if verb == "git" {
        skip_git_global_options(&argv[1..])
            .first()
            .is_some_and(|sub| FRESH_TEMP_GIT_SUBCOMMANDS.contains(&command_word(sub).as_ref()))
    } else {
        FRESH_TEMP_COMPANIONS.contains(&verb.as_ref()) || runs_inert_verb(argv)
    };
    named
        && !tokens[..tokens.len() - argv.len()]
            .iter()
            .any(|t| command_word(t) == "xargs")
        && redirect_targets(segment)
            .iter()
            .all(|target| target == "/dev/null" || is_fresh_temp_word(target))
}

/// Does this segment assign a `mktemp` call in front of a command
/// (`HOME=$(mktemp -d) git status`)? The value is that command's alone, so a
/// later `rm -rf "$HOME"` deletes the shell's own `$HOME`, but
/// [`command_segments`] reads that variable as the fresh path too.
fn prefixes_a_fresh_temp(segment: &str) -> bool {
    let words = tokenize(segment);
    let assigned = words
        .iter()
        .take_while(|word| is_assignment_word(word))
        .count();
    // A call that ends the segment can lose its `)` and be cut at its blanks
    // (`t=$(mktemp` and `-d`), so an unclosed one has no command after it.
    assigned < words.len()
        && words[..assigned]
            .iter()
            .any(|word| word.contains("mktemp") && word.contains([')', '`']))
}

/// Can the command give a variable a value that no assignment segment shows,
/// or skip an assignment [`command_segments`] reads as made? Then a variable
/// assigned from `mktemp` need not hold that path at its deletion:
///
/// - a parameter default (`t=${t:-$(mktemp)}`, `${t:=…}`, `${t+…}`), which the
///   shell leaves at the value the name already holds;
/// - an assignment straight after `&&` or `||` (`[ -z "$t" ] && t=$(mktemp)`),
///   which a failed test skips;
/// - `printf -v t …`, which assigns from inside a command that is otherwise
///   inert. (An arithmetic assignment, `$((t=3))`, lists as a segment of its
///   own and is not inert.)
/// - a bare `*` (`t=*`, `t="*"`, [`assigns_a_bare_star`]), which the walk
///   cannot tell from the `*` it lists beside an assignment from `mktemp`.
///
/// Substring tests that can only keep a block.
fn assigns_unseen(command: &str, segments: &[String]) -> bool {
    uses_parameter_default(command)
        || assigns_after_logical_operator(command)
        || assigns_a_bare_star(command)
        || (command.contains("printf")
            && segments.iter().any(|segment| {
                let tokens = executable_tokens(segment);
                let argv = peel_command_runners(&tokens);
                argv.first()
                    .is_some_and(|first| command_word(first) == "printf")
                    && argv[1..].iter().any(|arg| arg.starts_with("-v"))
            }))
}

/// Does the command use a parameter default or substitution (`${t:-word}`,
/// `${t:=word}`, `${t+word}`)? A `${t:0:3}` reads as one too.
fn uses_parameter_default(command: &str) -> bool {
    command.match_indices("${").any(|(at, _)| {
        let rest = &command[at + 2..];
        let name = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        name > 0 && rest[name..].starts_with([':', '-', '=', '+', '?'])
    })
}

/// Does the command assign a bare `*`, as `t=*` or `t="*"`? The `*` must end
/// the value: a blank, a `;`, `&`, `|`, `)` or a closing quote comes next, or
/// nothing does. A closing quote counts only when the command mentions `trap`,
/// whose quoted action can end in one (`trap 'tmp=*' INT`): without one,
/// `echo 'a=*' > "$t"` is text. [`command_segments`] lists a `*`
/// beside an assignment from `mktemp`, so the operand walk passes that
/// segment ([`is_fresh_temp_bookkeeping`]). A `*` the command typed never
/// shows in the raw text that way: it is a glob, and after
/// `trap 'rm -rf $t' EXIT; t=*` the trap deletes every file in the cwd.
fn assigns_a_bare_star(command: &str) -> bool {
    let traps = command.contains("trap");
    command.match_indices('=').any(|(at, _)| {
        command[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && ["*", "\"*\""].iter().any(|star| {
                command[at + 1..].strip_prefix(star).is_some_and(|rest| {
                    rest.chars().next().is_none_or(|c| {
                        c.is_whitespace()
                            || matches!(c, ';' | '&' | '|' | ')')
                            || (traps && matches!(c, '\'' | '"'))
                    })
                })
            })
    })
}

/// Does a `$(mktemp …)` call run a second command before its first `)`, as
/// `$(mktemp -d; ls)` or `$(mktemp -d && pwd)` do? Core cuts the deletion's
/// segment at that `;`, `&`, `|` or newline, so the segment ends in
/// `$(mktemp -d` and [`unquoted_fresh_temp_span`] would close the call with
/// the trimmed `)`, while the shell also deletes what the second command
/// prints: `rm -rf $(mktemp -d; pwd)` deletes the cwd. A substring test that
/// can only keep a block.
fn mktemp_call_runs_more(command: &str) -> bool {
    command.match_indices("$(").any(|(at, _)| {
        let body = command[at + 2..].trim_start();
        body.starts_with("mktemp")
            && body
                .find([')', ';', '&', '|', '\n'])
                .is_some_and(|end| body.as_bytes()[end] != b')')
    })
}

/// Does an `&&` or `||` come straight before an assignment word?
fn assigns_after_logical_operator(command: &str) -> bool {
    ["&&", "||"].iter().any(|operator| {
        command.match_indices(operator).any(|(at, _)| {
            let rest = command[at + operator.len()..].trim_start();
            let name = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            name > 0 && rest[name..].starts_with(['=', '+'])
        })
    })
}

/// Is this word exactly one `$(mktemp …)` or backtick `mktemp` substitution?
/// Its path is one `mktemp` has just made, so it holds no vault file:
/// `mktemp` never returns a path that existed before (with `-u`, it names one
/// that does not exist), whatever its options, template or `TMPDIR`.
/// [`command_segments`] writes a variable assigned from such a call into the
/// later segments as the call itself, so `t=$(mktemp); rm "$t"` reads
/// `rm "$(mktemp)"`. The call is read only over plain words: a quote, a `$` or
/// a nested substitution in it is not read. A `/` only says where the new path
/// goes.
fn is_fresh_temp_word(word: &str) -> bool {
    let Some(inner) = word
        .strip_prefix("$(")
        .and_then(|rest| rest.strip_suffix(')'))
        .or_else(|| {
            word.strip_prefix('`')
                .and_then(|rest| rest.strip_suffix('`'))
        })
    else {
        return false;
    };
    inner
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '=' | '/'))
        && inner.split_whitespace().next() == Some("mktemp")
}

/// How many words an unquoted `$(mktemp …)` operand at the head of `words`
/// spans, when it is one ([`is_fresh_temp_word`]). A segment's last `)` is
/// trimmed as a group closer, so a call that ends the segment loses its own,
/// and [`tokenize`] then cuts what is left at its blanks: `rm -f $(mktemp)`
/// ends in the word `$(mktemp`, and `rm -rf $(mktemp -d)` in `$(mktemp` and
/// `-d`. The call is put back together from its words: each must be
/// unquoted (a quoted `'$(mktemp'` is a file name), and the first `)` must
/// end one of them. When the words run out first, the trimmed `)` closed it,
/// or core cut the segment at a second command inside the call
/// (`$(mktemp -d; ls)`), which [`mktemp_call_runs_more`] refuses before this
/// runs. A call that does not end the segment is one word already.
///
/// Unquoted, the shell splits and globs what the call prints, which is one
/// path except under GNU's `--help` and `--version` (or an abbreviation) and
/// its undocumented `-V`, alone or in a group (`-dV`, but not after a `p`,
/// which takes the rest of the group as its directory: `-pVault`):
/// `rm -f $(mktemp --help)` deletes any file named `a` or `file`. This does not put such a call back
/// together, so that spelling keeps the block.
fn unquoted_fresh_temp_span(words: &[String], unquoted_prefix_lens: &[usize]) -> Option<usize> {
    if !words.first()?.starts_with("$(") {
        return None;
    }
    let mut call = String::new();
    for (count, (word, &len)) in words.iter().zip(unquoted_prefix_lens).enumerate() {
        let prints_text = word.starts_with("--h")
            || word.starts_with("--v")
            || (word.starts_with('-')
                && !word.starts_with("--")
                && word.split('p').next().is_some_and(|own| own.contains('V')));
        if len < word.len() || prints_text {
            return None;
        }
        if count > 0 {
            call.push(' ');
        }
        call.push_str(word);
        if let Some(at) = word.find(')') {
            return (at + 1 == word.len() && is_fresh_temp_word(&call)).then_some(count + 1);
        }
    }
    call.push(')');
    is_fresh_temp_word(&call).then_some(words.len())
}

/// The value of a segment that only assigns one variable (`t=$(mktemp)`,
/// `t="$(mktemp -d)"`, `t=*`), with one pair of double quotes taken off.
fn plain_assignment_value(segment: &str) -> Option<&str> {
    let segment = segment.trim();
    let (name, value) = segment.split_once('=')?;
    if name.ends_with('+') || !is_assignment_word(segment) {
        return None;
    }
    Some(
        value
            .strip_prefix('"')
            .and_then(|quoted| quoted.strip_suffix('"'))
            .unwrap_or(value),
    )
}

/// Is this segment one the operand walk may pass over because all it does is
/// make or fill a fresh `mktemp` path? The path is judged as a deletion operand
/// ([`is_fresh_temp_word`]), and none of these can move a vault file under it:
///
/// - an assignment of such a call, or of the `*` the walk lists beside it;
/// - the call itself, with no redirect;
/// - an [`INERT_VERBS`] command whose every redirect writes such a path;
/// - a `trap` whose action hands its commands only variables
///   (`trap 'rm -rf "$tmp"' EXIT`, [`trap_action_takes_only_variables`]). The
///   action runs later, but each variable in it reads as the call it was
///   assigned, so its deletion is judged in this walk like any other, and an
///   operand that is not a variable (`trap 'rm -rf build' EXIT`) keeps the
///   verdict.
///
/// Any other assignment, `t=note.md` or `t=$(date)`, is not inert, so a
/// variable that is reassigned anywhere in the command keeps the block.
fn is_fresh_temp_bookkeeping(tokens: &[String], argv: &[String], segment: &str) -> bool {
    if plain_assignment_value(segment)
        .is_some_and(|value| value == "*" || is_fresh_temp_word(value))
    {
        return true;
    }
    let Some(first) = argv.first() else {
        return false;
    };
    let verb = command_word(first);
    let targets = redirect_targets(segment);
    if verb == "mktemp" {
        return targets.is_empty();
    }
    if INERT_VERBS.contains(&verb.as_ref()) {
        return !targets.is_empty() && targets.iter().all(|target| is_fresh_temp_word(target));
    }
    verb == "trap" && installs_trap_action(tokens) && trap_action_takes_only_variables(segment)
}

/// Is every word after the head of each command in this `trap`'s action,
/// options aside, one that starts with `$` (`rm -rf "$tmp"`, `rm -f $a ${b}`)?
/// Read standalone, so a variable stays the reference it is. This tells a
/// variable from a path. The closing `]` of a `[` test, a redirect to
/// `/dev/null` and a descriptor copy (`2>&1`) name no file, so they pass; a
/// redirect to any other target does not. The action's commands are segments
/// of the operand walk too and are judged there like any other: a deletion of
/// a variable that is not a fresh `mktemp` path, or a command that is not
/// inert, keeps the block.
fn trap_action_takes_only_variables(segment: &str) -> bool {
    segment_scripts(segment).iter().all(|script| {
        command_segments(script).iter().all(|inner| {
            let (tokens, lens) = executable_tokens_marked(inner);
            let head = tokens.len() - peel_command_runners(&tokens).len();
            let is_test = tokens.get(head).is_some_and(|t| command_word(t) == "[");
            let mut skip = std::collections::HashSet::new();
            for redirect in token_redirects(&tokens, &lens) {
                let token = &tokens[redirect.index];
                let at = token.find(&redirect.operator).unwrap_or(0);
                // Only a word that is all redirect is passed over; any other
                // (`/tmp/a>/dev/null`, a quoted `"$tmp -> gone"`) is judged
                // as a word below.
                if !redirect.certain || !token[..at].chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                let target = redirect.target.as_deref();
                let copies = redirect.operator.ends_with('&')
                    && target.is_some_and(|t| t.chars().all(|c| c.is_ascii_digit()));
                if copies || target == Some("/dev/null") {
                    skip.insert(redirect.index);
                    if token[at..] == redirect.operator {
                        skip.insert(redirect.index + 1);
                    }
                }
            }
            tokens
                .iter()
                .enumerate()
                .skip(head + 1)
                .filter(|(at, _)| !skip.contains(at))
                .filter(|(at, arg)| !(is_test && *arg == "]" && at + 1 == tokens.len()))
                .all(|(_, arg)| arg.starts_with(['-', '$']))
        })
    })
}

/// Verbs that run a command string they were handed in a child of their own: a
/// shell's `-c`, `env -S`, `script -c`, `flock`, `watch`, and `su`/`runuser`.
/// These are the wrappers core reads a script out of ([`segment_scripts`]) that
/// are not also a deletion or a re-pointing shape: `find -exec`, `git`, `tmux`,
/// `eval` and `trap` are left out. What the wrapper does with its own file
/// operands is not judged, as on `main` for the bare forms: `script` truncates
/// its typescript file and `flock` creates its lock file, and
/// `script -q -c 'echo hi' note.md` already allowed there.
const SCRIPT_WRAPPERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "env", "script", "flock", "watch", "su", "runuser",
];

/// `find` runs a command of its own (`-exec`), and core can read that command
/// in place of the wrapper's whole command: it reads `runuser -u root find .
/// -exec rm {} +` as running only `rm`, so the `find` would be passed over. A
/// wrapper with `find` among its own words keeps the verdict, also where the
/// word is only an argument (`flock /tmp/l rm /tmp/find`), which keeps main's
/// block. A word with a blank in it is a script string, judged as its own
/// segments, and is not read here. The other commands that run something of
/// their own (`git`, `eval`, `trap`, `xargs`, `tmux`) already keep the verdict
/// behind such a wrapper, so a user or file of that name keeps the relief.
const RUNS_ITS_OWN: &str = "find";

/// The segments of the command being judged, with the lookup
/// [`is_script_wrapper`] asks of them, built on first use.
struct ListedSegments<'a> {
    segments: &'a [String],
    set: std::cell::OnceCell<std::collections::HashSet<&'a str>>,
}

impl<'a> ListedSegments<'a> {
    fn new(segments: &'a [String]) -> Self {
        ListedSegments {
            segments,
            set: std::cell::OnceCell::new(),
        }
    }

    fn contains(&self, segment: &str) -> bool {
        self.set
            .get_or_init(|| self.segments.iter().map(String::as_str).collect())
            .contains(segment)
    }
}

/// Is this non-deleting segment a wrapper that does no more than run the script
/// core read out of it (cadence-hooks#1443)? [`command_segments`] lists that
/// script's own segments beside the wrapper's, so each is judged on its own in
/// the same walk and the wrapper adds nothing to judge: `flock /tmp/l rm
/// /tmp/x` is `rm /tmp/x`, and `sh -c 'rm note.md'` is `rm note.md`.
///
/// That holds only while the list really holds them, so each script is read
/// afresh and every segment of it must already be listed. Past the nesting
/// [`command_segments`] expands, the deepest commands are not listed (`flock a
/// flock b flock c flock d flock e rm note.md`), and the wrapper keeps the
/// verdict. So does a wrapper core read no script out of (`sh script.sh`,
/// `watch` with no command, an option it could not classify), and a wrapper
/// behind `xargs`, whose stdin words land on the end of the command the
/// wrapper runs.
fn is_script_wrapper(
    tokens: &[String],
    argv: &[String],
    segment: &str,
    listed: &ListedSegments,
) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    if !SCRIPT_WRAPPERS.contains(&command_word(first).as_ref()) {
        return false;
    }
    let runners = &tokens[..tokens.len() - argv.len()];
    if runners.iter().any(|t| command_word(t) == "xargs") {
        return false;
    }
    if tokens
        .iter()
        .any(|t| !t.contains(char::is_whitespace) && command_word(t) == RUNS_ITS_OWN)
    {
        return false;
    }
    let scripts = segment_scripts(segment);
    !scripts.is_empty()
        && scripts.iter().all(|script| {
            rescan(script)
                && command_segments(script)
                    .iter()
                    .all(|inner| listed.contains(inner))
        })
}

/// Could this text move the shell's directory? A substring test, so a path
/// that merely contains `cd` also reads as a move, which keeps a verdict and
/// never lifts one. The directory walk places a wrapper's whole script where
/// the wrapper starts, so a `cd` inside the script would put its deletions
/// somewhere the walk does not look: `cd /tmp && sh -c 'cd /vault; rm x.md'`.
/// A wrapper that moves by an option of its own (`env -C`, `su -l`, `sudo -i`)
/// is [`moves_by_option`]'s question. A bare deletion behind the same option
/// (`cd /tmp && env -C /vault rm x.md`) is placed by core, unchanged here.
fn may_move_directory(text: &str) -> bool {
    ["cd", "pushd", "popd"]
        .iter()
        .any(|word| text.contains(word))
}

/// Does a wrapper segment start its script somewhere other than where the
/// segment runs, by an option of the wrapper or of a runner in front of it?
/// `env -C <dir>` and `sudo -D <dir>` (each also `--chdir`) move to the
/// directory they name, and a login (`su -`, `su -l`, `runuser -l`,
/// `sudo -i`) moves to the target user's home. The directory walk places a
/// wrapper's script where the wrapper starts, so one that moves keeps the cwd
/// verdict there: `cd /tmp && env -C /vault sh -c 'rm x.md'` deletes the
/// vault's `x.md`, not `/tmp/x.md`.
///
/// Each runner's options are read as that runner's (`sudo -u me env -i`
/// does not log in), and a short cluster ends at a flag that takes a value,
/// so `sudo -uadmin` and `su -s/usr/local/bin/zsh` are not read as `-i` or
/// `-l`. A login shell (`bash -lc`, `sh -l -c`) and a cleared environment
/// (`env -i`) stay where they started and are not moves, and the wrapper's
/// own options end at `--`, so `runuser -u me -- bash -lc '…'` is not either.
/// Reading a move that is not there only keeps the cwd verdict.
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
    // Per tool: the short flags that move, the short flags that take a value
    // (the rest of the cluster is that value), and the long options that move.
    let (moving, valued, long): (&str, &str, &[&str]) = match tool {
        "env" => ("C", "uSPa", &["--chdir"]),
        "sudo" => ("iD", "aCcgpRrTtUu", &["--login", "--chdir"]),
        "su" | "runuser" => ("l", "cgGsuw", &["--login"]),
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
        if valued.contains(flag) {
            return false;
        }
    }
    false
}

/// With the shell standing inside the vault, is every deletion the command
/// makes provably aimed outside it (cadence-hooks#839)? The cwd names where
/// the shell stands, not what `rm` is handed, so `rm /tmp/scratch.py` issued
/// from the vault is not the trash guard's business.
///
/// Only a plain deletion verb (`rm`, `unlink`, `shred`, `truncate`) at a
/// segment head is judged operand by operand, and so is the deletion a script
/// wrapper runs (`sh -c 'rm /tmp/x'`, `flock /tmp/l rm /tmp/x`,
/// [`is_script_wrapper`]): its script is a segment of its own. Every other
/// destructive shape keeps the cwd verdict: `git rm` (pathspecs,
/// `--pathspec-from-file`), `xargs` (operands arrive on stdin), and every
/// command that sits beside the deletion unless it is inert
/// ([`is_inert_segment`]) — so `find`, `eval`, a wrapper core read no script
/// out of, and anything that could re-point an operand (`ln`, `mv`, `cd`) keep
/// the block. An operand that is a fresh `mktemp` path ([`is_fresh_temp_word`],
/// which is what [`command_segments`] makes of `rm "$t"` after `t=$(mktemp)`,
/// and unquoted, [`unquoted_fresh_temp_span`]) holds no vault file, and the
/// segments that make or fill one pass ([`is_fresh_temp_bookkeeping`]). When
/// every deletion is of such a path, so do the everyday commands that use one
/// ([`is_fresh_temp_companion`]): `git diff > "$t"`, `gh … --body-file "$t"`.
/// Options are skipped only before the first operand or `--`, so a `-f` a
/// strict-POSIX `rm` would treat as a file is judged as one. A redirection is
/// skipped only when its operator is unquoted — a quoted `'>note.md'` is a
/// file `rm` deletes.
/// A paragraph for the block message when a word carries a shell variable the
/// guard did not resolve (#1654). From a cwd inside the vault such a target is
/// judged as a vault file whatever it holds, so a `mktemp -d` dir set in an
/// earlier call is blocked under a message that names no vault path. The
/// block stays: the guard cannot see the value. Only the reason is added.
/// Variables the guard expands itself (`$HOME`, `$OBSIDIAN_VAULT`) are not
/// named. Empty when no such word is found.
fn unresolved_variable_hint(command: &str) -> String {
    const RESOLVED: [&str; 4] = ["$HOME", "${HOME}", "$OBSIDIAN_VAULT", "${OBSIDIAN_VAULT}"];
    let word = tokenize(command).into_iter().find(|w| {
        w.contains('$')
            && !is_assignment_word(w)
            && !carries_substitution(w)
            && !RESOLVED.iter().any(|r| w.starts_with(r))
    });
    match word {
        Some(w) => format!(
            "The guard cannot see what `{w}` holds, so from a directory inside the vault it \
             counts it as a vault file. If it is a path outside the vault, use the literal \
             path instead.\n\n"
        ),
        None => String::new(),
    }
}

fn deletions_all_outside_vault(command: &str, vault: &str, meta: &dyn FileMeta) -> bool {
    if command.len() > MAX_JUDGED_COMMAND_LEN {
        return false;
    }
    let segments: Vec<String> = segments_of(command).to_vec();
    if segments.len() > MAX_JUDGED_SEGMENTS {
        return false;
    }
    let listed = ListedSegments::new(&segments);
    // A variable assigned from `mktemp` holds the path it just made unless
    // something in the command can change or skip the assignment, and a call
    // is read only when it runs nothing else.
    let fresh_temps = !assigns_unseen(command, &segments) && !mktemp_call_runs_more(command);
    let mut judged = 0;
    // A companion of a fresh path vouches for nothing else, so it does not mix
    // with an operand that is a literal path, or with a variable that may not
    // hold the fresh path ([`prefixes_a_fresh_temp`]).
    let mut passed_a_companion = false;
    let mut deletes_a_literal = false;
    let mut prefixed = false;
    for segment in &segments {
        let (tokens, unquoted_prefix_lens) = executable_tokens_marked(segment);
        let argv = peel_command_runners(&tokens);
        prefixed |= prefixes_a_fresh_temp(segment);
        if !head_deletes(argv, segment_cached_is_trusted(segment, &tokens, argv)) {
            // Every other segment must be provably inert. The physical check
            // reads the disk at hook time, so a sibling that reshapes it first
            // — `ln -s <vault> /tmp/l; rm -rf /tmp/l/`, a `mv`, a `cd` — would
            // walk an operand into the vault after the check passed it. A
            // script wrapper is its script's segments, judged in this same
            // walk, so it is passed over.
            if !is_inert_segment(argv, segment)
                && !is_script_wrapper(&tokens, argv, segment, &listed)
                && !(fresh_temps && is_fresh_temp_bookkeeping(&tokens, argv, segment))
            {
                if !(fresh_temps && is_fresh_temp_companion(&tokens, argv, segment)) {
                    return false;
                }
                passed_a_companion = true;
            }
            continue;
        }
        let runners = &tokens[..tokens.len() - argv.len()];
        if command_word(&argv[0]) == "git" || runners.iter().any(|t| command_word(t) == "xargs") {
            return false;
        }
        let lens = &unquoted_prefix_lens[unquoted_prefix_lens.len() - argv.len()..];
        let truncate = command_word(&argv[0]) == "truncate";
        let mut options_done = false;
        let mut i = 1;
        while let Some(arg) = argv.get(i) {
            if let Some((operator_len, bare)) = redirect_operator_span(arg)
                && lens.get(i).is_some_and(|&len| len >= operator_len)
            {
                i += if bare { 2 } else { 1 };
                continue;
            }
            if !options_done {
                if arg == "--" {
                    options_done = true;
                    i += 1;
                    continue;
                }
                if arg.len() > 1 && arg.starts_with('-') {
                    i += 1 + usize::from(truncate && option_takes_next_word(arg));
                    continue;
                }
            }
            options_done = true;
            judged += 1;
            if judged > MAX_JUDGED_OPERANDS {
                return false;
            }
            if fresh_temps && let Some(span) = unquoted_fresh_temp_span(&argv[i..], &lens[i..]) {
                i += span;
                continue;
            }
            if !(fresh_temps && is_fresh_temp_word(arg)) {
                if !operand_outside_vault(arg, vault, meta) {
                    return false;
                }
                deletes_a_literal = true;
            }
            i += 1;
        }
    }
    !(passed_a_companion && (deletes_a_literal || prefixed))
}

/// With the shell standing inside the vault, does every deletion run in a
/// directory a plain `cd`/`pushd` earlier in the command placed, and land
/// provably outside the vault there (cameronsjo/cadence-hooks#1271)? `cd
/// /tmp && rm -rf build` deletes `/tmp/build`, not the vault's `build`.
///
/// The [`deletions_all_outside_vault`] rules hold otherwise: only a plain
/// deletion verb at a segment head is judged (not `git rm`, `xargs`,
/// `find`), every operand must pass [`operand_outside_vault`] as the path it
/// lands on, and every other segment must be a directory move, inert, or a
/// script wrapper ([`is_script_wrapper`]) that does not move on its own
/// ([`may_move_directory`], [`moves_by_option`]). Every segment of such a
/// wrapper's script is a segment of this walk too, so a wrapper inside it is
/// judged the same way. Beside or inside such a wrapper, no deletion may move
/// by an option either. A deletion the walk leaves in `cwd`, or cannot place,
/// keeps the block.
fn placed_deletions_all_outside_vault(
    command: &str,
    cwd: &str,
    vault: &str,
    home: Option<&str>,
    meta: &dyn FileMeta,
) -> bool {
    if command.len() > MAX_JUDGED_COMMAND_LEN {
        return false;
    }
    let segments = segments_of(command);
    if segments.len() > MAX_JUDGED_SEGMENTS {
        return false;
    }
    let listed = ListedSegments::new(&segments);
    let mut passed_a_wrapper = false;
    let mut a_deletion_moves = false;
    for segment in segments.iter() {
        let tokens = executable_tokens(segment);
        let argv = peel_command_runners(&tokens);
        let Some(first) = argv.first() else {
            continue;
        };
        let verb = command_word(first);
        if head_deletes(argv, segment_cached_is_trusted(segment, &tokens, argv)) {
            let runners = &tokens[..tokens.len() - argv.len()];
            if verb == "git" || runners.iter().any(|t| command_word(t) == "xargs") {
                return false;
            }
            a_deletion_moves |= moves_by_option(&tokens, argv);
        } else if !matches!(verb.as_ref(), "cd" | "pushd" | "popd")
            && !is_inert_segment(argv, segment)
        {
            if !(is_script_wrapper(&tokens, argv, segment, &listed)
                && !may_move_directory(segment)
                && !moves_by_option(&tokens, argv))
            {
                return false;
            }
            passed_a_wrapper = true;
        }
    }
    // Core places a deletion behind `env -C <dir>` or `sudo -i` where the `cd`
    // put the shell, not where the option moves it. Beside a wrapper, `main`
    // blocked that deletion only because the wrapper ended this walk, so a
    // walk that passed one over keeps the block: `cd /tmp && flock /tmp/l echo
    // hi; env -C /vault rm x.md` deletes the vault's `x.md`. A deletion inside
    // the wrapper's script is one of this walk's segments, so `cd /tmp && sh
    // -c 'env -C /vault rm x.md'` keeps it too. An option on a command that
    // deletes nothing moves only that command: `cd /tmp && sh -c 'sudo -i
    // true; rm -rf build'` deletes `/tmp/build`.
    if passed_a_wrapper && a_deletion_moves {
        return false;
    }
    let placed = moved_deletion_operands(command, cwd, vault, home, meta);
    if placed.lifted.is_empty() || placed.judged.len() > MAX_JUDGED_OPERANDS {
        return false;
    }
    let mut left = Vec::new();
    deletion_operands(&with_known_dirs(command, vault, home), 0, &mut left);
    if RescanBudget::spent() {
        return false;
    }
    remove_each(&mut left, &placed.lifted);
    left.is_empty()
        && placed
            .judged
            .iter()
            .all(|operand| operand_outside_vault(operand, vault, meta))
}

/// Collect the path operands of every deletion in `command`, read through the
/// same segment/peel/`eval`/`find -exec` walk [`is_destructive_at`] uses, so an
/// operand is judged only where a deleting verb receives it. Options and
/// unquoted redirections are skipped; `find` contributes its start paths. A
/// deletion whose operands arrive on stdin (`xargs rm`) names none here.
fn deletion_operands(command: &str, depth: usize, out: &mut Vec<String>) {
    for segment in segments_of(command).iter() {
        let (tokens, unquoted_prefix_lens) = executable_tokens_marked(segment);
        let argv = peel_command_runners(&tokens);
        let Some(first) = argv.first() else {
            continue;
        };
        let lens = &unquoted_prefix_lens[unquoted_prefix_lens.len() - argv.len()..];
        let verb = command_word(first);
        if head_deletes(argv, segment_cached_is_trusted(segment, &tokens, argv)) {
            let mut start = 1;
            if verb == "git" {
                let rest = skip_git_global_options(&argv[1..]);
                start = argv.len() - rest.len() + 1;
            }
            collect_operands(argv, lens, start, false, verb == "truncate", out);
        } else if verb == "find" {
            let is_delete = argv.iter().any(|t| t == "-delete");
            let has_exec = argv.iter().any(|t| EXEC_ACTIONS.contains(&t.as_str()));
            if is_delete || has_exec {
                collect_operands(argv, lens, 1, true, false, out);
            }
            for (i, token) in argv.iter().enumerate() {
                if !EXEC_ACTIONS.contains(&token.as_str()) {
                    continue;
                }
                let action_argv = peel_command_runners(&argv[i + 1..]);
                if depth < MAX_NESTED_DEPTH {
                    for script in child_scripts(action_argv, "") {
                        if rescan(&script) {
                            deletion_operands(&script, depth + 1, out);
                        }
                    }
                }
            }
        } else if verb == "eval" && depth < MAX_NESTED_DEPTH && argv.len() > 1 {
            let script = argv[1..].join(" ");
            if rescan(&script) {
                deletion_operands(&script, depth + 1, out);
            }
        } else if verb == "coproc"
            && depth < MAX_NESTED_DEPTH
            && let Some(rest) = coproc_command(argv)
        {
            let script = rest.join(" ");
            if rescan(&script) {
                deletion_operands(&script, depth + 1, out);
            }
        }
    }
}

/// Push the operands of `argv[start..]`. `roots_only` (a `find`) stops at the
/// first expression token instead of skipping options. `truncate` also skips
/// the values of `-s`/`--size` (a size) and `-r`/`--reference` (a file it only
/// reads), which are not files it truncates (cadence-hooks#1172).
fn collect_operands(
    argv: &[String],
    lens: &[usize],
    start: usize,
    roots_only: bool,
    truncate: bool,
    out: &mut Vec<String>,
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
        if roots_only && (arg.starts_with('-') || arg == "(" || arg == "!") {
            break;
        }
        if !options_done && !roots_only {
            if arg == "--" {
                options_done = true;
                i += 1;
                continue;
            }
            if arg.len() > 1 && arg.starts_with('-') {
                i += 1 + usize::from(truncate && option_takes_next_word(arg));
                continue;
            }
        }
        options_done = true;
        out.push(arg.clone());
        i += 1;
    }
}

/// Does this `truncate` option leave its value in the next word? `-s SIZE` and
/// `-r RFILE`, alone or last in a cluster (`-cs 0`), and their long names, whole
/// or abbreviated as getopt allows (`--size 0`, `--ref f`). A value glued to
/// the option (`-s0`, `-cs0`, `--size=0`) is in the same word.
fn option_takes_next_word(arg: &str) -> bool {
    if let Some(long) = arg.strip_prefix("--") {
        return !long.is_empty()
            && !long.contains('=')
            && ("size".starts_with(long) || "reference".starts_with(long));
    }
    for (at, c) in arg.char_indices().skip(1) {
        match c {
            's' | 'r' => return at + c.len_utf8() == arg.len(),
            'c' | 'o' => {}
            _ => return false,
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

/// Judge an operand containing an expansion by its literal prefix. The shell
/// expands the rest, so the prefix may name the vault, something in it, or a
/// partial name of the vault or one of its ancestors (`~/Doc*`). An empty
/// prefix says nothing and is not judged.
fn operand_lexically_touches_vault(
    operand: &str,
    cwd: &str,
    vault: &str,
    home: Option<&str>,
) -> bool {
    let Some(at) = operand.find(GLOB_CHARS) else {
        return resolve_operand(operand, cwd, home).is_some_and(|path| touches_vault(&path, vault));
    };
    let prefix = &operand[..at];
    if prefix.is_empty() {
        return false;
    }
    let literal = if normalize_path(prefix).is_empty() {
        Some("/".to_string())
    } else {
        resolve_operand(prefix, cwd, home)
    };
    literal.is_some_and(|l| vault.starts_with(&l) || touches_vault(&l, vault))
}

/// Characters after which an operand's text is no longer its final path.
const GLOB_CHARS: &[char] = &['*', '?', '[', '{', '$', '`'];

/// Does a sibling segment of the deletion re-point or move a path into the
/// vault (`ln -s <vault> /out/l`, `mv <vault>/x /out/y`, `cp -s …`)? Such a
/// segment is not inert ([`is_inert_segment`], the rule the inside-the-vault
/// path applies), so a deletion that follows can reach the vault through what
/// it made: the physical check reads the disk before the link exists.
fn sibling_reshapes_vault(command: &str, cwd: &str, vault: &str, home: Option<&str>) -> bool {
    for segment in segments_of(command).iter() {
        let (tokens, unquoted_prefix_lens) = executable_tokens_marked(segment);
        let argv = peel_command_runners(&tokens);
        let Some(first) = argv.first() else {
            continue;
        };
        let verb = command_word(first);
        let makes_link = match verb.as_ref() {
            "ln" | "mv" => true,
            "cp" => argv.iter().skip(1).any(|a| {
                a == "--symbolic-link"
                    || a == "--link"
                    || (a.starts_with('-') && !a.starts_with("--") && a.contains(['s', 'l']))
            }),
            _ => false,
        };
        if !makes_link || is_inert_segment(argv, segment) {
            continue;
        }
        let lens = &unquoted_prefix_lens[unquoted_prefix_lens.len() - argv.len()..];
        let mut operands = Vec::new();
        collect_operands(argv, lens, 1, false, false, &mut operands);
        if operands
            .iter()
            .any(|operand| operand_lexically_touches_vault(operand, cwd, vault, home))
        {
            return true;
        }
    }
    false
}

/// Most `canonicalize` calls one command may cost (cadence-hooks#1171).
const MAX_CANONICALIZE_CALLS: usize = 64;

/// With the shell standing OUTSIDE the vault, does any deletion operand name
/// the vault, something inside it, or an ancestor of it? Judged like a
/// deletion inside the vault: lexically first, then through the operand's
/// canonical PARENT, so `rm /outside/link/x` lands in the vault while `rm
/// /outside/link` (removing only the link) does not. Past the canonicalize
/// budget the answer is yes: an unjudged operand is read as inside.
fn operands_touch_vault(
    command: &str,
    cwd: &str,
    vault: &str,
    home: Option<&str>,
    meta: &dyn FileMeta,
) -> bool {
    // `$OBSIDIAN_VAULT` and `$HOME` read as the values the guard holds, so
    // `rm -rf "$OBSIDIAN_VAULT"` names the vault ([`with_known_dirs`]).
    let mut operands = Vec::new();
    deletion_operands(&with_known_dirs(command, vault, home), 0, &mut operands);
    // An operand the re-scan allowance left unread may name a vault path.
    if RescanBudget::spent() {
        return true;
    }
    // A relative operand a `cd` earlier in the command moved is judged where
    // it lands, and no longer in `cwd` (cameronsjo/cadence-hooks#1271).
    let placed = moved_deletion_operands(command, cwd, vault, home, meta);
    remove_each(&mut operands, &placed.lifted);
    operands.extend(placed.judged);
    let mut calls = 0;
    let mut canonical_vault: Option<Option<String>> = None;
    for operand in operands {
        if operand.contains(GLOB_CHARS) {
            if operand_lexically_touches_vault(&operand, cwd, vault, home) {
                return true;
            }
            continue;
        }
        let Some(path) = resolve_operand(&operand, cwd, home) else {
            continue;
        };
        if touches_vault(&path, vault) {
            return true;
        }
        if path.len() > MAX_OPERAND_LEN || path.chars().any(char::is_control) {
            continue;
        }
        let Some((parent, name)) = path.rsplit_once('/') else {
            continue;
        };
        let parent = if parent.is_empty() { "/" } else { parent };
        calls += 1;
        if canonical_vault.is_none() {
            calls += 1;
            canonical_vault = Some(meta.canonical_dir(vault).map(|v| normalize_path(&v)));
        }
        if calls > MAX_CANONICALIZE_CALLS {
            return true;
        }
        let Some(real_parent) = meta.canonical_dir(parent) else {
            continue;
        };
        let real = format!("{}/{name}", normalize_path(&real_parent));
        if touches_vault(&real, vault)
            || canonical_vault
                .as_ref()
                .and_then(Option::as_deref)
                .is_some_and(|v| touches_vault(&real, v))
        {
            return true;
        }
    }
    false
}

/// Bytes of substitution bodies [`moved_deletion_operands`] reads again: a
/// `cd` someone types sits in a short command, and a flood of nested `$(`
/// would otherwise be walked once per level.
const MAX_MOVED_BODY_BYTES: usize = 16 * 1024;

/// Each relative deletion operand that a plain `cd`/`pushd` earlier in the
/// same command moved, rewritten as the absolute path it lands on, so the
/// caller judges it as if typed that way (cameronsjo/cadence-hooks#1271).
///
/// - **Top level and `( … )`**: [`segment_work_dirs`] places each segment, a
///   subshell's `cd` ending at its `)`. A segment it places in a directory
///   other than `cwd` contributes its deletions' relative operands there.
/// - **`$( … )`, backtick and `<( … )` bodies**: each body is placed as a
///   script of its own, so its `cd` moves only its own deletions. A body
///   starts in `cwd` when no top-level segment moved, and in a directory
///   the walk cannot place otherwise, so only an absolute (or
///   `$OBSIDIAN_VAULT`/`$HOME`/`~`) `cd` in it is followed.
/// - `$OBSIDIAN_VAULT` and `$HOME` read as the values the guard holds
///   ([`with_known_dirs`]).
///
/// A placed operand is judged only where it lands: [`Placed::lifted`]
/// lists it as written, for the caller to stop judging in `cwd` — only when
/// the directory it lands in exists and the script has no `||`, since a
/// failed `cd` leaves the deletion in `cwd`. A move the
/// top level makes leaves a body's starting directory unknown, so what such
/// a body places is judged there but not lifted from `cwd`.
///
/// A deletion after a move the walk cannot place (`cd "$D"`, `cd -`,
/// `popd`, a `cd` in an `if`), or inside a wrapper script (`bash -c 'cd …;
/// rm …'`), is not listed: it keeps the verdict it had in `cwd`.
fn moved_deletion_operands(
    command: &str,
    cwd: &str,
    vault: &str,
    home: Option<&str>,
    meta: &dyn FileMeta,
) -> Placed {
    let mut out = Placed::default();
    if command.len() > MAX_JUDGED_COMMAND_LEN
        || !(command.contains("cd") || command.contains("pushd"))
    {
        return out;
    }
    let text = with_known_dirs(command, vault, home);
    let mut budget = MAX_MOVED_BODY_BYTES;
    let mut judged = 0;
    let vault = collapse_dots(&normalize_path(vault));
    let walk = Walk {
        vault: &vault,
        meta,
    };
    place_deletions(&text, cwd, 0, &mut budget, &mut judged, &walk, &mut out);
    out
}

/// What every level of [`place_deletions`] reads but never changes.
struct Walk<'a> {
    /// The vault, normalized the way placed directories are.
    vault: &'a str,
    meta: &'a dyn FileMeta,
}

/// Is `dir` the vault or a directory inside it, read lexically?
fn inside(dir: &str, vault: &str) -> bool {
    dir == vault || dir.starts_with(&format!("{vault}/"))
}

/// What [`moved_deletion_operands`] found.
#[derive(Default)]
struct Placed {
    /// Each placed operand as the absolute path it lands on.
    judged: Vec<String>,
    /// Each placed operand as written, once per deletion that names it: the
    /// readings no longer judged in `cwd`.
    lifted: Vec<String>,
    /// Bodies already placed, so a body two readings list is lifted once.
    bodies: std::collections::HashSet<String>,
}

/// Remove one occurrence of each of `lifted` from `operands`.
fn remove_each(operands: &mut Vec<String>, lifted: &[String]) {
    for operand in lifted {
        if let Some(at) = operands.iter().position(|o| o == operand) {
            operands.remove(at);
        }
    }
}

/// [`moved_deletion_operands`] for one script started in `base`.
fn place_deletions(
    script: &str,
    base: &str,
    depth: usize,
    budget: &mut usize,
    judged: &mut usize,
    walk: &Walk,
    out: &mut Placed,
) {
    let meta = walk.meta;
    // A `||` may run the deletion only because a `cd` failed (`cd /x ||
    // rm …`, `cd /x || true; rm …`): such a script lifts nothing.
    let lifts = base != UNRESOLVABLE_DIR && !script.contains("||");
    let located = segment_work_dirs(script, base);
    let moved = located.iter().any(|segment| *segment.dir != *base);
    // The walk lists a segment once per directory it may run in, one after
    // the other. Only a segment it places in exactly one directory, and not
    // one it cannot place (after `cd -`, `cd "$D"`, a `cd` in an `if`), is
    // read here.
    let mut at = 0;
    while at < located.len() {
        let raw = &located[at].raw;
        let end = at
            + located[at..]
                .iter()
                .take_while(|segment| segment.raw == *raw)
                .count();
        let placed = &located[at..end];
        at = end;
        let dir: &str = &placed[0].dir;
        if dir == base
            || dir == UNRESOLVABLE_DIR
            || placed.iter().any(|segment| *segment.dir != *dir)
            || !DELETING_SPELLINGS.iter().any(|verb| raw.contains(verb))
        {
            continue;
        }
        *judged += 1;
        if *judged > MAX_JUDGED_SEGMENTS {
            return;
        }
        let dir = collapse_dots(&normalize_path(dir));
        // A `cd` into a directory that is not there fails and leaves the
        // shell where it was: lift only from a directory that exists.
        let lifts = lifts && meta.is_dir(&dir);
        let mut operands = Vec::new();
        deletion_operands(raw, 0, &mut operands);
        for operand in operands {
            // An operand that opens with an expansion holds whatever the
            // variable holds, usually an absolute path (a `mktemp -d` dir),
            // so a `cd` to a vault ancestor says nothing about where it
            // lands: leave it to the cwd reading rather than blocking every
            // ancestor (#1382). A `cd` into the vault itself still judges it
            // there, as a note name it most likely is.
            if looks_absolute(&operand)
                || operand.starts_with('~')
                || (operand.starts_with(['$', '`']) && !inside(&dir, walk.vault))
            {
                continue;
            }
            let joined = format!("{dir}/{operand}");
            if !out.judged.contains(&joined) {
                out.judged.push(joined);
            }
            if lifts {
                out.lifted.push(operand);
            }
        }
    }
    if depth >= MAX_NESTED_DEPTH {
        return;
    }
    let body_base = if moved { UNRESOLVABLE_DIR } else { base };
    for body in substitution_bodies(script) {
        if !(body.contains("cd") || body.contains("pushd"))
            || !DELETING_SPELLINGS.iter().any(|verb| body.contains(verb))
        {
            continue;
        }
        if !out.bodies.insert(body.clone()) {
            continue;
        }
        let Some(left) = budget.checked_sub(body.len()) else {
            return;
        };
        *budget = left;
        place_deletions(&body, body_base, depth + 1, budget, judged, walk, out);
    }
}

/// `command` with each read of `$OBSIDIAN_VAULT`/`$HOME` (`${…}` too)
/// replaced by the value the guard holds, so the directory walk can place a
/// `cd` to one. Left as written when the command names the variable other
/// than by such a read (it may set it), or the value carries a character the
/// shell treats specially: the walk then cannot place that `cd`.
fn with_known_dirs<'a>(
    command: &'a str,
    vault: &str,
    home: Option<&str>,
) -> std::borrow::Cow<'a, str> {
    let mut out = std::borrow::Cow::Borrowed(command);
    for (name, value) in [("OBSIDIAN_VAULT", Some(vault)), ("HOME", home)] {
        let Some(value) = value.filter(|v| {
            !v.is_empty()
                && v.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ':')
                })
        }) else {
            continue;
        };
        let plain = format!("${name}");
        let braced = format!("${{{name}}}");
        let reads = out.matches(&plain).count() + out.matches(&braced).count();
        if reads == 0 || out.matches(name).count() != reads {
            continue;
        }
        let replaced = out.replace(&braced, value);
        let mut text = String::with_capacity(replaced.len());
        let mut rest = replaced.as_str();
        while let Some(at) = rest.find(&plain) {
            let after = &rest[at + plain.len()..];
            text.push_str(&rest[..at]);
            if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                text.push_str(&plain);
            } else {
                text.push_str(value);
            }
            rest = after;
        }
        text.push_str(rest);
        out = std::borrow::Cow::Owned(text);
    }
    out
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

    // A flood the walk gives up on is not judged operand by operand: expanding
    // it is the cost, so it is answered from a linear read of its text.
    match eval_flood(command) {
        Some(true) => {
            return CheckResult::block(format!(
                "🚫 Obsidian vault detected. This command nests `eval` past what the guard \
                 can read and may delete or truncate vault files.\n\n\
                 .trash/ is Obsidian's built-in recycle bin. Move files there instead:\n  \
                 mkdir -p {vault}/.trash && mv <file> {vault}/.trash/"
            ));
        }
        Some(false) => return CheckResult::allow(),
        None => {}
    }

    let _rescan = RescanBudget::arm();
    if is_destructive(command) {
        let cwd_in_vault = cwd == vault || cwd.starts_with(&vault_prefix);
        let mut in_vault = cwd_in_vault
            && !deletions_all_outside_vault(command, &vault, meta)
            && !placed_deletions_all_outside_vault(command, &cwd, &vault, home, meta);

        if !cwd_in_vault {
            // Quote-aware tokenize (not split_whitespace): a vault path with
            // spaces must be quoted (`"…/Field Reports/old.md"`), and
            // split_whitespace both shreds it across tokens and leaves a
            // leading `"` that defeats `looks_absolute`. tokenize keeps a
            // quoted path in one token and strips the quotes, so the
            // absolute/in-vault test sees the real path (#82).
            //
            // A word carrying a substitution is also read as the words of its
            // source, grouping syntax blanked out. The tokenizer keeps an
            // unquoted `$(echo /vault/x)` as ONE word (cadence-hooks#1106),
            // and `"$(echo /vault/x)"` always was one, but the vault path the
            // `rm` is handed sits inside it. One re-read per word keeps this
            // linear, where re-tokenizing every nested `command_segments`
            // body multiplied the work by the nesting depth.
            let words = tokenize(command);
            let inner_words: Vec<String> = words
                .iter()
                .filter(|word| carries_substitution(word))
                .flat_map(|word| tokenize(&word.replace(['(', ')', '`'], " ")))
                .collect();
            for part in words.into_iter().chain(inner_words) {
                let part = normalize_path(&part);
                if looks_absolute(&part) && (part == vault || part.starts_with(&vault_prefix)) {
                    in_vault = true;
                    break;
                }
            }
            // The words above catch a named vault path. A target that reaches
            // the vault by being an ancestor of it (`rm -rf ~/Documents`), a
            // relative climb, or a symlink parent needs the operands resolved
            // (cadence-hooks#1171).
            if !in_vault {
                in_vault = operands_touch_vault(command, &cwd, &vault, home, meta)
                    || sibling_reshapes_vault(command, &cwd, &vault, home);
            }
        }

        if in_vault {
            let unresolved = if cwd_in_vault {
                unresolved_variable_hint(command)
            } else {
                String::new()
            };
            return CheckResult::block(format!(
                "🚫 Obsidian vault detected. This deletes or truncates vault files, \
                 bypassing recoverability.\n\n{unresolved}\
                 .trash/ is Obsidian's built-in recycle bin. Move files there instead:\n  \
                 mkdir -p {vault}/.trash && mv <file> {vault}/.trash/\n\n\
                 This preserves recoverability within Obsidian."
            ));
        }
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
            // Controls: the operand is, or may be, in the vault.
            ("rm note.md", Block),
            ("rm ./note.md", Block),
            ("rm /vault/note.md", Block),
            ("rm /vault", Block),
            ("rm -rf /", Block),
            ("rm /tmp/a note.md", Block),
            ("rm /tmp/a /vault/x", Block),
            ("rm /tmp/../vault/note.md", Block),
            (r"rm /tmp/\.\./vault/note.md", Block),
            ("rm /tmp/$X", Block),
            ("rm $X", Block),
            ("rm \"$X\"", Block),
            ("rm /tmp/*", Block),
            ("rm /va*/note.md", Block),
            ("rm /v?ult/note.md", Block),
            ("rm /[v]ault/note.md", Block),
            ("rm /{tmp/a,vault/x}", Block),
            ("rm /tmp/$(echo x)", Block),
            ("rm /tmp/a $(echo note.md)", Block),
            ("rm /tmp/a `echo note.md`", Block),
            ("rm \" /tmp/a\"", Block),
            ("rm ''", Block),
            ("rm ~/x", Block),
            // An option after an operand is a file under strict POSIX.
            ("rm /tmp/a -f", Block),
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
            ("truncate -s 0 $X", Block),
            ("truncate -s 0 /tmp/log; rm note.md", Block),
            // The size or reference of another verb is still an operand.
            ("rm -s 0 /tmp/a", Block),
            ("shred -n 3 /tmp/a", Block),
            ("rm /tmp/a; rm note.md", Block),
            // Shapes never judged operand by operand keep the cwd verdict.
            ("git rm /tmp/a", Block),
            ("echo note.md | xargs rm", Block),
            ("xargs rm /tmp/a", Block),
            ("find /tmp/x -delete", Block),
            (r"find /tmp/x -exec rm {} \;", Block),
            ("eval rm /tmp/a", Block),
            ("sh -c 'eval rm /tmp/a'", Block),
            (r"find /tmp -exec sh -c 'rm /tmp/a' \;", Block),
            // A script wrapper is its script's segments, judged like a bare
            // deletion (cameronsjo/cadence-hooks#1443).
            ("sh -c 'rm /tmp/a'", Allow),
            ("sh -c 'rm note.md'", Block),
            ("bash -c 'rm \"$1\"' _ note.md", Block),
            ("bash -c 'cd /tmp && rm a'", Block),
            // A sibling that could re-point an operand before the deletion
            // runs keeps the block; only inert siblings pass.
            ("ln -s /vault /tmp/l; rm -rf /tmp/l/", Block),
            ("ln -s /vault /tmp/l && rm -rf /tmp/l/note.md", Block),
            ("mv /vault/note.md /tmp/y; rm /tmp/y", Block),
            // A relative operand a plain `cd` placed is judged where it lands
            // (cameronsjo/cadence-hooks#1271).
            ("cd /tmp && rm -rf x", Allow),
            ("cd /tmp && rm -rf /tmp/x", Block),
            ("pushd /tmp; rm /tmp/x", Block),
            ("mkdir -p /tmp/d && rm -r /tmp/d", Block),
            ("cp -r /vault /tmp/v; rm -r /tmp/v", Block),
            ("my_func; rm /tmp/x", Block),
            ("echo $(ln -s /vault /tmp/l); rm -rf /tmp/l/", Block),
            ("echo x > /tmp/f; rm /tmp/a", Block),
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
    /// allows, one the guard reads as aimed into it (a vault path, a relative
    /// name, a mix, an operand it cannot place) still blocks.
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
            ("rm -f /tmp/$X", Block),
            ("rm -f /tmp/*", Block),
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
            // Wrappers nest, and past the depth core expands they still block.
            ("sh -c \"sh -c 'rm /tmp/x'\"", Allow),
            ("sh -c \"sh -c 'rm note.md'\"", Block),
            ("flock /tmp/l sh -c 'flock /tmp/m rm /tmp/x'", Allow),
            ("flock /tmp/l sh -c 'flock /tmp/m rm note.md'", Block),
            // Past the nesting the walk expands, the deepest command is not
            // listed, so a wrapper above it keeps the verdict.
            (
                "rm /tmp/a; flock /tmp/a flock /tmp/b flock /tmp/c flock /tmp/d flock /tmp/e rm note.md",
                Block,
            ),
            (
                "rm /tmp/a; sh -c \"sh -c \\\"sh -c 'sh -c \\\\\\\"rm note.md\\\\\\\"'\\\"\"",
                Block,
            ),
            // Every segment of the script must be listed, not just one: the
            // first `rm` is listed (it is also a top-level segment), the
            // second is past the nesting the walk expands.
            (
                "rm /tmp/x; flock /tmp/a flock /tmp/b flock /tmp/c flock /tmp/d sh -c 'rm /tmp/x; rm note.md'",
                Block,
            ),
            // A segment that assigns a variable is not inert.
            ("X=note.md; sh -c 'rm $X'", Block),
            ("X=/tmp/a Y=note.md; sh -c 'rm $Y'", Block),
            (
                "sh -c \"sh -c \\\"sh -c 'sh -c \\\\\\\"rm note.md\\\\\\\"'\\\"\"",
                Block,
            ),
            // A positional parameter the wrapper was handed is not a path.
            ("bash -c 'rm \"$1\"' _ /tmp/x", Block),
            ("bash -c 'rm -f \"$@\"' _ /tmp/x", Block),
            ("flock /tmp/l sh -c 'rm $0' /tmp/x", Block),
            // A sibling that could re-point an operand keeps the block, ahead
            // of the wrapper or inside it.
            ("ln -s /vault /tmp/l; sh -c 'rm -rf /tmp/l/note.md'", Block),
            ("ln -s /vault /tmp/l; flock /tmp/k rm /tmp/l/note.md", Block),
            ("ln -s /vault /tmp/l && watch -x rm /tmp/l/note.md", Block),
            ("mv /vault/note.md /tmp/y; sh -c 'rm /tmp/y'", Block),
            ("cp -r /vault /tmp/v; runuser -u app -- rm -r /tmp/v", Block),
            ("cd /tmp && sh -c 'rm /tmp/y'", Block),
            ("sh -c 'ln -s /vault /tmp/l; rm -rf /tmp/l/note.md'", Block),
            ("sh -c 'mv /vault/note.md /tmp/y; rm /tmp/y'", Block),
            ("sh -c 'cd /tmp && rm /tmp/y'", Block),
            ("sh -c 'cd /vault; rm /tmp/y'", Block),
            // A wrapper's substitution runs in the parent, and is judged.
            ("sh -c 'true' \"$(rm note.md)\"", Block),
            ("sh -c 'rm /tmp/a' \"$(rm note.md)\"", Block),
            ("flock /tmp/l rm /tmp/a $(echo note.md)", Block),
            // Shapes that are never judged operand by operand keep the cwd
            // verdict inside a wrapper, or behind one.
            ("sh -c 'git rm /tmp/a'", Block),
            ("flock /tmp/l git rm /tmp/a", Block),
            ("sh -c 'find /tmp -delete'", Block),
            ("flock /tmp/l find /tmp -delete", Block),
            (r"sh -c 'find /tmp -exec rm {} \;'", Block),
            ("sh -c 'eval rm /tmp/a'", Block),
            ("watch -x eval rm /tmp/a", Block),
            ("echo /vault/note.md | xargs flock /tmp/l rm", Block),
            ("xargs sh -c 'rm /tmp/a'", Block),
            (r"find /tmp -exec sh -c 'rm /tmp/a' \;", Block),
            (r"find /tmp -delete -exec flock /tmp/l rm /tmp/a \;", Block),
            // A wrapper core read no script out of keeps the verdict.
            ("rm /tmp/a; sh clean.sh", Block),
            ("rm /tmp/a; bash ./clean.sh /tmp/b", Block),
            ("rm /tmp/a; watch", Block),
            ("rm /tmp/a; nice --bogus sh -c 'rm /tmp/b'", Block),
            // Only the wrappers core reads a script out of are passed over.
            ("rm /tmp/a; ssh host rm /tmp/b", Block),
            ("rm /tmp/a; my_wrapper rm /tmp/b", Block),
            ("tmux new-session 'rm /tmp/a'", Block),
            // `trap` and `git` hand a command string to a shell, and are not
            // script wrappers.
            ("trap 'rm -f /tmp/a' EXIT; rm /tmp/b", Block),
            ("git rebase -x 'rm /tmp/a' main", Block),
            // Core reads `runuser -u USER find …` as running only the
            // `-exec` action, so a wrapper with `find` among its own words
            // keeps the verdict.
            ("runuser -u root find . -exec rm {} +", Block),
            (
                r#"runuser -u me find . -name "*.md" -exec rm -f {} \;"#,
                Block,
            ),
            ("runuser -u root find . -exec shred {} +", Block),
            ("runuser -u root env find . -exec rm {} +", Block),
            ("runuser -u root timeout 5 find . -exec rm {} +", Block),
            ("runuser -u root find /tmp -exec rm {} +", Block),
            ("runuser -u root -- find . -exec rm {} +", Block),
            ("runuser -u root /usr/bin/find . -exec rm {} +", Block),
            // A wrapper without `find` keeps the relief, and so does one
            // whose `find` is inside a script string, its own segments.
            ("runuser -u root rm -f /tmp/x", Allow),
            ("runuser -u root env rm -f /tmp/x", Allow),
            ("sh -c 'rm -f /tmp/find'", Allow),
            // Only `find` is read among the wrapper's words, so a user, file
            // or argument named after another command that runs its own
            // keeps the relief.
            ("sh -c 'rm -f /tmp/x' git", Allow),
            ("sudo -u git sh -c 'rm -f /tmp/x'", Allow),
            ("runuser -u git -- rm -f /tmp/x", Allow),
            ("flock /tmp/l rm -rf /tmp/git", Allow),
            // Those commands keep the block behind such a wrapper anyway.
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

    #[test]
    fn deletion_from_vault_cwd_past_a_size_cap_keeps_blocking() {
        let at_cap = format!("rm {}", vec!["/tmp/a"; MAX_JUDGED_OPERANDS].join(" "));
        let past_cap = format!("{at_cap} /tmp/a");
        let long_operand = format!("rm /{}", "a/".repeat(MAX_OPERAND_LEN / 2));
        assert_eq!(
            check_destructive_in_vault(&long_operand, "/vault", "/vault", &FakeFs::default())
                .outcome,
            cadence_hooks_core::Outcome::Block
        );
        let too_deep = format!("rm /{}x", "a/".repeat(MAX_OPERAND_DEPTH));
        assert_eq!(
            check_destructive_in_vault(&too_deep, "/vault", "/vault", &FakeFs::default()).outcome,
            cadence_hooks_core::Outcome::Block
        );
        let at_depth = format!("rm /{}x", "a/".repeat(MAX_OPERAND_DEPTH - 1));
        assert_eq!(
            check_destructive_in_vault(&at_depth, "/vault", "/vault", &FakeFs::default()).outcome,
            cadence_hooks_core::Outcome::Allow
        );
        let at_len = format!("rm /{}", "a".repeat(MAX_OPERAND_LEN - 1));
        assert_eq!(
            check_destructive_in_vault(&at_len, "/vault", "/vault", &FakeFs::default()).outcome,
            cadence_hooks_core::Outcome::Allow
        );
        let too_long = format!("rm {}", vec!["/tmp/abcdefghij"; 1200].join(" "));
        assert!(too_long.len() > MAX_JUDGED_COMMAND_LEN);
        assert_eq!(
            check_destructive_in_vault(&too_long, "/vault", "/vault", &FakeFs::default()).outcome,
            cadence_hooks_core::Outcome::Block
        );
        let many_segments = "echo x; ".repeat(MAX_JUDGED_SEGMENTS) + "rm /tmp/a";
        assert_eq!(
            check_destructive_in_vault(&many_segments, "/vault", "/vault", &FakeFs::default())
                .outcome,
            cadence_hooks_core::Outcome::Block
        );
        let fs = FakeFs::default();
        assert_eq!(
            check_destructive_in_vault(&at_cap, "/vault", "/vault", &fs).outcome,
            cadence_hooks_core::Outcome::Allow
        );
        assert_eq!(
            check_destructive_in_vault(&past_cap, "/vault", "/vault", &fs).outcome,
            cadence_hooks_core::Outcome::Block
        );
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
            // A link the same command creates does not exist at hook time.
            assert_eq!(
                judge(
                    &format!("ln -s {vault_s} {outside_s}/new; rm -rf {outside_s}/new/"),
                    &vault_s
                ),
                Block
            );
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
    /// move the directory walk cannot place keeps its old verdict, and a
    /// `cd` in a subshell or substitution moves nothing after it.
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
            // ...but a `cd` into the vault judges it there, as a note name.
            ("cd \"$OBSIDIAN_VAULT\" && rm \"$f\"", Block),
            ("cd \"$OBSIDIAN_VAULT/Inbox\" && rm -f \"$note\"", Block),
            ("cd $OBSIDIAN_VAULT && rm -rf \"$dir\"", Block),
            (
                "cd \"$OBSIDIAN_VAULT\" && for f in Inbox/*.md; do rm \"$f\"; done",
                Block,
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
            // A move the walk cannot place keeps the old verdict.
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
    /// there, not also where the shell started (cameronsjo/cadence-hooks#1271):
    /// from `$HOME` (an ancestor of the vault) and from inside the vault, a
    /// `cd` away first lifts the block every Allow row carried before. A
    /// deletion the walk leaves in the starting directory, or cannot place,
    /// keeps it, and from inside the vault so does every shape
    /// [`deletions_all_outside_vault`] refuses.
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
                Block,
            ),
            ("/home/me", "(cd /tmp && rm -rf ./*); rm -rf ./*", Block),
            ("/home/me", "cd \"$D\" && rm -rf ./*", Block),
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
            (vault, "cd /tmp && rm -rf *", Block),
            (vault, "cd /tmp && rm -rf ../vault/x", Block),
            (vault, "cd \"$D\" && rm -rf build", Block),
            (vault, "cd /tmp && cd - && rm -rf build", Block),
            (vault, "cd /tmp && find . -delete", Block),
            (vault, "cd /tmp && git rm -r x", Block),
            (vault, "cd /tmp && ln -s $HOME/vault l && rm -rf l/", Block),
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
            (vault, "cd /tmp && sh -c 'rm -rf *'", Block),
            (vault, "cd /tmp && sh -c 'rm -rf ../vault/x'", Block),
            (vault, "cd Runbooks && sh -c 'rm x.md'", Block),
            // A `cd` inside the wrapper moves it off the directory the walk
            // placed it in.
            (vault, "cd /tmp && sh -c 'cd -; rm x.md'", Block),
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
            (vault, "cd /tmp && sh -c 'find . -delete'", Block),
            (vault, "cd /tmp && flock /tmp/l git rm -r x", Block),
            (
                vault,
                "cd /tmp && runuser -u root find . -exec rm {} +",
                Block,
            ),
            // So does a directory option or a login on the wrapper, or on a
            // runner in front of it.
            (
                vault,
                "cd /tmp && env -C /home/me/vault sh -c 'rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && env -C/home/me/vault sh -c 'rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && env -iC /home/me/vault sh -c 'rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && env --chdir=/home/me/vault sh -c 'rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && env --chdir /home/me/vault sh -c 'rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && env --chdir=/home/me/vault/env sh -c 'rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && env -C /home/me/vault -S 'rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && flock /tmp/l env -C /home/me/vault sh -c 'rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && sudo -u me env -C /home/me/vault sh -c 'rm note.md'",
                Block,
            ),
            (vault, "cd /tmp && su -l me -c 'rm note.md'", Block),
            (vault, "cd /tmp && su - me -c 'rm note.md'", Block),
            (vault, "cd /tmp && su --login me -c 'rm note.md'", Block),
            (vault, "cd /tmp && su -lc 'rm note.md' me", Block),
            (vault, "cd /tmp && su me -l -c 'rm note.md'", Block),
            (vault, "cd /tmp && runuser -l me -c 'rm note.md'", Block),
            (
                vault,
                "cd /tmp && runuser --login me -c 'rm note.md'",
                Block,
            ),
            (vault, "cd /tmp && sudo -i sh -c 'rm note.md'", Block),
            (vault, "cd /tmp && sudo -iu me sh -c 'rm note.md'", Block),
            (vault, "cd /tmp && sudo --login sh -c 'rm note.md'", Block),
            (vault, "cd /tmp && nice sudo -i sh -c 'rm note.md'", Block),
            // And a wrapper whose script runs a command that moves, the
            // deletion itself included.
            (
                vault,
                "cd /tmp && sh -c 'env -C /home/me/vault rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && flock /tmp/l env -C /home/me/vault rm x.md",
                Block,
            ),
            (
                vault,
                "cd /tmp && watch -x env -C /home/me/vault rm note.md",
                Block,
            ),
            (vault, "cd /tmp && sh -c 'sudo -i rm note.md'", Block),
            (vault, "cd /tmp && flock /tmp/l sudo -i rm note.md", Block),
            (
                vault,
                "cd /tmp && sh -c 'nice -n 5 env -C /home/me/vault rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && sh -c 'echo hi; env -C /home/me/vault rm note.md'",
                Block,
            ),
            (
                vault,
                "cd /tmp && sh -c \"flock /tmp/l env -C /home/me/vault rm note.md\"",
                Block,
            ),
            (
                vault,
                "cd /tmp && bash -c 'sh -c \"env --chdir=/home/me/vault rm note.md\"'",
                Block,
            ),
            // Core places a bare deletion behind a directory or login option
            // where the `cd` put the shell. Beside a wrapper the walk passed
            // over, that deletion keeps the block.
            (
                vault,
                "cd /tmp && flock /tmp/l echo hi; env -C /home/me/vault rm x.md",
                Block,
            ),
            (
                vault,
                "cd /tmp && env --chdir=/home/me/vault rm note.md && sh -c 'echo hi'",
                Block,
            ),
            (
                vault,
                "cd /tmp && (watch -x echo hi; nice env -C /home/me/vault rm note.md)",
                Block,
            ),
            (
                vault,
                "cd /tmp && sh -c 'rm -rf build'; sudo -i rm note.md",
                Block,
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
            // With no wrapper beside it, a bare deletion behind the same
            // option is core's to place, unchanged.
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
            // `trap` and `git` run a command string too, but they are not
            // script wrappers: the handler runs at exit, wherever the shell
            // ends up, and a `!` alias or `rebase -x` runs at the repository's
            // top level, not where the walk placed it.
            (vault, "cd /tmp && trap 'rm -rf build' EXIT", Block),
            (
                vault,
                "cd /tmp && trap 'rm -rf build' EXIT; cd $OBSIDIAN_VAULT",
                Block,
            ),
            (vault, "cd /tmp && git -c alias.x='!rm -rf build' x", Block),
            (vault, "cd /tmp && xargs sh -c 'rm a'", Block),
            (
                vault,
                "cd /tmp && sh -c 'ln -s $HOME/vault l && rm -rf l/'",
                Block,
            ),
            (
                vault,
                "cd /tmp && ln -s $HOME/vault l && sh -c 'rm -rf l/'",
                Block,
            ),
            (
                vault,
                "sh -c 'rm -f x.md'; cd /tmp && sh -c 'rm -rf build'",
                Block,
            ),
            // A `cd` that fails leaves the deletion where the shell started:
            // into a directory that is not there, or with a `||` that runs
            // the deletion when it fails.
            (vault, "cd /nonexistent; rm -f x.md", Block),
            (vault, "cd /nonexistent && rm -f x.md", Block),
            (vault, "cd /tmp/scratch; rm -rf notes", Block),
            (vault, "cd /tmp || rm -f x.md", Block),
            (vault, "cd /tmp || exit 1; rm -rf build", Block),
            (vault, "echo $(cd /nonexistent; rm -f a)", Block),
            ("/home/me", "cd nosuchdir; rm -rf vault", Block),
            ("/home/me", "cd nosuchdir && rm -rf ./*", Block),
            ("/home/me", "cd proj; rm -rf vault/notes", Allow),
            ("/home/me", "cd /tmp || exit; rm -rf ./*", Block),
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
        // Budget: 64 calls in total; one past it reads as inside.
        let many = |n: usize| format!("rm {}", vec!["/outside/plain/x"; n].join(" "));
        fs.calls.set(0);
        assert_eq!(judge(&many(63)), Allow);
        assert_eq!(fs.calls.get(), 64);
        assert_eq!(judge(&many(64)), Block);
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
            ("/home/me", "rm -rf ~/Documents/$X", Block),
            ("/home/me", "rm -rf ~/Downloads/*", Allow),
            ("/home/me", "rm -rf ~/Documents2/*", Allow),
            ("/home/me", "rm -rf ~/Documents/Other/*", Allow),
            ("/home/me/project", "rm -rf D*", Allow),
            ("/tmp", "rm -rf /tmp/*", Allow),
            // An empty literal prefix keeps the verdict the rest of the scan reached.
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
    fn deletion_from_outside_cwd_after_a_link_or_move_of_the_vault_blocks() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        for (command, expected) in [
            ("ln -s /vault /out/l; rm /out/l/x", Block),
            ("ln -s /vault/notes /out/l && rm -r /out/l/x", Block),
            ("mv /vault/note.md /out/y; rm /out/y", Block),
            ("cp -s /vault/note.md /out/y; rm /out/y", Block),
            ("cp -rs /vault /out/y; rm -r /out/y/x", Block),
            ("ln -s / /out/l; rm /out/l/x", Block),
            // Links and moves that never touch the vault leave the deletion alone.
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
    fn an_eval_flood_is_answered_without_expanding_it() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let start = std::time::Instant::now();
        let flood = "eval ".repeat(30_000);
        for (command, expected) in [
            (format!("{flood}rm x"), Block),
            (format!("{flood}find . -delete"), Block),
            (format!("{flood}echo hi > f"), Block),
            (format!("{flood}echo hi"), Allow),
        ] {
            for cwd in ["/home/me", "/vault"] {
                let result = check_destructive_in_vault_at(
                    &command,
                    cwd,
                    "/vault",
                    None,
                    &FakeFs::default(),
                );
                assert_eq!(result.outcome, expected, "cwd={cwd}");
            }
        }
        cadence_hooks_core::test_builders::assert_elapsed_under(
            "an_eval_flood_is_answered_without_expanding_it",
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
            "rm -rf $(realpath /vault/notes)/n.md",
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
    fn an_unresolved_variable_block_says_why() {
        let mut msg = None;
        with_vault_env(|| {
            let r = ObsidianTrashGuard.run(&make_bash_with_cwd("rm -rf \"$B\"", "/vault/notes"));
            assert_eq!(r.outcome, cadence_hooks_core::Outcome::Block);
            msg = r.message;
        });
        let msg = msg.expect("a block carries a message");
        assert!(msg.contains("Obsidian vault detected"), "{msg}");
        assert!(msg.contains("cannot see what `$B` holds"), "{msg}");

        // A literal vault path gets no variable paragraph.
        let mut plain = None;
        with_vault_env(|| {
            plain = ObsidianTrashGuard
                .run(&make_bash_with_cwd("rm -rf note.md", "/vault/notes"))
                .message;
        });
        assert!(!plain.unwrap().contains("cannot see what"));
    }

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
    fn xargs_null_delimited_rm_inside_vault_blocked() {
        // The canonical safe-for-spaces delete idiom.
        assert_eq!(
            outcome_in_vault("find . -name '*.md' -print0 | xargs -0 rm"),
            cadence_hooks_core::Outcome::Block
        );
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
            outcome_in_vault("for f in *.md; do rm $f; done"),
            cadence_hooks_core::Outcome::Block
        );
    }

    #[test]
    fn while_loop_body_rm_inside_vault_blocked() {
        assert_eq!(
            outcome_in_vault("while read f; do rm $f; done < list"),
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
            ("git ls-files | xargs git rm", Block),
            (r"find . -exec git rm {} \;", Block),
            ("sudo git rm note.md", Block),
            // The `--cached` reading counts only for a plain command with no
            // `xargs` in front (cadence-hooks#1583 review). `xargs` appends
            // stdin's words, so a `--no-cached` there deletes the note, and a
            // `find` action is never plain.
            ("git ls-files -z | xargs -0 git rm --cached", Block),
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
            ("git ls-files -z | xargs -0 git rm -n", Block),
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

    /// cameronsjo/cadence-hooks#1536 step 1: `exit` and a strict-mode `set`
    /// are inert, so the script shapes that start with one, or bail out with
    /// one, keep the fresh-`mktemp` relief and the outside-the-vault one. A
    /// `set` that can move a deletion (zsh's `-A`, bash's `-P`, zsh's `-w`,
    /// `-o physical`), one with a positional argument, and either verb with a
    /// redirect keep the block.
    #[test]
    fn exit_and_a_strict_mode_set_are_inert() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            // The issue's first three rows.
            (
                r#"set -euo pipefail; t=$(mktemp); trap 'rm -f "$t"' EXIT; echo x > "$t""#,
                Allow,
            ),
            (r#"set -e; tmp=$(mktemp -d); rm -rf "$tmp""#, Allow),
            (r#"t=$(mktemp) || exit 1; rm -f "$t""#, Allow),
            // Other strict-mode spellings, and `exit` in other places.
            (
                r#"set -eu; set -o pipefail; t=$(mktemp); rm -f "$t""#,
                Allow,
            ),
            (r#"set -Eeuo pipefail; t=$(mktemp); rm -f "$t""#, Allow),
            (
                r#"set -o errexit -o nounset; t=$(mktemp); rm -f "$t""#,
                Allow,
            ),
            (r#"set -o ERR_EXIT; t=$(mktemp); rm -f "$t""#, Allow),
            (r#"set -x; t=$(mktemp); rm -f "$t"; set +x"#, Allow),
            (r#"set; t=$(mktemp); rm -f "$t""#, Allow),
            (r#"set -o; t=$(mktemp); rm -f "$t""#, Allow),
            (r#"t=$(mktemp); rm -f "$t"; exit $?"#, Allow),
            ("set -e; rm /tmp/x", Allow),
            ("rm /tmp/x || exit 1", Allow),
            // zsh and ksh put the words after `set -A t` in `$t`.
            (r#"t=$(mktemp); set -A t note.md; rm -f "$t""#, Block),
            (r#"t=$(mktemp); set +A t note.md; rm -f "$t""#, Block),
            (r#"t=$(mktemp); set -eA t note.md; rm -f "$t""#, Block),
            // `-P`, zsh's `-w` and `-o physical` change where `cd ..` lands.
            ("set -P; rm /tmp/x", Block),
            ("set -w; rm /tmp/x", Block),
            ("set -o physical; rm /tmp/x", Block),
            ("set -o chaselinks; rm /tmp/x", Block),
            // A positional argument, `--` or a bare `-`.
            (r#"set -- note.md; t=$(mktemp); rm -f "$t""#, Block),
            (r#"set -e note.md; t=$(mktemp); rm -f "$t""#, Block),
            (r#"set -; t=$(mktemp); rm -f "$t""#, Block),
            // A redirect writes a file, as it does after `echo`.
            ("exit > note.md; rm /tmp/x", Block),
            ("set -x 2> note.md; rm /tmp/x", Block),
        ];
        for &(command, expected) in cases {
            let result =
                check_destructive_in_vault(command, "/vault", "/vault", &FakeFs::with(&["/tmp"]));
            assert_eq!(result.outcome, expected, "cwd=/vault: {command}");
        }
    }

    /// CAM-305: an inert `set` or `exit` lifts no block from a deletion of a
    /// real vault file. Inertness only spares the fresh-`mktemp` relief from a
    /// sibling; the vault operand is judged on its own and still blocks,
    /// whether it sits in its own segment or beside the temp path.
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

    /// The cleanup shapes cadence-hooks#1536 lists, each deleting only the path
    /// `mktemp` made, beside the near misses that must keep the block.
    #[test]
    fn a_script_that_fills_and_deletes_a_fresh_temp_path_is_allowed() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            // A command that reads or sends, filling or using the temp file.
            (r#"t=$(mktemp); git diff > "$t"; rm -f "$t""#, Allow),
            (
                r#"t=$(mktemp); git diff > "$t"; wc -l "$t"; rm -f "$t""#,
                Allow,
            ),
            (
                r#"t=$(mktemp); git -C /repo log -3 > "$t"; rm -f "$t""#,
                Allow,
            ),
            (
                r#"t=$(mktemp); git log | grep fix > "$t"; rm -f "$t""#,
                Allow,
            ),
            (
                r#"t=$(mktemp); git diff > "$t" 2>/dev/null; rm -f "$t""#,
                Allow,
            ),
            (
                r#"body=$(mktemp); printf 'hi' > "$body"; gh pr create --body-file "$body"; rm -f "$body""#,
                Allow,
            ),
            (
                r#"m=$(mktemp); echo 'fix: x' > "$m"; git commit -F "$m" && git push; rm -f "$m""#,
                Allow,
            ),
            (
                r#"d=$(mktemp -d); trap 'rm -rf "$d"' EXIT; git clone -q https://github.com/o/r "$d"; grep -rn x "$d""#,
                Allow,
            ),
            (
                r#"t=$(mktemp); curl -fsS https://x.dev/a > "$t"; jq .a "$t"; rm -f "$t""#,
                Allow,
            ),
            (
                r#"t=$(mktemp /tmp/x.XXXX); git diff > "$t"; rm -f "$t""#,
                Allow,
            ),
            // The same commands can move or swap what a path names, so they
            // excuse no operand but the fresh one.
            (r#"t=$(mktemp); git diff > "$t"; rm -f "$t" /tmp/a"#, Block),
            (
                r#"t=$(mktemp); git diff > "$t"; rm -f "$t"; rm /tmp/a"#,
                Block,
            ),
            ("git status; rm -f /tmp/a", Block),
            (r#"t=$(mktemp); git diff > "$t"; rm -f "$t" note.md"#, Block),
            (
                r#"t=$(mktemp); git diff > "$t"; rm -f "$t"; rm note.md"#,
                Block,
            ),
            (r#"t=$(mktemp); git diff > note.md; rm -f "$t""#, Block),
            // A git command that moves or deletes files, or one not listed.
            (
                r#"d=$(mktemp -d -p .); git mv note.md "$d"; rm -rf "$d""#,
                Block,
            ),
            (r#"t=$(mktemp); git clean -fd; rm -f "$t""#, Block),
            (
                r#"t=$(mktemp); git diff > "$t"; git apply -R "$t"; rm "$t""#,
                Block,
            ),
            (r#"t=$(mktemp); git rm note.md; rm -f "$t""#, Block),
            // An assignment in front of a command is that command's alone: the
            // deletion gets the shell's own value.
            (r#"HOME=$(mktemp -d) git status; rm -rf "$HOME""#, Block),
            (
                r#"HOME="$(mktemp -d)" curl -s https://x.dev; rm -rf "$HOME""#,
                Block,
            ),
            (
                r#"A=1 PWD=$(mktemp -d) gh auth status; rm -rf "$PWD""#,
                Block,
            ),
            (
                r#"HOME=$(mktemp -d) sh -c 'git status'; rm -rf "$HOME""#,
                Block,
            ),
            (r#"env HOME=$(mktemp -d) git status; rm -rf "$HOME""#, Block),
            (
                r#"t=$(mktemp); GH_HOST=x.dev gh pr view 5 > "$t"; rm -f "$t""#,
                Allow,
            ),
            // A command that can give the variable another value, or one whose
            // words arrive on stdin.
            (r#"t=$(mktemp); ls | while read t; do rm "$t"; done"#, Block),
            (r#"t=$(mktemp); for t in *.md; do rm "$t"; done"#, Block),
            (
                r#"t=$(mktemp); source ./env; git diff > "$t"; rm "$t""#,
                Block,
            ),
            (r#"t=$(mktemp); ls | xargs git add; rm "$t""#, Block),
            (r#"t=$(mktemp); python3 x.py > "$t"; rm "$t""#, Block),
            // A trap action with a null redirect or a `[` test.
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp" 2>/dev/null' EXIT"#,
                Allow,
            ),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp" >/dev/null 2>&1' EXIT"#,
                Allow,
            ),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp" 2> /dev/null' EXIT"#,
                Allow,
            ),
            (
                r#"tmp=$(mktemp -d); trap '[ -n "$tmp" ] && rm -rf "$tmp"' EXIT"#,
                Allow,
            ),
            (r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp" ]' EXIT"#, Block),
            // A quoted `>` in a message is text, and a path glued to a null
            // redirect is still a path.
            (
                r#"tmp=$(mktemp -d); trap 'echo "$tmp -> removed"; rm -rf "$tmp"' EXIT"#,
                Allow,
            ),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp"; echo "--> cleaned"' EXIT"#,
                Allow,
            ),
            ("trap 'rm -f /tmp/a>/dev/null' EXIT; rm /tmp/b", Block),
            ("trap 'rm -f /tmp/a 2>/dev/null' EXIT; rm /tmp/b", Block),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp" 2>/dev/null note.md' EXIT"#,
                Block,
            ),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp" 2>/dev/null' EXIT; rm note.md"#,
                Block,
            ),
            // `-p` takes the rest of its cluster as the directory.
            ("rm -f $(mktemp -pVault)", Allow),
            ("rm -rf $(mktemp -dpVault)", Allow),
            ("rm -f $(mktemp -Vp .)", Block),
            ("rm -f $(mktemp -tV)", Block),
            // A quoted `a=*` is text, not an assignment, unless a trap could
            // run it.
            (r#"t=$(mktemp); echo 'a=*' > "$t"; rm -f "$t""#, Allow),
            (r#"t=$(mktemp); echo "a=*" > "$t"; rm -f "$t""#, Allow),
            (
                r#"t=$(mktemp); git log --format='x=*' > "$t"; rm -f "$t""#,
                Allow,
            ),
            (
                r#"t=$(mktemp); printf '%s\n' 'PATH=*' > "$t"; rm -f "$t""#,
                Allow,
            ),
        ];
        for &(command, expected) in cases {
            let result =
                check_destructive_in_vault(command, "/vault", "/vault", &FakeFs::with(&["/tmp"]));
            assert_eq!(result.outcome, expected, "{command}");
        }
    }

    /// With the shell standing in the vault, a variable assigned from a bare
    /// `$(mktemp …)` in the same command, or such a call as the operand, holds
    /// only the path `mktemp` just made, so deleting it deletes no vault file,
    /// whatever the call's options, template or `TMPDIR`. A call the guard does
    /// not read, a reassignment, an assignment that may not have run, a suffix,
    /// another operand, or a sibling that is not listed keeps the block.
    #[test]
    fn a_fresh_mktemp_path_holds_no_vault_file() {
        use cadence_hooks_core::Outcome::{Allow, Block};
        let cases: &[(&str, cadence_hooks_core::Outcome)] = &[
            // The reports.
            (r#"t=$(mktemp); echo x > "$t"; rm -f "$t""#, Allow),
            (r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT"#, Allow),
            (r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; ls"#, Allow),
            // The assignment, the call and the quoted operand, in each spelling.
            (r#"t=$(mktemp); rm -f "$t""#, Allow),
            (r#"t=$(mktemp -d); rm -rf "$t""#, Allow),
            ("t=`mktemp`; rm -f \"$t\"", Allow),
            (r#"t="$(mktemp -d)"; rm -rf "$t""#, Allow),
            (r#"t=$(mktemp) && rm -f "$t""#, Allow),
            (r#"t=$(mktemp); printf '%s\n' "$t"; rm -f "$t""#, Allow),
            (r#"t=$(mktemp); rm -f "${t}""#, Allow),
            (r#"rm -f "$(mktemp)""#, Allow),
            (r#"t=$(mktemp -u); rm -f "$t""#, Allow),
            (r#"t=$(mktemp --suffix=.md); rm -f "$t""#, Allow),
            // A `V` in a long option's value is not GNU's `-V`.
            (r#"rm -f $(mktemp --suffix=-V)"#, Allow),
            (r#"t=$(mktemp --); rm -f "$t""#, Allow),
            (r#"tmp=$(mktemp -d); trap 'rm -rf "${tmp}"' EXIT"#, Allow),
            // An unquoted operand. A call that ends the segment loses its `)`
            // to the group-closer trim and splits at its blanks, so it is put
            // back together; one that does not is one word already.
            (r#"t=$(mktemp); rm -f $t"#, Allow),
            (r#"rm -f $(mktemp)"#, Allow),
            (r#"rm -rf $(mktemp -d)"#, Allow),
            (r#"rm -rf $(mktemp -d) 2>/dev/null"#, Allow),
            (
                r#"tmp=$(mktemp); echo x > "$tmp"; cat "$tmp"; rm -f $tmp"#,
                Allow,
            ),
            (r#"tmp=$(mktemp); trap 'rm -f $tmp' EXIT"#, Allow),
            // `mktemp` only makes a new path, wherever its options, template
            // or `TMPDIR` put it.
            (r#"t=$(mktemp -t note.XXXX); rm -f "$t""#, Allow),
            (r#"t=$(mktemp -d -t note); rm -rf "$t""#, Allow),
            (r#"t=$(mktemp -p .); rm "$t""#, Allow),
            (r#"t=$(mktemp -dp .); rm -rf "$t""#, Allow),
            (r#"t=$(mktemp -p.); rm "$t""#, Allow),
            (r#"t=$(mktemp --tmpdir); rm "$t""#, Allow),
            (r#"t=$(mktemp --tmp); rm "$t""#, Allow),
            (r#"t=$(mktemp --tmpdir=.); rm "$t""#, Allow),
            (r#"t=$(mktemp note.XXXX); rm "$t""#, Allow),
            (r#"t=$(mktemp -d note.XXXX); rm -rf "$t""#, Allow),
            (r#"rm -f $(mktemp -p .)"#, Allow),
            (r#"TMPDIR=. mktemp; rm -f "$(mktemp)""#, Allow),
            // What fills the path: a fresh redirect on an inert verb, and a
            // bare call with no redirect.
            (
                r#"t=$(mktemp); echo x >> "$t"; cat "$t"; rm -f "$t""#,
                Allow,
            ),
            (r#"t=$(mktemp); cat note.md > "$t"; rm -f "$t""#, Allow),
            // A second command inside a substitution that is not a `mktemp`
            // call leaves the reading on.
            (
                r#"t=$(mktemp); echo "$(ls; pwd)" > "$t"; rm -f "$t""#,
                Allow,
            ),
            ("mktemp; rm /tmp/x", Allow),
            ("mktemp -t /vault/x.XXXX; rm /tmp/x", Allow),
            // A trap whose action hands its commands only variables, deleting
            // or not; the walk judges those commands where they stand.
            (
                r#"tmp=$(mktemp -d); trap 'echo "$tmp"' EXIT; rm -rf "$tmp""#,
                Allow,
            ),
            // No assignment, so the variable is not read.
            (r#"rm -f "$t""#, Block),
            (r#"trap 'rm -rf "$tmp"' EXIT"#, Block),
            // A `/` in the call is only where the new path goes.
            (r#"t=$(mktemp -p /vault/x); rm "$t""#, Allow),
            (r#"t=$(mktemp --tmpdir=/vault); rm "$t""#, Allow),
            (r#"t=$(mktemp /tmp/x.XXXX); rm "$t""#, Allow),
            (r#"t=$(mktemp -t /tmp/x.XXXX); rm "$t""#, Allow),
            (r#"t=$(mktemp /tmp/x.XXXX)/note.md; rm "$t""#, Block),
            // A `TMPDIR` assignment is a sibling that is not inert, and a call
            // behind a `TMPDIR=` prefix is not read.
            (r#"TMPDIR=.; t=$(mktemp); rm "$t""#, Block),
            (r#"export TMPDIR=.; t=$(mktemp); rm "$t""#, Block),
            (r#"t=$(TMPDIR=. mktemp); rm "$t""#, Block),
            // A reassignment a segment shows is a sibling that is not inert.
            (r#"t=$(mktemp); t=note.md; rm "$t""#, Block),
            (r#"t=$(mktemp); t+=note.md; rm "$t""#, Block),
            (r#"t=$(mktemp); read t; rm "$t""#, Block),
            (r#"t=$(mktemp); echo $((t=5)); rm "$t""#, Block),
            (r#"t=$(mktemp); : $((t = 5)); rm "$t""#, Block),
            (r#"t=$(mktemp); (( t = 5 )); rm "$t""#, Block),
            (r#"t=$(mktemp); u=$(date); rm "$u""#, Block),
            (
                r#"tmp=$(mktemp -d); tmp=note.md; trap 'rm -rf "$tmp"' EXIT"#,
                Block,
            ),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; tmp=note.md"#,
                Block,
            ),
            // A reassignment the walk cannot see as one (`assigns_unseen`):
            // `printf -v`, and a bare `*`, which is a glob.
            (r#"t=$(mktemp); printf -v t note.md; rm "$t""#, Block),
            (r#"t=$(mktemp); printf -vt note.md; rm "$t""#, Block),
            (r#"t=$(mktemp -d); trap 'rm -rf $t' EXIT; t=*"#, Block),
            (r#"t=$(mktemp -d); trap 'rm -rf $t' EXIT; t="*""#, Block),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf $tmp' EXIT; ls; tmp=*"#,
                Block,
            ),
            // The `*` can sit before a terminator, or be a trap's whole action.
            (r#"t=$(mktemp -d); trap 'rm -rf $t' EXIT; t=*; ls"#, Block),
            (r#"t=$(mktemp -d); trap 'rm -rf $t' EXIT; t=*&& ls"#, Block),
            (r#"t=$(mktemp -d); trap 'rm -rf $t' EXIT; t=*|cat"#, Block),
            ("t=$(mktemp -d); trap 'rm -rf $t' EXIT\nt=*\nls", Block),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf $tmp' EXIT; trap 'tmp=*' INT"#,
                Block,
            ),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf $tmp' EXIT; trap "tmp=*" INT"#,
                Block,
            ),
            // A `*` that is not a whole value assigned to a name is not one.
            (r#"t=$(mktemp); echo a=*.md > "$t"; rm -f "$t""#, Allow),
            (r#"t=$(mktemp); echo "x =* y" > "$t"; rm -f "$t""#, Allow),
            // An assignment that may not have run (`assigns_unseen`: a
            // parameter default, an `&&` or `||` before it), one that does not
            // reach the deletion (a subshell, a prefix), or one that is not the
            // bare call (an append, a suffix).
            (r#"t=${t:-$(mktemp)}; rm -f "$t""#, Block),
            (r#": ${t:=$(mktemp)}; rm -f "$t""#, Block),
            (r#"[ -n "$t" ] || t=$(mktemp); rm -f "$t""#, Block),
            (r#"false && t=$(mktemp); rm -f "$t""#, Block),
            (r#"[ -z "$t" ] && t=$(mktemp); rm -f "$t""#, Block),
            (r#"[ -n "$t" ] || t=$(mktemp) && rm -f "$t""#, Block),
            (r#"t=$(mktemp); rm -f "${t:-note.md}""#, Block),
            (r#"(t=$(mktemp)); rm -f "$t""#, Block),
            (r#"t=$(mktemp) rm -f "$t""#, Block),
            (r#"t+=$(mktemp); rm -f "$t""#, Block),
            (r#"t=$(mktemp -d)/x; rm -rf "$t""#, Block),
            // Only the path itself is read, quoted or not, and every operand
            // must be one.
            (r#"t=$(mktemp -d); rm -rf "$t"/x"#, Block),
            (r#"t=$(mktemp); rm -rf $t/x"#, Block),
            (r#"rm -rf $(mktemp -d)/x"#, Block),
            (r#"rm -rf $(mktemp -d)x"#, Block),
            (r#"t=$(mktemp -d -t "$(cat note.md)"); rm -rf "$t""#, Block),
            (r#"t=$(mktemp); rm -f "$t" note.md"#, Block),
            (r#"rm -rf $(mktemp -d) note.md"#, Block),
            // A call that prints text, not a path, is not put back together,
            // and a quoted word is a file name, not a call.
            (r#"rm -f $(mktemp --help)"#, Block),
            (r#"rm -f $(mktemp --ver)"#, Block),
            (r#"rm -f $(mktemp -V)"#, Block),
            (r#"rm -f $(mktemp -dV)"#, Block),
            (r#"rm -f '$(mktemp' '-d)'"#, Block),
            // A call that runs a second command deletes what that prints too.
            (r#"rm -rf $(mktemp -d; ls)"#, Block),
            (r#"rm -rf $(mktemp -d && pwd)"#, Block),
            (r#"rm -f $(mktemp & echo note.md)"#, Block),
            (r#"rm -f $(mktemp | cat)"#, Block),
            ("rm -rf $(mktemp -d\nls)", Block),
            (r#"rm -rf $( mktemp -d; ls )"#, Block),
            // Every call is read, not only the first.
            (r#"rm -rf $(mktemp -d) $(mktemp -d; ls)"#, Block),
            (r#"sh -c 'rm -rf $(mktemp -d; ls)'"#, Block),
            (r#"t=$(mktemp); rm -f "$t" "$u""#, Block),
            (r#"t=$(mktemp); rm -f "$t"; rm note.md"#, Block),
            // A sibling that moves, copies or links files, or a redirect to
            // anything but the fresh path.
            (
                r#"tmp=$(mktemp -d); mv note.md "$tmp"; rm -rf "$tmp""#,
                Block,
            ),
            (r#"tmp=$(mktemp -d); cp -r . "$tmp"; rm -rf "$tmp""#, Block),
            (r#"tmp=$(mktemp -d); cd "$tmp"; rm -rf "$tmp""#, Block),
            (
                r#"tmp=$(mktemp -d); ln -s $PWD "$tmp/l"; rm -rf "$tmp""#,
                Block,
            ),
            (
                r#"t=$(mktemp); echo x > "$t"; echo y > note.md; rm -f "$t""#,
                Block,
            ),
            (r#"t=$(mktemp); tee "$t" < note.md; rm -f "$t""#, Block),
            ("mktemp > note.md; rm /tmp/x", Block),
            ("mktemp -t > note.md; rm /tmp/x", Block),
            // A trap whose action hands a command a path or a redirect, or
            // runs a command the walk does not pass.
            (r#"tmp=$(mktemp -d); trap 'rm -rf build' EXIT"#, Block),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp"; rm note.md' EXIT"#,
                Block,
            ),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp" note.md' EXIT"#,
                Block,
            ),
            (
                r#"tmp=$(mktemp -d); trap 'rm -rf "$tmp" > note.md' EXIT"#,
                Block,
            ),
            (
                r#"tmp=$(mktemp -d); trap 'mv "$x" "$tmp"' EXIT; rm -rf "$tmp""#,
                Block,
            ),
            (r#"tmp=$(mktemp -d); trap 'git rm -rf "$tmp"' EXIT"#, Block),
            (
                r#"tmp=$(mktemp -d); trap "$cleanup" EXIT; rm -rf "$tmp""#,
                Block,
            ),
            (r#"tmp=$(mktemp -d); trap 'rm -rf "$1"' EXIT"#, Block),
            (r#"tmp=$(mktemp -d); trap 'rm -rf $' EXIT"#, Block),
        ];
        for &(command, expected) in cases {
            let result =
                check_destructive_in_vault(command, "/vault", "/vault", &FakeFs::with(&["/tmp"]));
            assert_eq!(result.outcome, expected, "cwd=/vault: {command}");
        }
        // From a vault subdirectory the same.
        for command in [
            r#"t=$(mktemp); echo x > "$t"; rm -f "$t""#,
            r#"t=$(mktemp); rm -f $t"#,
        ] {
            let result =
                check_destructive_in_vault(command, "/vault/notes", "/vault", &FakeFs::default());
            assert_eq!(result.outcome, Allow, "cwd=/vault/notes: {command}");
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
            r#"xargs -0 sh -c 'rm "$@"' _"#,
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
