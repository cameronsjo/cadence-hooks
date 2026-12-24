//! Block a `sops` decrypt whose plaintext would land in the transcript.
//!
//! **The incident (2026-09-04, `cameronsjo/homelab`).** A session ran
//! `sops -d secrets.sops.yaml | grep -n 'ruleset'` to find out whether a key
//! *name* existed. `grep` prints the whole matching line, so a live fine-grained
//! GitHub PAT covering seven repos was written into the transcript in full and
//! had to be rotated. A prose rule forbidding exactly that was in context at the
//! time and was violated anyway — which is the argument for a deterministic
//! guard rather than another sentence of documentation.
//!
//! **Allowlist, not denylist.** The obvious shape — refuse a set of "dangerous
//! consumers" (`grep`, `cat`, `head`, `awk`, `jq`, `xxd`, …) — enumerates
//! someone else's surface and is never finished; the remediation for each new
//! hole is "add another word", and nobody can say what a complete list would
//! contain. So the rule is inverted: **when a command decrypts, the decrypted
//! stdout must flow into a consumer this guard can vouch for, and everything
//! else is refused, including consumers nobody has heard of.**
//!
//! **Trigger:** a segment whose command word is `sops` and whose arguments put
//! plaintext on **stdout** — `sops -d`, `sops --decrypt`, `sops decrypt`.
//!
//! Deliberately NOT triggers, because none of them writes plaintext to stdout:
//! `sops edit`, a bare `sops <file>` (the interactive re-encrypting editor),
//! `sops set`/`unset`, `sops -e`/`--encrypt`, and a decrypt told to write
//! somewhere other than stdout (`-i`/`--in-place`, `-o`/`--output`). Blocking
//! those would be a false block on legitimate secret-editing work, which costs
//! more than a missed nudge.
//!
//! **Allowed consumers** ([`consumer_is_allowed`]): a key-*name* lister
//! ([`KEY_NAME_TOOLS`], matched on basename so any checkout's copy counts), and
//! `curl --config -` — the estate's established pattern where the credential
//! reaches curl on stdin and never touches argv or stdout
//! (`homelab/scripts/check-runner-status-pat.sh`,
//! `homelab/hosts/m1max/reprovision/gh-app-token.sh`).
//!
//! **Per-repo vouched scripts (opt-in, cameronsjo/cadence-hooks#983).** A repo
//! may check in [`REPO_CONSUMERS_FILE`] (`.cadence/sops-consumers`, at the
//! repo root): one repo-relative script path per line, `#` comments and blank
//! lines ignored. A consumer whose script operand (`bash <path>`, or `<path>`
//! run directly) is **exactly** one of those strings is allowed, like
//! `secret-keys.sh`. Entries are exact paths, never globs; an entry that is
//! absolute, contains `..`, or contains a glob character is ignored. The
//! operand is compared as typed (one leading `./` tolerated), so a different
//! spelling of the same file does not match. The repo is vouching for that
//! script's output contract (it must never print the secret); the guard does
//! not verify it. This is deliberately NOT composition: nothing widens beyond
//! the listed literals, and the trust model is the same as running the repo's
//! own scripts. No file means no change in behavior.
//!
//! **The list and every script it names are read from what is COMMITTED, never
//! from the working tree**, so the session cannot vouch for itself by writing
//! the file or editing a listed script. The list is the blob at
//! `HEAD:.cadence/sops-consumers` (bounded `git show`); if the working-tree
//! copy is absent or differs from that blob in any way, the whole list is
//! ignored and the block message says so. A listed script vouches only while it
//! is tracked and clean (`git ls-files` non-empty, `git status --porcelain`
//! empty for that path). Any git failure, timeout or ambiguity means no vouch.
//! A command containing `cd`/`pushd`/`popd` vouches for nothing, because the
//! guard does not track the directory the script operand resolves in.
//!
//! **Every other disposition of the plaintext is refused**, including a bare
//! decrypt (stdout *is* the transcript) and a redirect to a file.
//!
//! **Scope, by design (documented, not overlooked):**
//! - **Any** file operand triggers, not only a `*secrets*.y*ml` /`*.sops.y*ml`
//!   name. A file `sops` can decrypt holds secrets whatever it is called, a
//!   name-shape gate is another enumeration of someone else's surface, and a
//!   rename or a symlink would walk straight past it.
//! - A **script file** the command runs by a literal path (`bash F`, `./F`,
//!   `source F`) is read too (cadence-hooks#1639), by a narrower rule: it blocks
//!   only on a decrypt whose output certainly reaches the transcript
//!   ([`printed_segments`]). That is a bare decrypt, one piped to a command that
//!   prints its input ([`prints_its_input`]), or one a function or substitution
//!   hands to such a command. The typed form refuses every unknown consumer; a
//!   script passes there, because deploy scripts pipe secrets to `kubectl apply`
//!   or a file all day and print nothing.
//!   What the script later does with a stored value is not followed, nor is a
//!   branch that may not run or a script it runs. A file that cannot be read, or
//!   that the same command writes before running it, is not judged, and a script
//!   on its own repo's committed list passes.
//! - A decrypt piped to an allowed consumer *and* also carrying a redirect
//!   (`sops -d f > /tmp/x | <allowed>`) is allowed. stdout goes to the file and
//!   the consumer receives nothing, so the plaintext lands on disk unjudged.
//!   Accepted rather than fixed: modelling which fd a redirect names would have
//!   to keep `2>err` legal (the estate's own scripts capture sops' stderr), and
//!   no real command has this shape — a bare `sops -d f > /tmp/x` is refused by
//!   the no-allowed-consumer rule, so reaching this needs a deliberately
//!   appended pipe.
//! - `sops exec-env` / `exec-file` run a child with the secret in its
//!   environment. They put nothing on stdout themselves, so they are outside
//!   this guard; what the child prints is `prevent-secret-leaks`' subject.
//!
//! **Charter:** a security guard. Fails open on its own failure (ADR-0001) —
//! no command means allow — but never on a miss. Registered as
//! security-critical and `PROTECTED_GUARDS`, so `CADENCE_DISABLE` cannot
//! silently neuter it. The returnable escape is `CADENCE_ALLOW_SOPS_DECRYPT`
//! (truthy), which allows *and* records a bypass row, exactly as
//! `enforce-worktree` treats `CADENCE_ALLOW_MAIN`.

use cadence_hooks_core::gitstate::GitState;
use cadence_hooks_core::shell::{
    MAX_WRAPPER_DEPTH, UNRESOLVABLE_DIR, basename, brace_expansion_overflows, child_scripts,
    command_segments, command_segments_with_dirs, command_word, peel_command_runners,
    resolved_readings, shell_option_takes_value, skip_transparent_prefixes,
    split_segments_with_ops, split_segments_with_ops_joining_redirects, strip_comments,
    strip_group_wrappers, substitution_bodies, tokenize,
};
use cadence_hooks_core::worktree::is_truthy;
use cadence_hooks_core::{BypassKind, BypassProvenance, Check, CheckResult, HookInput};
use regex::Regex;
use std::sync::LazyLock;

/// The returnable escape: set truthy to let a decrypt through deliberately.
/// Named per-guard (not a blanket switch) so the bypass row says which control
/// was stepped outside of.
const ESCAPE_ENV: &str = "CADENCE_ALLOW_SOPS_DECRYPT";

/// Tools whose entire output is secret **key names**, never values — safe to
/// receive a decrypted stream. Matched on **basename**, so every checkout's and
/// worktree's copy counts without pinning an absolute path.
///
/// Byte-exact, deliberately: this is the one compare in the guard that grants
/// an allow, and ASCII-folding it could only widen that allow (the direction a
/// security guard never moves).
const KEY_NAME_TOOLS: &[&str] = &["secret-keys.sh"];

/// The opt-in per-repo list of vouched consumer scripts, relative to the repo root.
pub const REPO_CONSUMERS_FILE: &str = ".cadence/sops-consumers";

/// Upper bound on the list file; a larger one is treated as absent (fail open on
/// the *list*, so the guard keeps its default, stricter behavior).
const MAX_CONSUMERS_FILE_BYTES: u64 = 64 * 1024;

/// Parse the consumers list: exact repo-relative paths only. Pure.
fn parse_repo_consumers(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| {
            !l.starts_with('/')
                && !l.starts_with('-')
                && !l.split('/').any(|part| part == ".." || part.is_empty())
                && !l.contains(['*', '?', '[', ']', '{', '}', '\\', '~', '$', '`'])
                && !l.chars().any(char::is_whitespace)
        })
        .map(|l| l.strip_prefix("./").unwrap_or(l).to_string())
        .collect()
}

/// What the guard may vouch for in this repo, decided from committed state.
#[derive(Clone, Default)]
struct Vouch {
    /// Exact repo-relative script paths from the committed list.
    list: Vec<String>,
    /// Repo root the paths are relative to (git is run there).
    root: String,
    /// The working-tree copy of the list exists but was not honoured
    /// (uncommitted, modified, or deleted relative to HEAD).
    ignored_uncommitted_list: bool,
    /// The command changes directory, so operands cannot be resolved.
    cd_in_command: bool,
    /// The session cwd is the repo root, so a typed operand is repo-relative.
    at_root: bool,
}

impl Vouch {
    /// True when `operand` names a listed script that is tracked and clean.
    fn vouches(&self, operand: &str) -> bool {
        if self.cd_in_command || !self.at_root || self.list.is_empty() {
            return false;
        }
        let path = operand.strip_prefix("./").unwrap_or(operand);
        if !self.list.iter().any(|entry| entry == path) {
            return false;
        }
        script_is_committed_and_clean(&self.root, path)
    }

    /// True when the script at `path`, already resolved against the directory
    /// it runs in, is a listed script that is tracked and clean.
    fn vouches_for_file(&self, path: &std::path::Path) -> bool {
        if self.list.is_empty() {
            return false;
        }
        let (Ok(file), Ok(root)) = (
            path.canonicalize(),
            std::path::Path::new(&self.root).canonicalize(),
        ) else {
            return false;
        };
        let Some(relative) = file
            .strip_prefix(&root)
            .ok()
            .and_then(std::path::Path::to_str)
        else {
            return false;
        };
        let relative = relative.replace('\\', "/");
        self.list.contains(&relative) && script_is_committed_and_clean(&self.root, &relative)
    }
}

/// Tracked, and identical to HEAD in index and working tree. Anything else,
/// including a git failure or timeout, is "no".
fn script_is_committed_and_clean(root: &str, path: &str) -> bool {
    use cadence_hooks_core::shell::{GitOutput, git_output_detailed};
    let tracked = matches!(
        git_output_detailed(root, &["ls-files", "--error-unmatch", "--", path]),
        GitOutput::Ok(out) if !out.is_empty()
    );
    tracked
        && matches!(
            git_output_detailed(root, &["status", "--porcelain", "--", path]),
            GitOutput::Ok(out) if out.is_empty()
        )
}

/// True when any segment's command word is a directory change.
fn command_changes_directory(command: &str) -> bool {
    command_segments(command).iter().any(|segment| {
        tokenize(segment)
            .first()
            .is_some_and(|t| matches!(command_word(t).as_ref(), "cd" | "pushd" | "popd"))
    })
}

/// Build the [`Vouch`] for the repo enclosing `cwd`: the list from
/// `HEAD:.cadence/sops-consumers`, honoured only when the working-tree copy
/// equals it.
fn load_vouch(cwd: Option<&str>, command: &str) -> Vouch {
    use cadence_hooks_core::shell::{GitOutput, git_output_detailed};
    let Some(state) = cwd.and_then(|c| GitState::resolve(std::path::Path::new(c))) else {
        return Vouch::default();
    };
    let root = state.repo_root.to_string_lossy().into_owned();
    let path = state.repo_root.join(REPO_CONSUMERS_FILE);
    let worktree = match std::fs::metadata(&path) {
        Ok(m) if m.is_file() && m.len() <= MAX_CONSUMERS_FILE_BYTES => {
            std::fs::read_to_string(&path).ok()
        }
        _ => None,
    };
    let committed =
        match git_output_detailed(&root, &["show", &format!("HEAD:{REPO_CONSUMERS_FILE}")]) {
            GitOutput::Ok(text) => Some(text),
            _ => None,
        };
    let same = match (&worktree, &committed) {
        (Some(w), Some(c)) => w.trim() == c.trim(),
        _ => false,
    };
    if !same {
        return Vouch {
            root,
            ignored_uncommitted_list: worktree.is_some() || committed.is_some() || path.exists(),
            ..Vouch::default()
        };
    }
    Vouch {
        list: parse_repo_consumers(committed.as_deref().unwrap_or("")),
        root,
        ignored_uncommitted_list: false,
        cd_in_command: command_changes_directory(command),
        at_root: cwd
            .and_then(|c| std::fs::canonicalize(c).ok())
            .is_some_and(|c| c == state.repo_root),
    }
}

/// Shell command words that run their `-c`/script argument as the real command.
/// Used to see through `bash scripts/secret-keys.sh` to the script being run.
const SHELL_WRAPPERS: &[&str] = &["sh", "bash", "zsh", "dash"];

/// Blocks a `sops` decrypt whose plaintext is not consumed by an allowed tool.
pub struct SopsDecryptGuard;

/// The fix for a decrypt inside a script file, ahead of the general message's.
const SCRIPT_FIX: &str = "In a script: store the value (`x=$(sops -d …)`) and hand it to its \
     consumer without printing it. A script reviewed as never printing the secret can be listed in \
     the repo's committed `.cadence/sops-consumers`.\n   ";

fn block_message(found: &str, ignored_list: bool) -> String {
    let ignored = if ignored_list {
        "Note: uncommitted changes to .cadence/sops-consumers are ignored; only the committed list counts.\n   "
    } else {
        ""
    };
    format!(
        "🚫 guard-sops-decrypt: decrypted secret would reach the transcript\n   \
         Found: `{found}`\n   \
         {ignored}\
         Why the allowlist is exact: the only consumers vouched for are exact literals \
         (`secret-keys.sh`, `curl --config -`, and script paths a repo lists in \
         `.cadence/sops-consumers`); nothing composes, so `sed`/`grep`/a new script name \
         will not pass however it redacts. If your task needs a credentialed check the \
         allowlist cannot express, run it from the operator's own terminal instead of \
         working around this guard. A script file the command runs is read too, and blocks \
         when it prints the decrypt.\n   \
         What happens: `sops -d` writes the secret VALUES to stdout, and anything \
         that prints them — grep, cat, head, jq, a redirect — puts a live credential \
         into this session's transcript, where it must then be rotated.\n   \
         Fix: to check whether a KEY exists, list key names only \
         (`sops -d <file> | bash scripts/secret-keys.sh`); to USE a secret, hand it to \
         the consumer on stdin (`sops -d <file> | curl --config -`); to change a secret, \
         edit in place (`sops <file>`), which never decrypts to stdout.\n   \
         Escape: CADENCE_ALLOW_SOPS_DECRYPT=1 in a personal settings \"env\" block \
         (.claude/settings.local.json or ~/.claude/settings.json, never the shared \
         .claude/settings.json, which would turn the bypass on for everyone) allows it and \
         records a bypass row. The hook reads Claude Code's environment, not the command's, \
         so an inline `CADENCE_ALLOW_SOPS_DECRYPT=1 sops …` prefix does nothing; the \
         setting takes effect next session.\n   \
         {}",
        cadence_hooks_core::confirm::OPERATOR_HANDOFF
    )
}

/// The `found` text for the block message — the offending segment, trimmed to
/// something readable. The *command* is echoed, never any decrypted output
/// (there is none yet: this is PreToolUse).
fn render_found(segment: &str, consumer: Option<&str>) -> String {
    let head = segment.trim();
    match consumer {
        Some(next) => format!("{head} | {}", next.trim()),
        None => head.to_string(),
    }
}

/// Walk one script, returning the first decrypt whose plaintext is not handed
/// to an allowed consumer.
///
/// Mirrors the traversal the deleted delete guard's target collector once used
/// (cameronsjo/cadence-ecosystem#582; the code is in tag `v0.105.0`) rather than flattening with
/// `command_segments`: this guard's whole question is *what the next segment in
/// the pipeline is*, and a flat view splices a substitution body into the
/// parent's stream, inventing pipeline neighbours that do not exist. Child
/// scripts (`bash -c '…'` wrappers, `$(…)`/backtick bodies) recurse with their
/// own segment list, on the shared [`MAX_WRAPPER_DEPTH`] budget — so a decrypt
/// hidden inside a substitution or a wrapper is still seen, and a `&&`/`;`
/// chain is walked to its end rather than judged on its first command.
fn first_unsafe_decrypt(script: &str, depth: usize, vouched: &Vouch) -> Option<String> {
    // The script as written, then with its variables resolved and its literal
    // `echo`/`printf` substitutions evaluated: `C=x; ${C:-sops} -d f` and
    // `$(echo sops) -d f` run a decrypt the text never spells
    // (cadence-hooks#1134, #1142).
    std::iter::once(script.to_string())
        .chain(resolved_readings(script))
        .find_map(|reading| first_unsafe_decrypt_in(&reading, depth, vouched))
}

/// [`first_unsafe_decrypt`] over one reading of the script.
fn first_unsafe_decrypt_in(script: &str, depth: usize, vouched: &Vouch) -> Option<String> {
    let segments = split_segments_with_ops(script);

    for (index, (segment, op)) in segments.iter().enumerate() {
        let stripped = strip_group_wrappers(segment);
        let tokens = tokenize(stripped);
        // The shared runner peel, not the bare transparent-prefix skip: the
        // skip stops at a prefix's first flag, so `nice -n 5 sops -d …`,
        // `timeout 5 sops -d …`, `env -i sops -d …` and `sudo sops -d …` kept
        // the runner as the command word and were never examined
        // (cadence-hooks#1090).
        let argv = peel_command_runners(&tokens);

        if depth < MAX_WRAPPER_DEPTH {
            for child in child_scripts(argv, stripped) {
                if let Some(found) = first_unsafe_decrypt(&child, depth + 1, vouched) {
                    return Some(found);
                }
            }
        }

        if !decrypts_to_stdout(argv) && !hides_a_decrypt_behind_a_prefix(argv) {
            continue;
        }

        // The plaintext's destination. Only a pipe hands it to another command;
        // anything else (end of the chain, `&&`, `;`, a redirect) means stdout
        // is the transcript or a file, and neither is an allowed consumer.
        let consumer = match op {
            Some("|") => segments.get(index + 1).map(|(next, _)| next.as_str()),
            _ => None,
        };
        match consumer {
            Some(next) if consumer_is_allowed(next, vouched) => continue,
            other => return Some(render_found(stripped, other)),
        }
    }
    None
}

/// Most bytes of a script file this guard reads. A larger file is not read.
const MAX_SCRIPT_BYTES: u64 = 64 << 10;

/// Most script files one command has read.
const MAX_SCRIPTS: usize = 4;

/// Shells whose first operand is a script file they run.
const SCRIPT_SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh"];

/// The first script file `command` runs that certainly prints a decrypt,
/// described for the block message: the path as typed and the
/// line. Script text is never quoted, so a script cannot speak through the
/// message.
fn unsafe_script_run(command: &str, cwd: &str) -> Option<String> {
    let segments = command_segments_with_dirs(command, cwd);
    // `T=$(./get-token.sh)` and `./render.sh | kubectl apply -f -` keep a
    // script's output off the transcript, so only what this command prints
    // counts.
    let printed = printed_segments(command, &[], 0, true);
    let printed_scripts: std::collections::HashSet<String> = printed
        .iter()
        .filter_map(|segment| script_operand(&segment.outer))
        .collect();
    // For a function this command sources and then calls.
    let printed_calls: Vec<String> = printed
        .iter()
        .filter_map(|s| s.argv.first().cloned())
        .collect();
    let mut seen = std::collections::HashSet::new();
    segments
        .iter()
        .enumerate()
        .filter_map(|(index, (segment, dir))| {
            let operand = script_operand(segment)?;
            if !printed_scripts.contains(&operand) {
                return None;
            }
            // The file on disk is not what will run if this command rewrites
            // it first.
            let rewritten = segments[..index]
                .iter()
                .any(|(earlier, _)| may_rewrite(earlier, &operand));
            (!rewritten).then(|| (operand, dir.clone()))
        })
        .filter(|run| seen.insert(run.clone()))
        .take(MAX_SCRIPTS)
        .find_map(|(operand, dir)| {
            let path = script_path(&operand, &dir)?;
            let text = read_script(&path)?;
            if !text.contains("sops") {
                return None;
            }
            let found = printed_segments(&text, &printed_calls, 0, false)
                .into_iter()
                .find(|segment| certainly_decrypts_to_stdout(&segment.argv))?;
            // The list that counts is the one in the script's own repo, which
            // need not be the session's (a worktree, a `cd`).
            let own_repo = load_vouch(path.parent().and_then(std::path::Path::to_str), "");
            if own_repo.vouches_for_file(&path) {
                return None;
            }
            let line =
                line_of(&text, &found.text).map_or(String::new(), |n| format!(" at line {n}"));
            Some(format!("a sops decrypt in the script {operand}{line}"))
        })
}

/// Whether `segment` looks like it writes the script `operand`: a redirect, or
/// a command that replaces files, naming the same file name.
fn may_rewrite(segment: &str, operand: &str) -> bool {
    let name = basename(operand);
    let redirected = segment.split('>').skip(1).any(|target| {
        let word = target.split_whitespace().next().unwrap_or("");
        basename(word.trim_matches(['"', '\''])) == name
    });
    if redirected {
        return true;
    }
    let tokens = tokenize(strip_group_wrappers(segment));
    let argv = peel_command_runners(&tokens);
    let Some(first) = argv.first() else {
        return false;
    };
    let writes = match command_word(first).as_ref() {
        // Only the last operand is written, or a file of the same name in it.
        "cp" | "mv" | "install" | "ln" => {
            let into_directory = argv.last().is_some_and(|w| w == "." || w.ends_with('/'));
            return if into_directory {
                argv[1..].iter().any(|w| basename(w) == name)
            } else {
                argv.last().is_some_and(|w| basename(w) == name)
            };
        }
        "tee" | "curl" | "wget" => true,
        "sed" | "perl" => argv[1..]
            .iter()
            .any(|w| w.starts_with("-i") || w.starts_with("-pi")),
        "git" => argv[1..].iter().any(|w| w == "checkout" || w == "restore"),
        _ => false,
    };
    writes && argv[1..].iter().any(|w| basename(w) == name)
}

/// Words that can stand in front of a command without being one.
const SHELL_KEYWORDS: &[&str] = &["if", "elif", "while", "until", "then", "else", "do", "!"];

/// `tokens` from the command word on: past keywords, a case label (`show)`),
/// assignments and runners.
fn command_argv(tokens: &[String]) -> &[String] {
    // `case W in label) cmd`, all on one line.
    let tokens = match tokens.iter().position(|t| t == "in") {
        Some(at) if tokens[0] == "case" => &tokens[at + 1..],
        _ => tokens,
    };
    let start = tokens
        .iter()
        .position(|t| {
            let label = t.ends_with(')') && !t.contains('(');
            !label && !SHELL_KEYWORDS.contains(&t.as_str())
        })
        .unwrap_or(tokens.len());
    peel_command_runners(&tokens[start..])
}

/// The script file a segment runs, when it is spelled literally: `bash F` (and
/// the other [`SCRIPT_SHELLS`]), `source F`, `. F`, or a command word holding a
/// `/`. `None` for `-c` (its script is already in the command text), stdin, and
/// a path carrying an expansion.
///
// debt: git-safety's `script_operand`/`read_script` do nearly the same job and
// are private to their crate. Share one reader in core once a third guard
// reads script files.
fn script_operand(segment: &str) -> Option<String> {
    let tokens = tokenize(strip_group_wrappers(segment));
    let argv = command_argv(&tokens);
    let first = argv.first()?;
    let word = command_word(first);
    let operand = if SCRIPT_SHELLS.contains(&word.as_ref()) {
        let operand = shell_first_operand(&word, &argv[1..])?;
        // `-c` takes its script inline, and `-n` only checks the syntax.
        let runs_no_file = argv[1..].iter().take_while(|w| *w != operand).any(|w| {
            matches!(w.as_str(), "noexec" | "--help" | "--version")
                || (w.starts_with('-') && !w.starts_with("--") && w.contains(['c', 'n']))
        });
        if runs_no_file {
            return None;
        }
        operand
    } else if first == "source" || first == "." {
        argv.get(1)?
    } else if first.contains('/') {
        first
    } else {
        return None;
    };
    // `bash F>out`: the redirect is glued to the path.
    let operand = operand.split('>').next().unwrap_or(operand);
    let literal = !operand.is_empty()
        && !operand.contains(['$', '`', '*', '?', '[', '<'])
        && !operand.starts_with('~');
    literal.then(|| operand.to_string())
}

/// Where a script operand points when run from `dir`; `None` when that
/// directory is not known.
fn script_path(operand: &str, dir: &str) -> Option<std::path::PathBuf> {
    let path = std::path::Path::new(operand);
    if path.is_absolute() {
        return Some(path.to_path_buf());
    }
    (dir != UNRESOLVABLE_DIR && !dir.is_empty()).then(|| std::path::Path::new(dir).join(path))
}

/// The text of a script file. `None` when it is missing, not regular, too
/// large, not UTF-8, or opens with a shebang for something other than a shell.
fn read_script(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SCRIPT_BYTES {
        return None;
    }
    // Bounded by the read too: a file can grow after the size check.
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_SCRIPT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_SCRIPT_BYTES {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    let other_language = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("#!"))
        .is_some_and(|shebang| {
            !shebang
                .split_whitespace()
                .any(|word| SCRIPT_SHELLS.contains(&basename(word)))
        });
    (!other_language).then_some(text)
}

/// A function's header, up to the `{` or `(` that opens its body (group 3) or
/// the end of the line.
static FUNCTION_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:function\s+([\w:.-]+)\s*(?:\(\s*\))?|([\w:.-]+)\s*\(\s*\))\s*(\{(?:\s|$)|\(|$)",
    )
    .expect("valid regex")
});

/// A jq or yq program that is only a path (`.`, `.db.password`, `.a[0]`), so
/// its output is the value itself. Any other program may print key names only.
static VALUE_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\.[\w.\[\]"-]*$"#).expect("valid regex"));

/// Commands that copy their input to stdout.
const COPIERS: &[&str] = &[
    "bat", "cat", "head", "less", "more", "nl", "sort", "tac", "tail", "tee", "uniq",
];

/// Whether this command certainly prints what it reads. An unknown command, or
/// one that prints a count, a match or a computed value, is a no: the script
/// reader refuses only output it can follow to the transcript, so this is the
/// reverse of [`consumer_is_allowed`].
fn prints_its_input(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let options = || argv[1..].iter().filter(|w| w.starts_with('-'));
    match command_word(first).as_ref() {
        "sort" if options().any(|w| w.starts_with("-o") || w.starts_with("--output")) => false,
        "grep" | "egrep" | "fgrep" | "rg" => !options().any(|w| match w.strip_prefix("--") {
            Some(long) => [
                "count",
                "files",
                "only-matching",
                "quiet",
                "replace",
                "silent",
            ]
            .iter()
            .any(|quiet| long.starts_with(quiet)),
            // `-r` replaces the match in `rg`, and makes `grep` read files.
            None => w.contains(['c', 'l', 'L', 'o', 'q', 'r']),
        }),
        "jq" | "yq" => argv[1..].iter().any(|w| VALUE_PATH.is_match(w)),
        word => COPIERS.contains(&word),
    }
}

/// One command of a script. A substitution stays whole inside its segment.
struct Segment {
    /// As written.
    text: String,
    /// `text` without the bodies of its unquoted substitutions and arrays, so
    /// `x=$(sudo sops -d f)` does not read as a `sops` command.
    outer: String,
    /// `text` with quoted and substituted characters blanked.
    bare: String,
    op: Option<&'static str>,
    argv: Vec<String>,
    /// Its stdout goes to a file or another descriptor.
    redirected: bool,
}

/// An open quote or bracket while [`segments_of`] reads: its closer, whether a
/// backslash escapes in it, and its open `case`s, whose labels end in a `)`
/// that closes nothing.
struct Open {
    closer: char,
    escapes: bool,
    cases: usize,
}

/// `script`'s commands. The shared splitter cuts inside an unquoted `$( … )`;
/// those pieces are joined again here.
fn segments_of(script: &str) -> Vec<Segment> {
    let mut segments = Vec::new();
    let mut open: Vec<Open> = Vec::new();
    let (mut text, mut outer, mut bare) = (String::new(), String::new(), String::new());
    for (piece, op) in split_segments_with_ops_joining_redirects(&strip_comments(script)) {
        // The joining operator is read with the piece: it ends a word.
        let own = piece.len();
        let piece = piece + op.unwrap_or("");
        let mut previous = '\n';
        let mut word = String::new();
        let mut chars = piece.char_indices();
        while let Some((index, c)) = chars.next() {
            if index >= own && open.is_empty() {
                break;
            }
            let quoted =
                |open: &[Open]| matches!(open.last(), Some(o) if matches!(o.closer, '"' | '\''));
            let kept = open.first().is_none_or(|o| matches!(o.closer, '"' | '\''));
            let was_open = !open.is_empty();
            let mut taken = String::from(c);
            if c == '\\' && open.last().is_none_or(|o| o.escapes) {
                taken.extend(chars.next().map(|(_, next)| next));
                bare.push_str("xx");
            } else {
                if c.is_ascii_alphanumeric() {
                    word.push(c);
                } else {
                    if let Some(o) = open.last_mut() {
                        match word.as_str() {
                            "case" => o.cases += 1,
                            "esac" => o.cases = o.cases.saturating_sub(1),
                            _ => {}
                        }
                    }
                    word.clear();
                }
                let push = |open: &mut Vec<Open>, closer, escapes| {
                    open.push(Open {
                        closer,
                        escapes,
                        cases: 0,
                    });
                };
                match (open.last(), c) {
                    (Some(o), _) if c == o.closer => {
                        if c != ')' || o.cases == 0 {
                            open.pop();
                        }
                    }
                    (Some(o), _) if o.closer == '\'' => {}
                    (_, '`') => push(&mut open, '`', true),
                    (_, '{') if previous == '$' => push(&mut open, '}', true),
                    (_, '(') if previous == '$' => push(&mut open, ')', true),
                    _ if quoted(&open) => {}
                    (Some(o), '(') if o.closer != '}' => push(&mut open, ')', true),
                    // `<(…)`, `a=(…)` and extended globs. Any other `(` groups
                    // commands, which `groups` reads.
                    (None, '(') if matches!(previous, '<' | '>' | '=' | '@' | '?' | '*' | '+') => {
                        push(&mut open, ')', true);
                    }
                    (_, '"') => push(&mut open, '"', true),
                    (_, '\'') => push(&mut open, '\'', previous == '$'),
                    _ => {}
                }
                bare.push(if was_open || !open.is_empty() { 'x' } else { c });
            }
            if kept || open.is_empty() {
                outer.push_str(&taken);
            }
            text.push_str(&taken);
            previous = c;
        }
        // A quote still open where the splitter saw it closed: the two
        // disagree, so nothing is claimed about this command.
        let unread = open.last().is_some_and(|o| matches!(o.closer, '"' | '\''));
        if open.is_empty() || unread {
            if unread {
                outer.clear();
                bare.clear();
                open.clear();
            }
            segments.push(Segment {
                argv: command_argv(&tokenize(strip_group_wrappers(&outer))).to_vec(),
                redirected: redirects_stdout(&bare),
                text: std::mem::take(&mut text),
                outer: std::mem::take(&mut outer),
                bare: std::mem::take(&mut bare),
                op,
            });
        }
    }
    segments
}

/// Whether the command whose [`Segment::bare`] text this is sends its stdout
/// away. `2>err`, `2>&1` and `>&2` do not.
fn redirects_stdout(bare: &str) -> bool {
    bare.match_indices('>').any(|(at, _)| {
        let before = &bare[..at];
        if before.ends_with('>') {
            return false;
        }
        let word = before.trim_end_matches(|c: char| c.is_ascii_digit());
        // The `2` of `s2>f` belongs to the file name.
        let descriptor = &before[word.len()..];
        let alone = word.is_empty() || word.ends_with(|c: char| c.is_whitespace());
        if alone && !matches!(descriptor, "" | "1") {
            return false;
        }
        let target = bare[at..].trim_start_matches(['>', '|']).trim_start();
        !["&1", "&2", "/dev/stdout", "/dev/stderr"]
            .iter()
            .any(|shown| target.starts_with(shown))
    })
}

/// A function body or compound command that spans segments.
struct Group {
    parent: Option<usize>,
    /// The word that ends it: `}`, `)`, `fi`, `done` or `esac`.
    end: &'static str,
    /// Open parentheses, for a `( … )` group.
    parens: isize,
    /// The function whose body this is.
    function: Option<String>,
    /// The segment that ends it, whose redirect or pipe takes its output.
    closer: Option<usize>,
    /// It holds commands that may not run: a `case` arm, or past a `then`.
    maybe: bool,
}

/// The groups of a script, and for each segment the innermost group holding it
/// and whether it may not run. In a `typed` command, `cd x && bash f.sh` is taken
/// to run; in a script file, nothing after `&&` is.
fn groups(segments: &[Segment], typed: bool) -> (Vec<Group>, Vec<(Option<usize>, bool)>) {
    let mut all: Vec<Group> = Vec::new();
    let mut places: Vec<(Option<usize>, bool)> = Vec::with_capacity(segments.len());
    let mut current: Option<usize> = None;
    // A function header whose body opens on a later line.
    let mut header: Option<String> = None;
    let mut guarded = false;
    for (index, segment) in segments.iter().enumerate() {
        // `command -v x && sops -d f` and `run || sops -d f` may not run, nor
        // may the later stages of a pipe that starts there.
        let before = index.checked_sub(1).map(|at| &segments[at]);
        guarded = before.is_some_and(|before| match before.op {
            Some("||") => true,
            Some("&&") => {
                let word = before.argv.first().map_or("", String::as_str);
                !typed || guarded || matches!(word, "[" | "[[" | "test")
            }
            Some("|") => guarded,
            _ => false,
        });
        let open = |all: &mut Vec<Group>, parent: Option<usize>, end, function: Option<String>| {
            let inherited = function.is_none() && parent.is_some_and(|p| all[p].maybe);
            all.push(Group {
                parent,
                end,
                parens: 0,
                closer: None,
                maybe: end == "esac" || (function.is_none() && guarded) || inherited,
                function,
            });
            Some(all.len() - 1)
        };
        let mut balance = paren_balance(&segment.bare);
        let mut rest = segment.bare.trim();
        // Of the parentheses from `rest` on, those this segment leaves open.
        let mut unclosed = balance;
        loop {
            rest = rest.trim_start();
            if let Some(found) = FUNCTION_HEADER.captures(rest) {
                let name = found.get(1).or_else(|| found.get(2));
                header = name.map(|n| n.as_str().to_string());
                rest = &rest[found.get(3).map_or(rest.len(), |body| body.start())..];
                continue;
            }
            if rest.starts_with("((") {
                break;
            }
            if let Some(after) = rest.strip_prefix('(') {
                let function = header.take();
                if function.is_some() || unclosed > 0 {
                    current = open(&mut all, current, ")", function);
                }
                unclosed -= 1;
                rest = after;
                continue;
            }
            let word = rest.split_whitespace().next().unwrap_or("");
            if word.is_empty() {
                break;
            }
            let function = header.take();
            let after = &rest[word.len()..];
            let ends = current.map(|at| all[at].end);
            match word {
                "{" => current = open(&mut all, current, "}", function),
                "if" => current = open(&mut all, current, "fi", None),
                "while" | "until" => current = open(&mut all, current, "done", None),
                "for" | "select" => {
                    current = open(&mut all, current, "done", None);
                    break;
                }
                "case" => {
                    current = open(&mut all, current, "esac", None);
                    rest = after.split_once(" in").map_or("", |(_, arms)| arms);
                    continue;
                }
                "then" => {
                    if let Some(at) = current.filter(|_| ends == Some("fi")) {
                        all[at].maybe = true;
                    }
                }
                "else" | "elif" | "do" | "!" => {}
                _ if ends == Some("esac") && word.ends_with(')') && !word.contains('(') => {}
                _ => {
                    if let Some(at) = current
                        && word.trim_end_matches(')') == all[at].end
                    {
                        all[at].closer = Some(index);
                        current = all[at].parent;
                    }
                    break;
                }
            }
            rest = after;
        }
        let mut place = current;
        while let Some(at) = current.filter(|&at| all[at].end == ")") {
            all[at].parens += balance;
            if all[at].parens > 0 {
                break;
            }
            // Its last command: any redirect or pipe here is the group's too.
            all[at].closer = Some(index);
            balance = all[at].parens;
            current = all[at].parent;
            if all[at].function.is_none() {
                place = current;
            }
            if balance == 0 {
                break;
            }
        }
        places.push((place, guarded || place.is_some_and(|at| all[at].maybe)));
    }
    (all, places)
}

/// Unclosed `(` in a [`Segment::bare`] text.
fn paren_balance(bare: &str) -> isize {
    bare.chars()
        .map(|c| match c {
            '(' => 1,
            ')' => -1,
            _ => 0,
        })
        .sum()
}

/// Most passes [`printed_segments`] makes over one script. Each follows calls
/// to a function defined later; a longer chain is not followed.
const MAX_CALL_PASSES: usize = 32;

/// The commands of `script` whose stdout certainly reaches the transcript when
/// the script's own does: not redirected or piped to a command that may not
/// print it, not in a branch that may not run, and in a function only when a
/// call to it prints. A substitution is followed only through a command that
/// prints it (`echo "$(…)"`, `cat <(…)`), so a stored `x=$(…)` is not here.
/// Everything the reading is unsure of is left out (ADR-0046 rule 3).
/// `called` names functions the script's caller runs and prints. `typed` marks
/// the Bash command itself, for [`groups`].
fn printed_segments(script: &str, called: &[String], depth: usize, typed: bool) -> Vec<Segment> {
    let mut segments = segments_of(script);
    // `exec > log` moves everything after it, also in `(exec > log; …)`.
    if segments.iter().any(|s| {
        s.redirected
            && s.bare
                .split_whitespace()
                .any(|w| w.trim_start_matches('(') == "exec")
    }) {
        return Vec::new();
    }
    let (groups, places) = groups(&segments, typed);
    let mut called: std::collections::HashSet<String> = called.iter().cloned().collect();
    let mut prints = vec![false; segments.len()];
    let mut inner: Vec<Segment> = Vec::new();
    // Each pass can find calls that print, and so functions whose bodies do.
    for _ in 0..MAX_CALL_PASSES {
        let before = called.len();
        for index in (0..segments.len()).rev() {
            let segment = &segments[index];
            let (place, maybe) = places[index];
            if prints[index] || segment.redirected || maybe {
                continue;
            }
            // Every index read here is later than this one, so already known.
            let reaches = if segment.op == Some("|") {
                segments
                    .get(index + 1)
                    .is_some_and(|next| prints_its_input(&next.argv) && prints[index + 1])
            } else {
                place.is_none_or(|at| match &groups[at].function {
                    // `f() { …; } > out` sends every call's output to `out`.
                    Some(name) => {
                        called.contains(name)
                            && groups[at]
                                .closer
                                .is_some_and(|closer| !segments[closer].redirected)
                    }
                    None => groups[at].closer.is_some_and(|closer| prints[closer]),
                })
            };
            if !reaches {
                continue;
            }
            prints[index] = true;
            called.extend(segment.argv.first().cloned());
            if depth < MAX_WRAPPER_DEPTH {
                for child in printed_children(&segments[index..]) {
                    for found in printed_segments(&child, &[], depth + 1, typed) {
                        called.extend(found.argv.first().cloned());
                        inner.push(found);
                    }
                }
            }
        }
        if called.len() == before {
            break;
        }
    }
    let mut kept = prints.into_iter();
    segments.retain(|_| kept.next().unwrap_or(false));
    segments.extend(inner);
    segments
}

/// The scripts inside the first of `segments` whose output it prints: a
/// `bash -c` script, a substitution `echo` or `printf` is given, or one fed to
/// a command that prints its input.
fn printed_children(segments: &[Segment]) -> Vec<String> {
    let Some(segment) = segments.first() else {
        return Vec::new();
    };
    let (argv, text) = (&segment.argv, segment.text.as_str());
    // With no segment text, only the wrapped scripts come back.
    let mut children = child_scripts(argv, "");
    match argv.first().map_or("", String::as_str) {
        "echo" => children.extend(substitution_bodies(text)),
        "printf" if !argv.get(1).is_some_and(|w| w.starts_with("-v")) => {
            children.extend(substitution_bodies(text));
        }
        _ if prints_its_input(argv) => {
            if let Some(at) = ["<(", "<<<"].iter().filter_map(|op| text.find(op)).min() {
                children.extend(substitution_bodies(&text[at..]));
            }
            if segment.bare.contains("<<") {
                // The splitter leaves a heredoc body's substitutions as
                // commands of their own after the line that opens it.
                let line = segments.iter().position(|s| s.op == Some("\n"));
                children.extend(
                    segments[line.map_or(segments.len(), |end| end + 1)..]
                        .iter()
                        .take_while(|s| s.outer == "$()" || s.outer == "``")
                        .flat_map(|s| substitution_bodies(&s.text)),
                );
            }
        }
        _ => {}
    }
    children
}

/// The 1-based line of `script` holding the segment `found` starts with, when
/// exactly one line outside comments does.
fn line_of(script: &str, found: &str) -> Option<usize> {
    let segment = found.split(" | ").next()?.lines().next()?.trim();
    let mut lines = script
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim_start().starts_with('#') && line.contains(segment));
    let (index, _) = lines.next()?;
    lines.next().is_none().then_some(index + 1)
}

/// This invocation writes decrypted plaintext to **stdout**.
///
/// Three facts, all read from the already-prefix-stripped `argv`:
/// 1. the command word is `sops` (basename-matched, so `/opt/bin/sops` counts);
/// 2. it is in decrypt mode — `-d`, `--decrypt`, or the `decrypt` subcommand;
/// 3. it was NOT told to write somewhere else (`-i`/`--in-place`,
///    `-o`/`--output`), which is what keeps the guard's subject "plaintext in
///    the transcript" rather than "plaintext anywhere".
///
/// Everything sops does that is not a decrypt — `edit`, a bare `sops <file>`,
/// `set`, `unset`, `-e`/`--encrypt`, `rotate`, `updatekeys` — fails fact 2 and
/// is silently allowed.
fn decrypts_to_stdout(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    if command_word(first).as_ref() != "sops" {
        return false;
    }
    let rest = &argv[1..];

    if rest.iter().any(|token| writes_elsewhere(token)) {
        return false;
    }

    rest.iter().any(|token| token == "-d" || token == "--decrypt")
        // The subcommand form: `sops decrypt <file>`. Read as the first
        // non-flag word so a file literally named `decrypt` further along the
        // line cannot be mistaken for it.
        || rest
            .iter()
            .find(|token| !token.starts_with('-'))
            .is_some_and(|word| word == "decrypt")
}

/// [`decrypts_to_stdout`], unless a `"$@"` or an array among the arguments
/// could hold `--output`.
fn certainly_decrypts_to_stdout(argv: &[String]) -> bool {
    decrypts_to_stdout(argv)
        && !argv
            .iter()
            .any(|w| w.contains("[@]") || w.contains("[*]") || w == "$@" || w == "$*")
}

/// A decrypt sits somewhere AFTER the command word — behind a prefix or runner
/// whose own flag grammar the peel does not model.
///
/// **The peel models a short list, and every word it cannot get past was a
/// silent allow.** `time -p sops -d …`, `command -p sops -d …`,
/// `exec -a x sops -d …`, a runner carrying a flag its grammar does not list
/// (`sudo -C 5 sops -d …`), and every runner nobody listed at all (`ionice`,
/// `chrt`, `taskset`, `doas`, `ssh host …`) leave that word as `argv[0]`, so
/// the command-word test above never saw `sops`. Enumerating each prefix's
/// grammar is the denylist this guard's charter refuses, so this reads the
/// other way round: a `sops` word at ANY later position, with decrypt-to-stdout
/// arguments after it, is treated as a decrypt (cadence-hooks#1090) — the same
/// refuse-rather-than-drop shape as `push.rs`'s `hides_a_push_behind_a_prefix`,
/// widened from "a known prefix" to "any word in front", because here the
/// allow side is an explicit two-member consumer list rather than a verb gate.
///
/// The decrypt is then judged by the ordinary consumer rule, so a decrypt
/// behind a prefix still piped to `curl --config -` stays allowed.
///
/// **Deliberate over-refusal:** a segment that merely MENTIONS the words
/// (`echo sops -d x | grep y`, `grep sops -d notes`) is read as a decrypt.
/// Telling a mention from a run needs the prefix's flag grammar — exactly what
/// this fallback exists not to parse — and a false block on a contrived line is
/// the safe side of that trade.
fn hides_a_decrypt_behind_a_prefix(argv: &[String]) -> bool {
    (1..argv.len()).any(|index| decrypts_to_stdout(&argv[index..]))
}

/// This token tells sops to write its output somewhere other than stdout.
/// Both separate (`-o out.yaml`) and `=`-joined (`--output=out.yaml`) spellings
/// count; the value itself is never inspected, since its presence is the whole
/// signal.
fn writes_elsewhere(token: &str) -> bool {
    matches!(token, "-i" | "--in-place" | "-o" | "--output") || token.starts_with("--output=")
}

/// `segment` is a consumer this guard can vouch for with a decrypted stream on
/// its stdin.
///
/// Exactly two built-in members (plus the repo's own vouched scripts), and an unrecognized consumer is refused — that is the
/// allowlist property, and it is what makes a tool nobody anticipated
/// (`xxd`, `bat`, a future pager) refuse by default rather than by enumeration.
fn consumer_is_allowed(segment: &str, vouched: &Vouch) -> bool {
    let stripped = strip_group_wrappers(segment);
    let tokens = tokenize(stripped);
    let argv = skip_transparent_prefixes(&tokens);
    let Some(first) = argv.first() else {
        return false;
    };
    let word = command_word(first);

    if word.as_ref() == "curl" {
        return curl_reads_config_from_stdin(argv);
    }

    // `bash scripts/secret-keys.sh` runs the script named by its first operand;
    // anything else runs itself.
    let target = if SHELL_WRAPPERS.contains(&word.as_ref()) {
        shell_first_operand(&word, &argv[1..])
    } else {
        Some(first)
    };
    target.is_some_and(|path| KEY_NAME_TOOLS.contains(&basename(path)) || vouched.vouches(path))
}

/// The first word of a shell's `words` that is not an option or an option's
/// value. `pipefail` in `bash -euo pipefail scripts/secret-keys.sh` is the
/// value of `-o` ([`shell_option_takes_value`]), and `+e` is an option, so
/// neither is the script the shell runs. `None` under `-s`: stdin is then the
/// script, so the shell runs the decrypted text as commands.
fn shell_first_operand<'a>(shell: &str, words: &'a [String]) -> Option<&'a String> {
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if !word.starts_with(['-', '+']) {
            return Some(word);
        }
        // Under `-s` (`-s`, `-es`, `-so pipefail`) stdin is the script, so no
        // file is the consumer. A cluster that also holds `c` blocks too, the
        // safe side. A long option such as `--posix` is not a cluster.
        if word.starts_with('-') && !word.starts_with("--") && word.contains('s') {
            return None;
        }
        if shell_option_takes_value(shell, word) {
            words.next();
        }
    }
    None
}

/// This `curl` reads its configuration — and therefore the secret — from
/// **stdin**: `--config -` / `-K -`, in separate or joined spelling. A `curl`
/// pointed at any other config source is not the estate's stdin pattern and is
/// refused like any other unvouched consumer.
fn curl_reads_config_from_stdin(argv: &[String]) -> bool {
    argv.iter()
        .any(|token| token == "--config=-" || token == "-K-")
        || argv
            .windows(2)
            .any(|pair| matches!(pair[0].as_str(), "--config" | "-K") && pair[1] == "-")
}

/// The escape's bypass provenance — an env switch carries no reason, expiry, or
/// arming session, exactly like `enforce_worktree::env_switch`.
fn env_switch(var: &str) -> BypassProvenance {
    BypassProvenance {
        kind: BypassKind::EnvSwitch,
        mechanism: var.to_string(),
        reason: None,
        expires_at: None,
        armed_by_session: None,
    }
}

impl Check for SopsDecryptGuard {
    fn name(&self) -> &str {
        "guard-sops-decrypt"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        self.run_with_escape(input, std::env::var(ESCAPE_ENV).ok().as_deref())
    }
}

impl SopsDecryptGuard {
    /// [`Check::run`] with the escape's value passed in rather than read from
    /// process env, so tests need no env mutation (cadence-hooks#486).
    fn run_with_escape(&self, input: &HookInput, escape: Option<&str>) -> CheckResult {
        // No command to read — the guard cannot tell, so it allows (ADR-0001).
        let Some(command) = input.command() else {
            return CheckResult::allow();
        };

        // A brace word past the tokenizer's expansion bounds reaches the walk
        // unexpanded, so a decrypt it builds (`{sops,-d,…}`) is invisible:
        // refuse rather than judge a command this guard cannot see
        // (cadence-hooks#1096). No real command comes near the bounds.
        let vouched = load_vouch(input.cwd.as_deref(), command);
        let found = first_unsafe_decrypt(command, 0, &vouched).or_else(|| {
            (command.contains('{') && brace_expansion_overflows(command)).then(|| {
                "a brace expansion too large to model, which can hide a decrypt".to_string()
            })
        });
        let in_script = found.is_none();
        let found =
            found.or_else(|| unsafe_script_run(command, input.cwd.as_deref().unwrap_or("")));
        let Some(found) = found else {
            return CheckResult::allow();
        };

        // The escape is evaluated only once the guard WOULD have blocked, so an
        // operator who leaves it set does not generate a bypass row for every
        // unrelated command they run.
        if is_truthy(escape) {
            return CheckResult::allow_bypassed(env_switch(ESCAPE_ENV));
        }

        let mut message = block_message(&found, vouched.ignored_uncommitted_list);
        if in_script {
            message = message.replacen("Fix: ", &format!("{SCRIPT_FIX}Fix: "), 1);
        }
        CheckResult::block(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_tells_a_phone_operator_what_to_do() {
        // cameronsjo/cadence-hooks#1658 part 3: the escape needs a settings
        // edit, so the block names the step that works without a keyboard.
        let msg = block_message("sops -d x | cat", false);
        assert!(
            msg.ends_with(cadence_hooks_core::confirm::OPERATOR_HANDOFF),
            "{msg}"
        );
    }

    #[test]
    fn escape_hint_says_where_the_override_is_read() {
        // #975: the override is read from the hook's environment, so the
        // message must not imply an inline `VAR=1 cmd` prefix works.
        let msg = block_message("sops -d x | cat", false);
        // Personal scopes only: a shared .claude/settings.json would commit the
        // bypass for every teammate (review on #1017).
        assert!(msg.contains(".claude/settings.local.json"), "{msg}");
        assert!(msg.contains("~/.claude/settings.json"), "{msg}");
        assert!(msg.contains("never the shared"), "{msg}");
        assert!(msg.contains("next session"), "{msg}");
        assert!(msg.contains("inline"), "{msg}");
    }
    use cadence_hooks_core::Outcome;
    use cadence_hooks_core::test_builders::make_bash;

    /// Run `f`. The escape is passed to the guard explicitly as UNSET by
    /// [`run_unescaped`] rather than read from process env, so a Claude
    /// session's ambient switch cannot turn a block-expecting assertion into a
    /// confident false pass (cadence-hooks#486).
    fn without_escape(f: impl FnOnce()) {
        f();
    }

    fn run_unescaped(input: &HookInput) -> CheckResult {
        SopsDecryptGuard.run_with_escape(input, None)
    }

    fn outcome(command: &str) -> Outcome {
        run_unescaped(&make_bash(command)).outcome
    }

    // --- positive controls: the guard is not a blanket refusal ---

    #[test]
    fn a_decrypt_behind_a_path_spelled_or_terminated_prefix_blocks() {
        // cadence-hooks#888: the shared transparent-prefix test did not basename
        // and read `--` as the prefix's own flag, so each prefix stayed the
        // command word and the `sops` behind it was never examined. Every row
        // runs sops under bash; every one was Allow at the parent commit.
        without_escape(|| {
            for command in [
                "nohup -- sops -d secrets.yaml",
                "nohup -- sops -d secrets.yaml | grep x",
                "/usr/bin/nohup -- sops -d secrets.yaml | grep x",
                "/usr/bin/nohup sops -d secrets.yaml",
                "/usr/bin/env sops -d secrets.yaml",
                "command -- sops -d secrets.yaml",
                "exec -- sops -d secrets.yaml",
                "eval 'sops -d secrets.yaml' | grep x",
                "trap 'sops -d secrets.yaml | grep x' EXIT",
                // cadence-hooks#1089 review: an `eval` chain past the wrapper
                // depth, and backslash-escaped operators inside `eval`.
                "eval eval eval eval sops -d secrets.yaml",
                "eval echo a\\; sops -d x",
                "eval echo a \\&\\& sops -d x",
            ] {
                assert_eq!(outcome(command), Outcome::Block, "{command:?}");
            }
            // Control: the stdin-consumer shape stays allowed behind a prefix.
            assert_eq!(
                outcome("/usr/bin/nohup -- sops -d s.yaml | curl --config -"),
                Outcome::Allow
            );
        });
    }

    #[test]
    fn unrelated_command_allowed() {
        without_escape(|| assert_eq!(outcome("ls -la"), Outcome::Allow));
    }

    #[test]
    fn ordinary_pipeline_allowed() {
        // The exact consumer from the incident, with no decrypt in front of it.
        without_escape(|| assert_eq!(outcome("cat README.md | grep -n 'ruleset'"), Outcome::Allow));
    }

    /// A `-d` flag on some other command is not a decrypt. Without this, a
    /// guard that ignored the `sops` command word entirely would still pass
    /// every block test — the mutation that proved this test's absence.
    #[test]
    fn unrelated_command_carrying_dash_d_allowed() {
        without_escape(|| {
            assert_eq!(outcome("docker run -d --name web nginx"), Outcome::Allow);
            assert_eq!(outcome("git diff --decrypt-nothing | cat"), Outcome::Allow);
        });
    }

    #[test]
    fn no_command_allowed() {
        without_escape(|| {
            let input = HookInput {
                tool_name: Some("Bash".into()),
                tool_input: None,
                cwd: None,
                ..Default::default()
            };
            assert_eq!(run_unescaped(&input).outcome, Outcome::Allow);
        });
    }

    #[test]
    fn empty_command_allowed() {
        without_escape(|| assert_eq!(outcome(""), Outcome::Allow));
    }

    // --- the incident ---

    #[test]
    fn decrypt_piped_to_grep_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome("sops -d secrets.sops.yaml | grep -n 'ruleset'"),
                Outcome::Block
            )
        });
    }

    // --- every other disposition of the plaintext ---

    #[test]
    fn bare_decrypt_blocked() {
        // stdout IS the transcript.
        without_escape(|| assert_eq!(outcome("sops -d secrets.sops.yaml"), Outcome::Block));
    }

    #[test]
    fn decrypt_piped_to_head_blocked() {
        without_escape(|| assert_eq!(outcome("sops -d secrets.sops.yaml | head"), Outcome::Block));
    }

    #[test]
    fn decrypt_piped_to_cat_blocked() {
        without_escape(|| assert_eq!(outcome("sops -d secrets.sops.yaml | cat"), Outcome::Block));
    }

    #[test]
    fn decrypt_piped_to_jq_blocked() {
        without_escape(|| assert_eq!(outcome("sops -d secrets.sops.yaml | jq ."), Outcome::Block));
    }

    #[test]
    fn decrypt_redirected_to_file_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome("sops -d secrets.sops.yaml > /tmp/x"),
                Outcome::Block
            )
        });
    }

    /// The allowlist property: a consumer this guard has never heard of and did
    /// NOT special-case is refused. Without this the design would be a denylist
    /// wearing an allowlist's name.
    #[test]
    fn decrypt_piped_to_unenumerated_consumer_blocked() {
        without_escape(|| {
            for consumer in ["xxd", "bat --paging never", "gum pager", "wc -c"] {
                assert_eq!(
                    outcome(&format!("sops -d secrets.sops.yaml | {consumer}")),
                    Outcome::Block,
                    "unvouched consumer `{consumer}` must refuse"
                );
            }
        });
    }

    #[test]
    fn decrypt_of_long_flag_form_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome("sops --decrypt secrets.sops.yaml | grep token"),
                Outcome::Block
            )
        });
    }

    #[test]
    fn decrypt_subcommand_form_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome("sops decrypt secrets.sops.yaml | grep token"),
                Outcome::Block
            )
        });
    }

    #[test]
    fn decrypt_behind_env_assignment_blocked() {
        // The estate's real spelling: `SOPS_AGE_KEY_FILE=… sops -d …`.
        without_escape(|| {
            assert_eq!(
                outcome("SOPS_AGE_KEY_FILE=/k/age.txt sops -d secrets.sops.yaml | grep token"),
                Outcome::Block
            )
        });
    }

    #[test]
    fn decrypt_by_absolute_path_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome("/opt/homebrew/bin/sops -d secrets.sops.yaml | grep token"),
                Outcome::Block
            )
        });
    }

    /// A NON-secrets-shaped filename still blocks. Ruled deliberately: a file
    /// sops can decrypt holds secrets whatever it is named, and a `*secrets*`
    /// name gate would be walked past by a rename or a symlink.
    #[test]
    fn decrypt_of_unshaped_filename_blocked() {
        without_escape(|| assert_eq!(outcome("sops -d notes.yaml | grep api"), Outcome::Block));
    }

    // --- non-triggers: sops work that never puts plaintext on stdout ---

    #[test]
    fn bare_sops_file_is_the_editor_allowed() {
        without_escape(|| assert_eq!(outcome("sops secrets.sops.yaml"), Outcome::Allow));
    }

    #[test]
    fn sops_edit_allowed() {
        without_escape(|| assert_eq!(outcome("sops edit secrets.sops.yaml"), Outcome::Allow));
    }

    #[test]
    fn sops_set_allowed() {
        without_escape(|| {
            assert_eq!(
                outcome(r#"sops set secrets.sops.yaml '["github"]["pat"]' '"ghp_x"'"#),
                Outcome::Allow
            )
        });
    }

    #[test]
    fn sops_encrypt_allowed() {
        without_escape(|| {
            assert_eq!(
                outcome("sops -e plain.yaml > secrets.sops.yaml"),
                Outcome::Allow
            );
            assert_eq!(outcome("sops --encrypt plain.yaml"), Outcome::Allow);
        });
    }

    #[test]
    fn decrypt_written_to_a_file_by_sops_allowed() {
        // Out of scope by contract, not by oversight: nothing reaches stdout,
        // so nothing reaches the transcript.
        without_escape(|| {
            assert_eq!(
                outcome("sops -d --output /tmp/plain.yaml secrets.sops.yaml"),
                Outcome::Allow
            );
            assert_eq!(outcome("sops -d -i secrets.sops.yaml"), Outcome::Allow);
        });
    }

    // --- allowed consumers ---

    #[test]
    fn decrypt_piped_to_key_lister_allowed() {
        without_escape(|| {
            assert_eq!(
                outcome("sops -d secrets.sops.yaml | bash scripts/secret-keys.sh"),
                Outcome::Allow
            )
        });
    }

    #[test]
    fn decrypt_piped_to_key_lister_behind_shell_options_allowed() {
        // `pipefail` is the value of `-o` and `+e` is an option, so each row
        // runs `scripts/secret-keys.sh`. The first word without a `-` was read
        // as the script, so the first four rows blocked. The last two allowed
        // before too: the first word without a `-` there is the lister itself.
        without_escape(|| {
            for command in [
                "sops -d secrets.sops.yaml | bash -euo pipefail scripts/secret-keys.sh",
                "sops -d secrets.sops.yaml | bash -o pipefail scripts/secret-keys.sh",
                "sops -d secrets.sops.yaml | bash +e scripts/secret-keys.sh",
                "sops -d secrets.sops.yaml | zsh -euo pipefail scripts/secret-keys.sh",
                // zsh's `-O` is a plain flag, so zsh runs the file after it.
                "sops -d secrets.sops.yaml | zsh -O scripts/secret-keys.sh",
                // A long option holding an `s` is not `-s`: bash runs the file.
                "sops -d secrets.sops.yaml | bash --posix scripts/secret-keys.sh",
            ] {
                assert_eq!(outcome(command), Outcome::Allow, "{command:?}");
            }
            // Only the value is skipped: the script after it is still judged.
            for command in [
                "sops -d secrets.sops.yaml | bash -euo pipefail scripts/other.sh",
                "sops -d secrets.sops.yaml | bash -euo pipefail",
                // zsh runs `other.sh` and `extglob`, not the key lister.
                "sops -d secrets.sops.yaml | zsh -O scripts/other.sh scripts/secret-keys.sh",
                "sops -d secrets.sops.yaml | zsh -O extglob scripts/secret-keys.sh",
                // Under `-s` stdin is the script: bash runs the plaintext as
                // commands, and a line's first word reaches stderr when that
                // line fails as a command (only the first failing line's
                // under `-e`). `-x` traces the whole line.
                "sops -d secrets.sops.yaml | bash -s scripts/secret-keys.sh",
                "sops -d secrets.sops.yaml | bash -so pipefail scripts/secret-keys.sh",
                "sops -d secrets.sops.yaml | bash -euo pipefail -s scripts/secret-keys.sh",
                // `s` after another letter in the cluster.
                "sops -d secrets.sops.yaml | bash -es scripts/secret-keys.sh",
                "sops -d secrets.sops.yaml | bash -xs scripts/secret-keys.sh",
            ] {
                assert_eq!(outcome(command), Outcome::Block, "{command:?}");
            }
        });
    }

    #[test]
    fn decrypt_piped_to_key_lister_in_command_position_allowed() {
        without_escape(|| {
            assert_eq!(
                outcome("sops -d secrets.sops.yaml | ./scripts/secret-keys.sh"),
                Outcome::Allow
            )
        });
    }

    #[test]
    fn decrypt_piped_to_curl_config_stdin_allowed() {
        without_escape(|| {
            assert_eq!(
                outcome("sops -d secrets.sops.yaml | curl --config - https://api.github.com/user"),
                Outcome::Allow
            );
            assert_eq!(
                outcome(
                    "sops -d secrets.sops.yaml | command curl -K - https://api.github.com/user"
                ),
                Outcome::Allow
            );
        });
    }

    /// A `curl` that does NOT read its config from stdin is not the vouched
    /// pattern — the secret would go somewhere this guard cannot account for.
    #[test]
    fn decrypt_piped_to_plain_curl_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome("sops -d secrets.sops.yaml | curl -X POST -d @- https://example.com"),
                Outcome::Block
            )
        });
    }

    /// Only a **pipe** hands the plaintext to the next command. A `&&`/`;`
    /// sequence prints it to the transcript first and then runs an unrelated
    /// command, so an allowed tool standing there rescues nothing.
    #[test]
    fn allowed_tool_after_a_sequence_operator_still_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome("sops -d secrets.sops.yaml && bash scripts/secret-keys.sh"),
                Outcome::Block
            );
            assert_eq!(
                outcome("sops -d secrets.sops.yaml ; curl --config - https://example.com"),
                Outcome::Block
            );
        });
    }

    /// The allowed consumer only rescues the stage it actually consumes.
    #[test]
    fn key_lister_after_a_leaking_stage_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome("sops -d secrets.sops.yaml | grep token | bash scripts/secret-keys.sh"),
                Outcome::Block
            )
        });
    }

    // --- the parser must see the whole command ---

    #[test]
    fn decrypt_in_a_chain_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome("cd /tmp && sops -d secrets.sops.yaml | grep token"),
                Outcome::Block
            );
            assert_eq!(
                outcome("echo start; sops -d secrets.sops.yaml | cat"),
                Outcome::Block
            );
        });
    }

    #[test]
    fn decrypt_inside_a_substitution_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome(r#"echo "$(sops -d secrets.sops.yaml | grep token)""#),
                Outcome::Block
            )
        });
    }

    #[test]
    fn decrypt_captured_by_a_substitution_blocked() {
        // No pipe inside the substitution either — the capture is not a vouched
        // consumer, so it refuses like any other unaccounted destination.
        without_escape(|| {
            assert_eq!(
                outcome("TOKEN=$(sops -d secrets.sops.yaml)"),
                Outcome::Block
            )
        });
    }

    #[test]
    fn decrypt_inside_a_shell_wrapper_blocked() {
        without_escape(|| {
            assert_eq!(
                outcome("bash -c 'sops -d secrets.sops.yaml | grep token'"),
                Outcome::Block
            )
        });
    }

    #[test]
    fn quoted_prose_mentioning_a_decrypt_allowed() {
        // The command word is `echo`; the quoted run is one token.
        without_escape(|| {
            assert_eq!(
                outcome("echo 'never run sops -d secrets.sops.yaml | grep'"),
                Outcome::Allow
            )
        });
    }

    #[test]
    fn a_decrypt_behind_a_runner_or_flagged_prefix_blocks() {
        // cadence-hooks#1090: the guard skipped only unflagged transparent
        // prefixes, so every row kept its runner/prefix as the command word and
        // was Allow at the parent commit. Each one runs sops under bash.
        without_escape(|| {
            for command in [
                "nice -n 5 sops -d secrets.yaml | grep x",
                "timeout 5 sops -d secrets.yaml | grep x",
                "stdbuf -o0 sops -d secrets.yaml | grep x",
                "env -i sops -d secrets.yaml | grep x",
                "env -i FOO=1 sops -d secrets.yaml | grep x",
                "sudo sops -d secrets.yaml | grep x",
                "sudo -u me sops -d secrets.yaml | grep x",
                "setsid sops -d secrets.yaml | grep x",
                "setsid -w sops -d secrets.yaml | grep x",
                "time -p sops -d secrets.yaml | grep x",
                "/usr/bin/time -p sops -d secrets.yaml | grep x",
                "command -p sops -d secrets.yaml | grep x",
                "exec -a x sops -d secrets.yaml | grep x",
                "exec -a sops sops -d secrets.yaml | grep x",
                // A flag the runner grammar does not model, and a runner nobody
                // listed: both refuse rather than drop.
                "sudo -C 5 sops -d secrets.yaml | grep x",
                "ionice -c3 sops -d secrets.yaml | grep x",
                "nice -n 5 sops decrypt secrets.yaml",
                "time -p sops --decrypt secrets.yaml",
                // Past the runner, a `-o` that belongs to the RUNNER does not
                // read as sops writing elsewhere.
                "exec -a -o sops -d secrets.yaml",
            ] {
                assert_eq!(outcome(command), Outcome::Block, "{command:?}");
            }
        });
    }

    #[test]
    fn a_non_stdout_sops_behind_a_runner_stays_allowed() {
        // Controls for #1090: the peel and the fallback change which word is
        // judged, not what counts as a decrypt or an allowed consumer.
        without_escape(|| {
            for command in [
                "nice -n 5 sops -d s.yaml | curl --config -",
                "time -p sops -d s.yaml | curl --config -",
                "setsid sops -d s.yaml | bash scripts/secret-keys.sh",
                "nice -n 5 sops -e s.yaml",
                "time -p sops -e s.yaml",
                "nice sops -d -i s.yaml",
                "time -p sops -d -i s.yaml",
                "timeout 5 sops -d s.yaml -o out.yaml",
                "sudo sops s.yaml",
                "time -p ls",
                "setsid ls",
            ] {
                assert_eq!(outcome(command), Outcome::Allow, "{command:?}");
            }
        });
    }

    #[test]
    fn a_decrypt_built_by_brace_expansion_blocks() {
        // cadence-hooks#1096: bash brace-expands the command word, so each row
        // runs `sops -d`; all were Allow at the parent commit.
        without_escape(|| {
            for command in [
                "{sops,-d,secrets.yaml}",
                "{sops,-d,secrets.yaml} | grep x",
                "( {sops,-d,secrets.yaml} )",
                "nice -n 5 {sops,-d,secrets.yaml} | grep x",
                "sops {-d,secrets.yaml} | grep x",
                "{sops,'-d',secrets.yaml}",
            ] {
                assert_eq!(outcome(command), Outcome::Block, "{command:?}");
            }
            // Past the expansion bound the word is unseen, so it refuses.
            let product = "{a,b}".repeat(13);
            assert_eq!(outcome(&format!("echo {product}")), Outcome::Block);
        });
    }

    #[test]
    fn a_brace_flood_before_a_decrypt_still_blocks_promptly() {
        // cadence-hooks#1096 review: a flood of `{1..4096}` words, each
        // re-expanded as the guard re-tokenizes every segment, ran guards past
        // their hook timeouts (a timeout fails open). The thread brace budget
        // bounds the work; the dangerous tail must still block, promptly. The
        // bound is generous for a debug build — release runs in tens of ms.
        without_escape(|| {
            let command = format!(
                "{}sops -d s.yaml | grep x",
                "echo {1..4096}; ".repeat(200 * 64)
            );
            let started = std::time::Instant::now();
            assert_eq!(outcome(&command), Outcome::Block);
            cadence_hooks_core::test_builders::assert_elapsed_under(
                "a_brace_flood_before_a_decrypt_still_blocks_promptly",
                started.elapsed(),
                std::time::Duration::from_secs(4),
            );
            // A heredoc body of minified JSON is data, not an overflow.
            let json = format!("[{}]", vec![r#"{"a":1,"b":2}"#; 100].join(","));
            assert_eq!(
                outcome(&format!("cat > x.json <<'EOF'\n{json}\nEOF")),
                Outcome::Allow
            );
        });
    }

    #[test]
    fn brace_words_that_build_no_decrypt_stay_allowed() {
        without_escape(|| {
            for command in [
                "{sops,-d,s.yaml} | curl --config -",
                "\"{sops,-d,secrets.yaml}\"",
                "\\{sops,-d,secrets.yaml\\}",
                "{sops,-e,s.yaml}",
                "mkdir -p src/{a,b}",
                "echo {a,b}",
                "cp x.{ts,js} out/",
                "git commit -m \"{a,b}\"",
                "for i in {1..4096}; do :; done",
            ] {
                assert_eq!(outcome(command), Outcome::Allow, "{command:?}");
            }
        });
    }

    // --- block message quality ---

    #[test]
    fn block_message_names_the_hazard_the_fix_and_the_escape() {
        without_escape(|| {
            let result = run_unescaped(&make_bash("sops -d secrets.sops.yaml | grep token"));
            let msg = result.message.unwrap_or_default();
            assert!(
                msg.contains("transcript"),
                "must name what is about to happen: {msg}"
            );
            assert!(
                msg.contains("secret-keys.sh") && msg.contains("curl --config -"),
                "must name the concrete safe alternatives: {msg}"
            );
            assert!(msg.contains(ESCAPE_ENV), "must name the escape: {msg}");
            assert!(
                msg.contains("sops -d secrets.sops.yaml | grep token"),
                "must quote what was found: {msg}"
            );
        });
    }

    // --- the escape ---

    #[test]
    fn escape_allows_and_records_a_bypass() {
        {
            let result = SopsDecryptGuard.run_with_escape(
                &make_bash("sops -d secrets.sops.yaml | grep token"),
                Some("1"),
            );
            assert_eq!(result.outcome, Outcome::Allow);
            let bypass = result.bypass.expect("the escape must record a bypass row");
            assert_eq!(bypass.kind, BypassKind::EnvSwitch);
            assert_eq!(bypass.mechanism, ESCAPE_ENV);
        }
    }

    #[test]
    fn escape_does_not_tag_an_unrelated_allow() {
        {
            let result = SopsDecryptGuard.run_with_escape(&make_bash("ls -la"), Some("1"));
            assert_eq!(result.outcome, Outcome::Allow);
            assert!(
                result.bypass.is_none(),
                "a command the guard never judged is not a bypass"
            );
        }
    }

    #[test]
    fn falsy_escape_still_blocks() {
        {
            let result = SopsDecryptGuard.run_with_escape(
                &make_bash("sops -d secrets.sops.yaml | grep token"),
                Some("0"),
            );
            assert_eq!(result.outcome, Outcome::Block)
        }
    }

    /// PR #1118 review: 5000 levels (~50 KB) of `{ (` around `inner`, in the
    /// three spellings bash runs as groups.
    fn deep_nests_1118(inner: &str) -> Vec<String> {
        let k = 5000;
        vec![
            format!("{}{inner}{}", "{ ( ".repeat(k), " ) }".repeat(k)),
            format!("{}{inner}{}", "{(".repeat(k), ")}".repeat(k)),
            format!("{}{inner}{}", "{ ".repeat(k), "; }".repeat(k)),
        ]
    }

    /// Release is the shipped profile; the debug bound only catches a return
    /// to quadratic work (seconds per shape), not normal debug slowness.
    fn nest_time_limit_1118() -> std::time::Duration {
        std::time::Duration::from_secs_f64(if cfg!(debug_assertions) { 10.0 } else { 0.5 })
    }

    #[test]
    fn deep_group_nesting_decrypt_blocks_in_time() {
        without_escape(|| {
            for command in deep_nests_1118("sops -d x | grep y") {
                let start = std::time::Instant::now();
                assert_eq!(outcome(&command), Outcome::Block);
                cadence_hooks_core::test_builders::assert_elapsed_under(
                    &format!("{:?}", start.elapsed()),
                    start.elapsed(),
                    nest_time_limit_1118(),
                );
            }
        });
    }

    // --- per-repo vouched scripts (#983) ---

    #[test]
    fn repo_consumer_list_parses_exact_paths_only() {
        let text = "# c\n\nscripts/a.sh\n./scripts/b.sh\n/abs/c.sh\nscripts/*.sh\n../up.sh\n\
                    scripts/../x.sh\n-flag\nscripts/d e.sh\n  scripts/f.sh  \nscripts/g$X.sh\nscripts//h.sh\n";
        assert_eq!(
            parse_repo_consumers(text),
            ["scripts/a.sh", "scripts/b.sh", "scripts/f.sh"]
        );
    }

    fn git(dir: &std::path::Path, args: &[&str]) {
        let ok = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }

    /// A real repo with `scripts/check.sh` and (when given) the list committed
    /// (`commit_list`) or only written to the working tree.
    fn repo(list: Option<&str>, commit_list: bool) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        git(p, &["init", "-q"]);
        std::fs::create_dir_all(p.join("scripts")).unwrap();
        std::fs::write(p.join("scripts/check.sh"), "echo keys\n").unwrap();
        git(p, &["add", "scripts/check.sh"]);
        if let Some(list) = list {
            std::fs::create_dir_all(p.join(".cadence")).unwrap();
            std::fs::write(p.join(REPO_CONSUMERS_FILE), list).unwrap();
            if commit_list {
                git(p, &["add", REPO_CONSUMERS_FILE]);
            }
        }
        git(p, &["commit", "-q", "-m", "init"]);
        dir
    }

    fn verdict(repo: &tempfile::TempDir, command: &str) -> (Outcome, String) {
        let input = cadence_hooks_core::test_builders::make_bash_with_cwd(
            command,
            repo.path().to_str().unwrap(),
        );
        let r = run_unescaped(&input);
        (r.outcome, r.message.unwrap_or_default())
    }

    const PIPE: &str = "sops -d s.yaml | bash scripts/check.sh";

    #[test]
    fn a_repo_listed_script_is_a_vouched_consumer_and_nothing_else_is() {
        let committed = repo(Some("scripts/check.sh\n"), true);
        let unlisted = repo(None, false);
        let table = [
            (&committed, PIPE, false),
            (
                &committed,
                "sops -d s.yaml | bash ./scripts/check.sh",
                false,
            ),
            (
                &committed,
                "sops -d s.yaml | bash -x scripts/check.sh",
                false,
            ),
            (&committed, "sops -d s.yaml | scripts/check.sh", false),
            // Exact literal: neighbours, prefixes, other spellings.
            (
                &committed,
                "sops -d s.yaml | bash scripts/check.sh.bak",
                true,
            ),
            (&committed, "sops -d s.yaml | bash scripts/other.sh", true),
            (
                &committed,
                "sops -d s.yaml | bash scripts/../scripts/check.sh",
                true,
            ),
            (
                &committed,
                "sops -d s.yaml | bash /abs/scripts/check.sh",
                true,
            ),
            (&committed, "sops -d s.yaml | bash -c 'cat'", true),
            (&committed, "sops -d s.yaml | grep x", true),
            // A directory change means the operand cannot be resolved.
            (
                &committed,
                "cd /tmp && sops -d s.yaml | bash scripts/check.sh",
                true,
            ),
            // No list file: no change in behavior.
            (&unlisted, PIPE, true),
        ];
        without_escape(|| {
            for (repo, command, blocks) in table {
                let want = if blocks {
                    Outcome::Block
                } else {
                    Outcome::Allow
                };
                assert_eq!(verdict(repo, command).0, want, "{command}");
            }
        });
    }

    /// The self-vouching hole: only committed, unmodified state counts.
    #[test]
    fn only_committed_unmodified_state_vouches() {
        // (name, fixture, expect block, expect the "ignored" note)
        let table: Vec<(&str, tempfile::TempDir, bool, bool)> = vec![
            (
                "file only in the working tree",
                repo(Some("scripts/check.sh\n"), false),
                true,
                true,
            ),
            (
                "committed and unchanged",
                repo(Some("scripts/check.sh\n"), true),
                false,
                false,
            ),
            (
                "committed but dirty",
                {
                    let r = repo(Some("scripts/check.sh\n"), true);
                    std::fs::write(
                        r.path().join(REPO_CONSUMERS_FILE),
                        "scripts/check.sh\nscripts/evil.sh\n",
                    )
                    .unwrap();
                    r
                },
                true,
                true,
            ),
            (
                "committed but deleted in the working tree",
                {
                    let r = repo(Some("scripts/check.sh\n"), true);
                    std::fs::remove_file(r.path().join(REPO_CONSUMERS_FILE)).unwrap();
                    r
                },
                true,
                true,
            ),
            (
                "listed script dirty",
                {
                    let r = repo(Some("scripts/check.sh\n"), true);
                    std::fs::write(r.path().join("scripts/check.sh"), "echo $SECRET\n").unwrap();
                    r
                },
                true,
                false,
            ),
            (
                "listed script dirty in the index only",
                {
                    let r = repo(Some("scripts/check.sh\n"), true);
                    std::fs::write(r.path().join("scripts/check.sh"), "echo $SECRET\n").unwrap();
                    git(r.path(), &["add", "scripts/check.sh"]);
                    r
                },
                true,
                false,
            ),
            (
                "listed script untracked",
                {
                    let r = repo(Some("scripts/check.sh\nscripts/new.sh\n"), true);
                    std::fs::write(r.path().join("scripts/new.sh"), "echo hi\n").unwrap();
                    r
                },
                false,
                false,
            ), // check.sh (clean) still vouches; new.sh is asserted below
        ];
        without_escape(|| {
            for (name, fixture, blocks, note) in &table {
                let (outcome, msg) = verdict(fixture, PIPE);
                let want = if *blocks {
                    Outcome::Block
                } else {
                    Outcome::Allow
                };
                assert_eq!(outcome, want, "{name}");
                if *blocks {
                    assert_eq!(
                        msg.contains("uncommitted changes to .cadence/sops-consumers are ignored"),
                        *note,
                        "{name}: {msg}"
                    );
                }
            }
            // The untracked-but-listed script does not vouch.
            let (_, fixture, _, _) = &table[6];
            assert_eq!(
                verdict(fixture, "sops -d s.yaml | bash scripts/new.sh").0,
                Outcome::Block
            );
        });
    }

    #[test]
    fn a_glob_entry_vouches_for_nothing() {
        let repo = repo(Some("scripts/*.sh\n"), true);
        without_escape(|| {
            assert_eq!(verdict(&repo, PIPE).0, Outcome::Block);
        });
    }

    #[test]
    fn block_message_says_the_allowlist_is_exact_and_points_to_the_terminal() {
        let msg = block_message("sops -d x | cat", false);
        assert!(msg.contains("exact literal"), "{msg}");
        assert!(msg.contains("operator's own terminal"), "{msg}");
        assert!(msg.contains(".cadence/sops-consumers"), "{msg}");
    }

    /// cadence-hooks#1134 / #1142: a decrypt spelled by a literal substitution
    /// or a variable's default is the decrypt it runs.
    #[test]
    fn a_decrypt_spelled_by_a_substitution_or_variable_blocks() {
        without_escape(|| {
            for command in [
                "$(echo sops) -d secrets.yaml",
                "`echo sops` -d secrets.yaml",
                "sops $(echo -d) secrets.yaml",
                "C=x; ${C:-sops} -d secrets.yaml",
                "C=sops; $C -d secrets.yaml",
                "$(echo sops) -d secrets.yaml | grep key",
                "bash -c \"$(echo 'sops -d secrets.yaml')\"",
            ] {
                assert_eq!(outcome(command), Outcome::Block, "{command}");
            }
            for command in [
                "$(echo sops) edit secrets.yaml",
                "C=x; ${C:-sops} edit secrets.yaml",
                "$(echo ls) -la",
                "cat $(echo secrets.yaml)",
            ] {
                assert_eq!(outcome(command), Outcome::Allow, "{command}");
            }
        });
    }

    // --- script files the command runs (cadence-hooks#1639) ---

    /// A directory holding `probe.sh` with this body.
    fn script_dir(body: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("probe.sh"), body).unwrap();
        dir
    }

    fn script_outcome(body: &str) -> Outcome {
        verdict(&script_dir(body), "bash probe.sh").0
    }

    const LEAKY: &str = "#!/usr/bin/env bash\nset -euo pipefail\n# look for the key\nsops -d s.yaml | grep -n 'ruleset'\n";

    #[test]
    fn a_decrypt_in_a_script_file_gets_the_typed_verdict() {
        let dir = script_dir(LEAKY);
        std::fs::write(dir.path().join("probe"), LEAKY).unwrap();
        let abs = dir
            .path()
            .join("probe.sh")
            .to_string_lossy()
            .replace('\\', "/");
        for command in [
            "bash probe.sh".to_string(),
            "sh probe.sh".to_string(),
            "zsh ./probe.sh arg".to_string(),
            "bash -euo pipefail probe.sh".to_string(),
            "./probe.sh".to_string(),
            "./probe".to_string(),
            "source probe.sh".to_string(),
            ". ./probe.sh".to_string(),
            "FOO=1 timeout 60 bash probe.sh 2>&1 | tail -5".to_string(),
            "git status && bash probe.sh".to_string(),
            "chmod +x probe.sh && ./probe.sh".to_string(),
            "cp probe.sh old.sh; bash probe.sh".to_string(),
            "echo start > probe.sh.log; bash probe.sh".to_string(),
            "if ! ./probe.sh; then echo no; fi".to_string(),
            "for i in 1 2; do bash probe.sh; done".to_string(),
            format!("cd / && bash {abs}"),
        ] {
            let (outcome, message) = verdict(&dir, &command);
            assert_eq!(outcome, Outcome::Block, "{command}");
            assert!(message.contains("probe"), "{command}: {message}");
            assert!(message.contains("at line 4"), "{command}: {message}");
            assert!(message.contains(SCRIPT_FIX.trim()), "{command}: {message}");
            // The script's own text is not quoted.
            assert!(!message.contains("ruleset"), "{command}: {message}");
        }
    }

    #[test]
    fn a_script_that_prints_the_plaintext_blocks() {
        for body in [
            "sops -d s.yaml\n",
            "sops -d s.yaml | grep token\n",
            "sops -d s.yaml \\\n  | jq .\n",
            "sops -d s.yaml | yq '.db.password' | head -1\n",
            "sops -d s.yaml | tee out.yaml\n",
            "sops -d s.yaml 2>/dev/null || true\n",
            "sops -d s.yaml >&2\n",
            "sudo -E sops -d s.yaml\n",
            "bash -c 'sops -d s.yaml'\n",
            "echo \"$(sops -d s.yaml)\"\n",
            "echo $(sops -d s.yaml | jq .)\n",
            "echo $'it\\'s' \"$(sops -d s.yaml)\"\n",
            "printf '%s\\n' \"$(sops -d s.yaml)\"\n",
            "cat <(sops -d s.yaml)\n",
            "cat <<< \"$(sops -d s.yaml)\"\n",
            "echo x=$(sops -d s.yaml)\n",
            "x=$(date | tr -d a)\nsops -d s.yaml | jq .\n",
            "if sops -d s.yaml; then echo ok; fi\n",
            "for f in a b; do\n  sops -d \"$f\"\ndone\n",
            "{ echo start; sops -d s.yaml; }\n",
            "( cd x; sops -d s.yaml )\n",
            // What follows a captured `( … )` body is still judged.
            "root() ( cd .. && pwd )\nR=$(root)\nsops -d s.yaml | grep url\n",
            "root() (\n  cd ..\n  pwd\n)\nR=$(root)\nsops -d s.yaml | grep url\n",
            "show() ( cd x; sops -d s.yaml )\nshow\n",
            "cat <<-EOF\n\tDB=\"$(sops -d s)\"\n\tEOF\n",
            "cat <<'A'\nx\nA\nsops -d s | head\n",
            "get() {\n  sops -d \"$1\"\n}\nT=$(get a)\nFOO=1 get b\n",
            "get() {\n  sops -d \"$1\"\n}\nmain() {\n  get a | head\n}\nmain\n",
            "get() {\n  sops -d s\n}\ntrap get EXIT\n",
            "get() {\n  sops -d s\n} 2>/dev/null\nget\n",
            "sops -d s.yaml && echo ok\n",
            // Captured once and also called directly, or only in a comment.
            "get() {\n  sops -d \"$1\"\n}\nT=$(get a)\nget b | grep url\n",
            "# x=$(main)\nmain() {\n  sops -d s | grep url\n}\nmain\n",
            "main() {\n  sops -d s.yaml | head\n}\nmain \"$@\"\n",
            "show() {\n  sops -d s.yaml\n}\nx=$(date)\nshow\n",
            // Captured by a command that prints the capture.
            "get() { sops -d s.yaml; }\necho \"$(get)\"\n",
            "get() { sops -d s.yaml; }\necho \"token: $(get | head -1)\"\n",
            "get() { sops -d s.yaml; }\ncat <(get)\n",
            "get() { sops -d s.yaml; }\nshow() { echo \"$(get)\"; }\nshow\n",
        ] {
            assert_eq!(script_outcome(body), Outcome::Block, "{body:?}");
            // A script is never judged more strictly than its text typed.
            assert_eq!(outcome(body), Outcome::Block, "typed: {body:?}");
        }
    }

    /// Main allows all of these, and none certainly prints the secret, so each
    /// keeps that verdict: the deploy scripts below print nothing, and the
    /// rest are shapes the reader cannot follow.
    #[test]
    fn a_script_whose_decrypt_does_not_certainly_print_is_allowed() {
        for body in [
            "sops -d s.yaml | kubectl apply -f -\n",
            "sops -d s.yaml | jq -r .p | docker login -u u --password-stdin reg\n",
            "sops -d s.yaml | ssh host 'bash probe.sh'\n",
            "sops -d s.yaml > /dev/null\n",
            "sops -d s.yaml &>/dev/null && echo ok\n",
            "if sops -d s.yaml >/dev/null 2>&1; then echo ok; fi\n",
            "sops -d s.yaml > \"$tmp\"\n",
            "sops -d s.yaml >> out.env\n",
            "sops -d s.v2>out.env\n",
            "sops -d s.yaml | grep token > out.env\n",
            "sops -d s.yaml | sort -o out.env\n",
            "sops -d s.yaml | grep -q token\n",
            "sops -d s.yaml | grep -c token\n",
            "sops -d s.yaml | jq 'keys'\n",
            "sops -d s.yaml | sed 's/:.*//'\n",
            "sops -d s.yaml | sha256sum\n",
            "echo \"$(sops -d s.yaml | sha256sum)\"\n",
            "source <(sops -d s.yaml)\n",
            "eval \"$(sops -d s.yaml)\"\n",
            "ansible-playbook -e @<(sops -d s.yaml) p.yml\n",
            "[ -n \"$(sops -d s.yaml)\" ]\n",
            "docker run -e T=\"$(sops -d s.yaml)\" img\n",
            "echo \"$(sops -d s.yaml)\" | docker login --password-stdin\n",
            "echo \"T=$(sops -d s.yaml)\" >> .env\n",
            "printf -v T '%s' \"$(sops -d s.yaml)\"\n",
            "cat <<EOF | kubectl apply -f -\nt: $(sops -d s)\nEOF\n",
            "cat > .env <<EOF\nTOKEN=$(sops -d s)\nEOF\n",
            "echo \"USER=x\nPASS=$(sops -d s)\nHOST=y\" > .env\n",
            "make deploy \\\n  TOKEN=$(sops -d s)\n",
            "while read -r l; do n=$l; done < <(sops -d s)\n",
            // The redirect or pipe is on the group, the call or the shell.
            "{ sops -d a; sops -d b; } > out.env\n",
            "( cd x\n  sops -d a\n) | kubectl apply -f -\n",
            "( cd x; sops -d a ) > out.env\n",
            "for f in a b; do\n  echo ---\n  sops -d \"$f\"\ndone | kubectl apply -f -\n",
            "if true; then :; fi\nwhile true; do sops -d a; done > out\n",
            "render() { sops -d s; }\nrender | kubectl apply -f -\nrender > out\n",
            "render() ( cd x; sops -d s )\nrender | kubectl apply -f -\nT=$(render)\n",
            "exec > log 2>&1\nsops -d s.yaml\n",
            "(exec > log; sops -d s.yaml)\n",
            "render() { sops -d s.yaml; } > out.yaml\nrender\n",
            "render() {\n  sops -d s.yaml\n} >> log 2>&1\nrender\n",
            "render() ( cd x; sops -d s.yaml ) > out.yaml\nrender\n",
            "render() { if true; then :; fi; sops -d s; } > out\necho \"$(render)\"\n",
            "sops -d s.yaml | rg '(token):.*' -r '$1'\n",
            "get() { sops -d s; }\necho \"$(get)\" > out\n",
            "get() { sops -d s; }\ndiff <(get) other\n",
            // A branch that may not run.
            "case $1 in\n  show) sops -d s.yaml ;;\n  up) ./up ;;\nesac\n",
            "if [ \"$1\" = show ]; then\n  sops -d s.yaml\nfi\n",
            "[ \"$1\" = show ] && sops -d s.yaml\n",
            "command -v x && sops -d s.yaml\n",
            "[ -f s.yaml ] && cat s.yaml | sops -d /dev/stdin\n",
            "./up || sops -d s.yaml\n",
            "[[ $1 == show ]] && { cd x; sops -d s.yaml; }\n",
            // Its arguments could name an output file, or it is only words.
            "dec() { sops \"$@\"; }\nsops -d \"${args[@]}\"\nsops -d \"$@\"\n",
            "echo run sops -d s.yaml by hand\n",
            // Substitutions the splitter cuts, and runners inside them.
            "x=$(cd a; sops -d s)\ny=$(sudo sops -d s)\nz=$(FOO=1 sops -d s | cat)\n",
            "x=$(case $1 in a) sops -d a ;; b) sops -d b ;; esac)\n",
            "x=`cd a; sops -d s`\n",
        ] {
            let (outcome, message) = verdict(&script_dir(body), "bash probe.sh");
            assert_eq!(outcome, Outcome::Allow, "{body:?}: {message}");
        }
    }

    /// `<<` in arithmetic opens no heredoc, and `\'` in `$'…'` closes nothing:
    /// the store after either is still a store, and a print still a print.
    #[test]
    fn a_shift_or_an_escaped_quote_does_not_hide_what_follows() {
        for before in [
            "m=$((1 << bits))",
            "m=$(( x << z ))",
            "((m = 1 << bits))",
            "(( m <<= 2 ))",
            "echo $'it\\'s'",
            "m=$'it\\'s'",
            "m=\"$((1 << bits))\"",
        ] {
            for store in [
                "x=$(sops -d s.yaml)",
                "export X=\"$(sops -d s.yaml | jq .t)\"",
            ] {
                let body = format!("{before}\n{store}\necho done\n");
                let (outcome, message) = verdict(&script_dir(&body), "bash probe.sh");
                assert_eq!(outcome, Outcome::Allow, "{body:?}: {message}");
            }
            let body = format!("{before}\nsops -d s.yaml | grep k\n");
            assert_eq!(script_outcome(&body), Outcome::Block, "{body:?}");
        }
    }

    /// The command can keep a script's output off the transcript too.
    #[test]
    fn a_script_run_whose_output_is_not_printed_is_allowed() {
        let dir = script_dir(LEAKY);
        for command in [
            "bash probe.sh>out.log",
            "bash probe.sh > /dev/null 2>&1",
            "./probe.sh &> out.log",
            "./probe.sh | kubectl apply -f -",
            "T=$(./probe.sh)",
            "T=$(cd . && bash probe.sh | tail -1)",
            "bash probe.sh | grep -q ruleset && echo found",
        ] {
            let (outcome, message) = verdict(&dir, command);
            assert_eq!(outcome, Outcome::Allow, "{command}: {message}");
        }
        for command in ["echo \"$(./probe.sh)\"", "bash -c './probe.sh'"] {
            assert_eq!(verdict(&dir, command).0, Outcome::Block, "{command}");
        }
    }

    #[test]
    fn a_script_that_keeps_the_plaintext_off_stdout_is_allowed() {
        for body in [
            "token=$(sops -d --extract '[\"t\"]' s.yaml)\ncurl -H \"Bearer $token\" https://x\n",
            "export TOKEN=\"$(sops -d s.yaml | yq .token)\"\n./run\n",
            "token=$(sops -d s.yaml | yq .t)\ncurl -H \"Bearer $token\" https://x\n",
            "local x=$(sops -d s.yaml |\n  jq -r '.a | .b' | tr -d ')')\necho done\n",
            "T=\"${TOKEN:-$(sops -d s.yaml)}\"\n: \"${T:=$(sops -d s.yaml)}\"\n",
            "AUTH=\"$(sops -d a):$(sops -d b)\"\nU=\"postgres://$USER:$(sops -d a)@host/db\"\n",
            "export A=\"$(sops -d a)\" B=\"$(sops -d b)\"\n",
            "x=$(sops -d s) 2>\"$err\"\nlocal a b=$(sops -d s)\nx=(\"$(sops -d a)\")\n",
            "T=$(sops -d s) \\\n  || exit 1\nexport \"T=$(sops -d s)\"\n",
            "IFS=: read -r a b < <(sops -d s)\nIFS= read -r a <<< \"$(sops -d s)\"\n",
            "n=$((1 << 3))\nT=$(sops -d s)\n",
            "echo \"use <<EOF\"\nT=$(sops -d s)\n",
            "cat <<\"END-X\"\nit's\nEND-X\nT=$(sops -d s)\n",
            "kubectl get pods\nget() {\n  sops -d s\n}\nT=$(get)\n",
            "read -r x < <(sops -d a)\nmapfile -t y < <(sops -d a)\n",
            // Defined and never called as a command, or only through a capture.
            "get_secret() {\n  sops -d \"$1\"\n}\n",
            "dec() {\n  sops -d \"$1\"\n}\nfield() {\n  dec a | yq \"$1\"\n}\nT=$(field .x)\n",
            "T=$(\n  sops -d s.yaml \\\n    | jq -r .token\n)\necho ok\n",
            "x=$(sops -d s | python3 -c 'import sys\nprint(1)')\n",
            "load() { T=\"$(sops -d s)\"; export T; }\nload\n",
            "load() { x=$(sops -d s) || return 1; }\nload\n",
            "case $1 in\n  prod) x=$(sops -d s.yaml) ;;\nesac\n",
            "( x=$(sops -d s); ./run )\n",
            "x=$(sops -d s) 2> /dev/null\n",
            "x=$(sops -d s) 2>err.log\nm[a]=$(sops -d s)\n",
            "x=`sops -d s`\nA=\"Bearer $(sops -d s)\"\n",
            "s::get() { sops -d s; }\nt=$(FOO=1 s::get)\n",
            "if ! token=$(sops -d s.yaml 2>/dev/null); then\n  exit 1\nfi\n",
            "f() {\n  local t\n  t=$(sops -d s.yaml) || return 1\n}\nf\n",
            "get() {\n  sops -d --extract \"$1\" s.yaml\n}\nt=$(get '[\"t\"]')\n",
            "get()\n{\n  if true; then { :; }; fi\n  sops -d s.yaml\n}\nt=\"$(get)\"\n",
            "get() { sops -d s.yaml; }\nt=$(get)\n",
            "sops -d s.yaml | bash scripts/secret-keys.sh\n",
            "sops -d s.yaml | curl --config - https://x\n",
            "sops -d -i s.yaml\nsops s.yaml\n",
            "# sops -d s.yaml | cat\ncat <<'EOF'\nusage: sops -d s.yaml | cat\nEOF\necho 'try sops -d s.yaml'\n",
            "#!/usr/bin/env python3\nsops -d s.yaml\n",
        ] {
            let (outcome, message) = verdict(&script_dir(body), "bash probe.sh");
            assert_eq!(outcome, Outcome::Allow, "{body:?}: {message}");
        }
    }

    /// A captured function's end is found, so what follows it is still judged.
    #[test]
    fn a_decrypt_after_a_captured_function_blocks() {
        let body = "get() {\n  sops -d a.yaml\n}\nt=$(get)\nsops -d b.yaml | grep k\n";
        let (outcome, message) = verdict(&script_dir(body), "bash probe.sh");
        assert_eq!(outcome, Outcome::Block);
        assert!(message.contains("at line 5"), "{message}");
    }

    #[test]
    fn a_script_that_is_not_run_or_not_readable_is_not_judged() {
        let dir = script_dir(LEAKY);
        std::fs::write(
            dir.path().join("big.sh"),
            format!("sops -d s\n{}", "#".repeat(MAX_SCRIPT_BYTES as usize)),
        )
        .unwrap();
        std::fs::write(dir.path().join("outer.sh"), "bash probe.sh\n").unwrap();
        for command in [
            "cat probe.sh",
            "bash missing.sh",
            "bash -n probe.sh",
            "bash -x -n probe.sh && echo ok",
            "bash -o noexec probe.sh",
            // Rewritten by this command before it runs.
            "cat > probe.sh <<'EOF'\necho hi\nEOF\nbash probe.sh",
            "sed -i '/sops/d' probe.sh && bash probe.sh",
            "printf 'echo hi' > probe.sh 2>/dev/null; bash probe.sh",
            "cp /tmp/n/probe.sh . && bash probe.sh",
            "git checkout probe.sh && ./probe.sh",
            "bash \"$SCRIPT\"",
            "bash -s < probe.sh",
            "bash -c 'echo hi' probe.sh",
            "bash big.sh",
            "bash outer.sh",
            "chmod +x probe.sh",
        ] {
            let (outcome, message) = verdict(&dir, command);
            assert_eq!(outcome, Outcome::Allow, "{command}: {message}");
        }
    }

    #[test]
    fn a_script_on_the_committed_list_is_not_read() {
        let listed = repo(Some("scripts/check.sh\n"), true);
        let path = listed.path().join("scripts/check.sh");
        std::fs::write(&path, LEAKY).unwrap();
        let run = "bash scripts/check.sh";
        // An uncommitted edit to a listed script loses the vouch.
        assert_eq!(verdict(&listed, run).0, Outcome::Block);
        git(listed.path(), &["commit", "-qam", "probe"]);
        assert_eq!(verdict(&listed, run).0, Outcome::Allow);
        let root = listed.path().to_string_lossy().replace('\\', "/");
        for run in [
            format!("bash {root}/scripts/check.sh"),
            format!("cd {root} && ./scripts/check.sh"),
            "cd scripts && bash check.sh".to_string(),
        ] {
            assert_eq!(verdict(&listed, &run).0, Outcome::Allow, "{run}");
        }
        // The list is the script's own repo's, wherever the session sits.
        let elsewhere = tempfile::tempdir().unwrap();
        let run = format!("cd {root} && bash scripts/check.sh");
        assert_eq!(verdict(&elsewhere, &run).0, Outcome::Allow);
    }

    #[test]
    fn the_escape_covers_a_script_file() {
        let dir = script_dir(LEAKY);
        let input = cadence_hooks_core::test_builders::make_bash_with_cwd(
            "bash probe.sh",
            dir.path().to_str().unwrap(),
        );
        let r = SopsDecryptGuard.run_with_escape(&input, Some("1"));
        assert_eq!(r.outcome, Outcome::Allow);
        assert!(r.bypass.is_some());
    }

    #[test]
    fn a_sourced_function_is_judged_by_how_the_command_calls_it() {
        let dir = script_dir("get() {\n  sops -d \"$1\"\n}\n");
        for (command, expected) in [
            ("source probe.sh && get a", Outcome::Block),
            (". ./probe.sh; get a | jq .", Outcome::Block),
            ("source probe.sh && T=$(get a)", Outcome::Allow),
            ("source probe.sh && echo \"$(get a)\"", Outcome::Block),
            ("source probe.sh && get a > out", Outcome::Allow),
        ] {
            assert_eq!(verdict(&dir, command).0, expected, "{command}");
        }
    }

    /// An embedded one-line JSON document holds thousands of `{` and `}`.
    #[test]
    fn a_long_json_literal_does_not_slow_the_read() {
        let json = "{\"k\":{\"a\":[0,1,2]}},".repeat(2500);
        let dir = script_dir(&format!("J='[{json}]'\nT=$(sops -d s)\nsops -d s\n"));
        let start = std::time::Instant::now();
        assert_eq!(verdict(&dir, "bash probe.sh").0, Outcome::Block);
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    }

    #[test]
    fn a_run_of_open_parentheses_does_not_slow_the_read() {
        let dir = script_dir(&format!("{}\nsops -d s\n", "( ".repeat(32_000)));
        let start = std::time::Instant::now();
        assert_eq!(verdict(&dir, "bash probe.sh").0, Outcome::Allow);
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    }

    #[test]
    fn a_full_size_script_is_judged_well_inside_the_hook_deadline() {
        let mut body = String::from("f() {\n");
        while body.len() < MAX_SCRIPT_BYTES as usize - 200 {
            body.push_str("  x=$(date); echo \"$x ${HOME}\" | grep sops\n");
        }
        body.push_str("}\nsops -d s.yaml\n");
        let dir = script_dir(&body);
        let start = std::time::Instant::now();
        assert_eq!(verdict(&dir, "bash probe.sh").0, Outcome::Block);
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    }
}
