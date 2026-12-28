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
//! - Only a decrypt in the **Bash command text** blocks. One inside a script
//!   file the command runs (`bash scripts/foo.sh`) never does: following a
//!   script's functions, branches and redirects is guesswork, and most scripts
//!   store the secret or hand it on. The plain case, a top-level decrypt that
//!   nothing takes off stdout, gets a nudge ([`script_nudge`],
//!   cadence-hooks#1639); every other script passes in silence.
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
    split_segments_with_ops, split_segments_with_ops_joining_redirects, strip_group_wrappers,
    tokenize,
};
use cadence_hooks_core::worktree::is_truthy;
use cadence_hooks_core::{BypassKind, BypassProvenance, Check, CheckResult, HookInput};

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
#[derive(Default)]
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
         working around this guard.\n   \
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

/// A shell text's commands, each with the operator after it.
type Segments = [(String, Option<&'static str>)];

/// The nudge for the first script file `command` runs that prints a decrypt in
/// a plain way. It names the script and line and never quotes the script, so a
/// script cannot speak through it.
fn script_nudge(command: &str, cwd: &str, vouched: &Vouch) -> Option<String> {
    let typed = split_segments_with_ops_joining_redirects(command);
    let mut runs = printed_commands(&typed)
        .into_iter()
        .filter_map(|index| Some((index, script_operand(&typed[index].0)?)))
        .take(MAX_SCRIPTS);
    runs.find_map(|(index, operand)| {
        // A command that names the script before running it may be writing it,
        // and then the file on disk is not what runs.
        let name = basename(&operand);
        let may_be_rewritten = typed[..index].iter().any(|(earlier, _)| {
            earlier.contains(name) && !earlier.trim_start().starts_with("chmod ")
        });
        if may_be_rewritten || vouched.vouches(&operand) {
            return None;
        }
        // The directory this run starts in, after any `cd` before it. A
        // heredoc's body is already gone, so its opener must go too.
        let mut before: String = typed[..index]
            .iter()
            .filter(|(earlier, _)| !earlier.contains("<<"))
            .flat_map(|(earlier, op)| [earlier.as_str(), op.unwrap_or("")])
            .collect();
        before.push_str("true");
        let (_, dir) = command_segments_with_dirs(&before, cwd).pop()?;
        if &*dir == UNRESOLVABLE_DIR {
            return None;
        }
        let text = read_script(&std::path::Path::new(&*dir).join(&operand))?;
        if !text.contains("sops") {
            return None;
        }
        let script = split_segments_with_ops_joining_redirects(&text);
        let decrypt = printed_commands(&script)
            .into_iter()
            .map(|at| script[at].0.trim())
            .find(|segment| decrypts_to_stdout(peel_command_runners(&tokenize(segment))))?;
        let line = line_of(&text, decrypt).map_or(String::new(), |n| format!(" line {n}"));
        Some(format!(
            "guard-sops-decrypt: {operand}{line} runs a sops decrypt that can print secret \
             values into this session's transcript. The command was not blocked. To keep them \
             out, store the value in the script (`x=$(sops -d …)`) and hand it to its consumer \
             without printing it, or send the script's output to a file. If a value was \
             printed, tell the operator so it can be rotated."
        ))
    })
}

/// The indexes of the plain top-level commands whose stdout stays on the
/// text's own stdout. Left out: a command that is redirected, piped to
/// anything but [`prints_its_input`], or inside a function, group,
/// substitution, loop or branch, and everything after an unconditional
/// `exit`, `return` or `exec`. Leaving one out only costs a nudge.
fn printed_commands(segments: &Segments) -> Vec<usize> {
    // Read from the end, so each stage already knows whether the next prints.
    let mut kept = vec![false; segments.len()];
    for index in (0..segments.len()).rev() {
        let (segment, op) = &segments[index];
        kept[index] = !segment
            .replace("2>&1", "")
            .replace("2>/dev/null", "")
            .contains('>')
            && (*op != Some("|")
                || segments
                    .get(index + 1)
                    .is_some_and(|(next, _)| prints_its_input(next))
                    && kept[index + 1]);
    }
    let mut found = Vec::new();
    let mut open = Vec::new();
    for (index, (segment, _)) in segments.iter().enumerate() {
        let nested = !open.is_empty();
        track_nesting(segment, &mut open);
        if nested || !open.is_empty() || segment.contains(['(', '`']) {
            continue;
        }
        let word = segment.split_whitespace().next().unwrap_or("");
        let conditional = index > 0 && matches!(segments[index - 1].1, Some("&&" | "||" | "|"));
        if !conditional && matches!(word, "exit" | "return" | "exec") {
            break;
        }
        if kept[index] {
            found.push(index);
        }
    }
    found
}

/// Update `open`, the brackets and compound commands (`w`) still open, with
/// `segment`. A closer that does not match the innermost one, such as a `case`
/// label's `)`, closes nothing.
fn track_nesting(segment: &str, open: &mut Vec<char>) {
    let close = |opener: char, open: &mut Vec<char>| {
        if open.last() == Some(&opener) {
            open.pop();
        }
    };
    for word in segment.split_whitespace() {
        match word.trim_end_matches(')') {
            "if" | "for" | "while" | "until" | "case" | "select" => open.push('w'),
            "fi" | "done" | "esac" => close('w', open),
            "then" | "do" | "else" | "elif" | "!" | "{" => continue,
            // `f() for …`: a function whose body is the loop itself.
            header if header.ends_with('(') => continue,
            _ => {}
        }
        break;
    }
    for c in segment.chars() {
        match c {
            '(' | '{' => open.push(c),
            ')' => close('(', open),
            '}' => close('{', open),
            _ => {}
        }
    }
}

/// Whether this pipeline stage plainly prints what it reads. An unknown
/// command is a no: the reverse of [`consumer_is_allowed`], because a script
/// that pipes a secret to `kubectl apply` prints nothing and earns no nudge.
fn prints_its_input(segment: &str) -> bool {
    let tokens = tokenize(segment);
    let argv = peel_command_runners(&tokens);
    let Some(first) = argv.first() else {
        return false;
    };
    match command_word(first).as_ref() {
        "bat" | "cat" | "head" | "less" | "more" | "tail" | "tee" => true,
        // Not when an option may print a count, a file name or a part.
        "grep" | "egrep" | "rg" => !argv[1..].iter().any(|word| {
            word.starts_with("--")
                || (word.starts_with('-') && word.contains(['c', 'l', 'L', 'o', 'q', 'r']))
        }),
        // Only a program that is a bare path (`.`, `.db.password`) prints values.
        "jq" | "yq" => argv[1..]
            .iter()
            .find(|word| !word.starts_with('-'))
            .is_some_and(|program| {
                program.starts_with('.')
                    && program
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._-[]\"".contains(c))
            }),
        _ => false,
    }
}

/// The script file a segment runs, when spelled literally: `bash F`,
/// `source F`, `. F`, or a command word holding a `/`.
fn script_operand(segment: &str) -> Option<String> {
    let tokens = tokenize(segment);
    let argv = peel_command_runners(&tokens);
    let first = argv.first()?;
    let word = command_word(first);
    let operand = if SHELL_WRAPPERS.contains(&word.as_ref()) {
        let operand = shell_first_operand(&word, &argv[1..])?;
        // `-c` takes its script inline, and `-n` only checks the syntax.
        let runs_no_file = argv[1..]
            .iter()
            .take_while(|w| *w != operand)
            .any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains(['c', 'n']));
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
    // Only a leading `~` expands; Windows short names (`RUNNER~1`) hold one.
    let is_literal = !operand.starts_with('~') && !operand.contains(['$', '`', '*', '?', '[', '<']);
    is_literal.then(|| operand.clone())
}

/// The text of a script file. `None` when it is missing, not regular, too
/// large, not UTF-8, or opens with a shebang for something other than a shell.
fn read_script(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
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
    let is_shell = match text.lines().next().and_then(|line| line.strip_prefix("#!")) {
        Some(shebang) => shebang
            .split_whitespace()
            .any(|word| SHELL_WRAPPERS.contains(&basename(word))),
        None => true,
    };
    is_shell.then_some(text)
}

/// The 1-based line of `script` that `segment` starts, or else sits in.
fn line_of(script: &str, segment: &str) -> Option<usize> {
    let first = segment.lines().next()?;
    script
        .lines()
        .position(|line| line.trim_start().starts_with(first))
        .or_else(|| {
            script
                .lines()
                .position(|line| !line.trim_start().starts_with('#') && line.contains(first))
        })
        .map(|index| index + 1)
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

/// `command` holds the text `sops`, in any case, since [`command_word`] folds
/// case too.
fn mentions_sops(command: &str) -> bool {
    command.to_ascii_lowercase().contains("sops")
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
        // refuse it (cadence-hooks#1096), but only beside `sops`. Ordinary
        // commands do pass the bounds (`./x.sh {1..5000}`).
        let vouched = load_vouch(input.cwd.as_deref(), command);
        let found = first_unsafe_decrypt(command, 0, &vouched).or_else(|| {
            (mentions_sops(command) && brace_expansion_overflows(command)).then(|| {
                "a brace expansion too large to model, which can hide a decrypt".to_string()
            })
        });
        let Some(found) = found else {
            // A script's decrypt only nudges, so the escape just silences it.
            let cwd = input.cwd.as_deref().unwrap_or("");
            return match script_nudge(command, cwd, &vouched) {
                Some(message) if !is_truthy(escape) => CheckResult::nudge(message),
                _ => CheckResult::allow(),
            };
        };

        // The escape is evaluated only once the guard WOULD have blocked, so an
        // operator who leaves it set does not generate a bypass row for every
        // unrelated command they run.
        if is_truthy(escape) {
            return CheckResult::allow_bypassed(env_switch(ESCAPE_ENV));
        }

        CheckResult::block(block_message(&found, vouched.ignored_uncommitted_list))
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
        });
    }

    #[test]
    fn a_brace_overflow_blocks_only_beside_sops() {
        without_escape(|| {
            let product = "{a,b}".repeat(13);
            for command in [
                "./x.sh {1..5000}".to_string(),
                "bash x.sh {1..5000}".to_string(),
                "touch {a..z}{a..z}{0..9}.sh".to_string(),
                "for i in {1..5000}; do ./x.sh $i; done".to_string(),
                format!("echo {product}"),
            ] {
                assert_eq!(outcome(&command), Outcome::Allow, "{command:?}");
            }
            // Past the expansion bound the word is unseen, so beside `sops`,
            // in any case the command word folds, it still refuses.
            for command in [
                "{sops,-d,s{1..5000}.yaml}".to_string(),
                "{SOPS,-d,s{1..5000}.yaml}".to_string(),
                "./x.sh {1..5000}; sops edit s.yaml".to_string(),
                format!("sops {product}"),
            ] {
                assert_eq!(outcome(&command), Outcome::Block, "{command:?}");
            }
        });
    }

    #[test]
    fn a_script_run_with_a_large_range_is_still_read_for_a_decrypt() {
        let dir = script_dir("sops -d s.yaml | grep token\n");
        let mut input = make_bash("bash probe.sh {1..5000}");
        input.cwd = Some(dir.path().to_string_lossy().into_owned());
        assert_eq!(run_unescaped(&input).outcome, Outcome::Nudge);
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

    const LEAKY: &str = "#!/usr/bin/env bash\nset -euo pipefail\n# sops -d s.yaml\nsops -d s.yaml | grep -n 'ruleset'\n";

    #[test]
    fn a_script_run_that_prints_a_decrypt_nudges_with_script_and_line() {
        let dir = script_dir(LEAKY);
        // A Windows short name, as in a runner's temp directory.
        std::fs::create_dir(dir.path().join("RUNNER~1")).unwrap();
        std::fs::write(dir.path().join("RUNNER~1/probe.sh"), LEAKY).unwrap();
        let abs = dir
            .path()
            .join("probe.sh")
            .to_string_lossy()
            .replace('\\', "/");
        for command in [
            "bash probe.sh".to_string(),
            "bash -euo pipefail probe.sh".to_string(),
            "./probe.sh".to_string(),
            "source probe.sh".to_string(),
            ". ./probe.sh".to_string(),
            "FOO=1 timeout 60 bash probe.sh 2>&1 | tail -5".to_string(),
            "chmod +x probe.sh && ./probe.sh".to_string(),
            "cat > other <<'EOF'\nhi\nEOF\nbash probe.sh".to_string(),
            "bash RUNNER~1/probe.sh".to_string(),
            format!("cd / && bash {abs}"),
        ] {
            let (outcome, message) = verdict(&dir, &command);
            assert_eq!(outcome, Outcome::Nudge, "{command}");
            assert!(message.contains("probe.sh line 4"), "{command}: {message}");
            // The script's own text is not quoted.
            assert!(!message.contains("ruleset"), "{command}: {message}");
        }
    }

    #[test]
    fn a_plain_printed_decrypt_in_a_script_nudges() {
        for body in [
            "sops -d s.yaml\n",
            "sops -d \"${FILE}\" 2>/dev/null || true\n",
            "sops -d s.yaml \\\n  | jq -r .token\n",
            "sops -d s.yaml | tee out.yaml\n",
            "[ -t 1 ] || exit 1\nsudo sops -d s.yaml | head -3\n",
            "get() { sops -d a; }\nx=$(get)\nsops -d s.yaml\n",
        ] {
            let (outcome, _) = verdict(&script_dir(body), "bash probe.sh");
            assert_eq!(outcome, Outcome::Nudge, "{body:?}");
        }
    }

    #[test]
    fn a_script_whose_decrypt_is_not_plainly_printed_is_silent() {
        for body in [
            "x=$(sops -d s.yaml)\n",
            "x=$(\n  sops -d s.yaml | jq -r .t\n)\n",
            "x=$(cd a; sops -d s.yaml)\n",
            "m=$((1 << bits))\nx=$(sops -d s.yaml)\n",
            "sops -d s.yaml > out.env\n",
            "sops -d s.yaml | kubectl apply -f -\n",
            "sops -d s.yaml | grep -q token\n",
            "sops -d s.yaml | jq --arg k .a 'has($k)'\n",
            "sops -d s.yaml | cat > out.env\n",
            "sops -d -i s.yaml\n",
            // Nested code may be redirected, captured or never run.
            "get() {\n  case $1 in\n    a) x=1 ;;\n  esac\n  sops -d \"$1\"\n}\nT=$(get a)\n",
            "f() for i in 1; do\n  sops -d s\ndone > out\nf\n",
            "for f in a b; do\n  sops -d \"$f\"\ndone > out\n",
            "{ echo a\n  sops -d s\n} > out\n",
            "exit 0\nsops -d s.yaml\n",
            "exec ./run\nsops -d s.yaml\n",
            "cat <<'EOF'\nsops -d s.yaml\nEOF\n",
            "#!/usr/bin/env python3\nsops -d s.yaml\n",
        ] {
            let (outcome, message) = verdict(&script_dir(body), "bash probe.sh");
            assert_eq!(outcome, Outcome::Allow, "{body:?}: {message}");
        }
    }

    #[test]
    fn a_script_that_does_not_run_to_the_transcript_is_silent() {
        let dir = script_dir(LEAKY);
        let big = format!("sops -d s\n{}", "#".repeat(MAX_SCRIPT_BYTES as usize));
        std::fs::write(dir.path().join("big.sh"), big).unwrap();
        // `~/probe.sh` is in the home directory, never this one.
        std::fs::create_dir(dir.path().join("~")).unwrap();
        std::fs::write(dir.path().join("~/probe.sh"), LEAKY).unwrap();
        for command in [
            "cat probe.sh",
            "bash -n probe.sh",
            "bash -c 'echo hi' probe.sh",
            "bash missing.sh",
            "bash big.sh",
            "bash \"$SCRIPT\"",
            "bash ~/probe.sh",
            "T=$(./probe.sh)",
            "./probe.sh > out.log",
            "./probe.sh | kubectl apply -f -",
            // Written by this command before it runs.
            "cat > probe.sh <<'EOF'\necho hi\nEOF\nbash probe.sh",
        ] {
            let (outcome, message) = verdict(&dir, command);
            assert_eq!(outcome, Outcome::Allow, "{command}: {message}");
        }
    }

    /// Two scripts of one name are told apart by the directory each runs in.
    #[test]
    fn a_script_run_is_read_from_its_own_directory() {
        let dir = tempfile::tempdir().unwrap();
        for (sub, body) in [("a", LEAKY), ("b", "echo ok\n")] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
            std::fs::write(dir.path().join(sub).join("deploy.sh"), body).unwrap();
        }
        let quiet = "cd a && ./deploy.sh > log; cd ../b && ./deploy.sh";
        assert_eq!(verdict(&dir, quiet).0, Outcome::Allow);
        assert_eq!(verdict(&dir, "cd b && ./deploy.sh").0, Outcome::Allow);
        assert_eq!(verdict(&dir, "cd a && ./deploy.sh").0, Outcome::Nudge);
    }

    #[test]
    fn a_typed_decrypt_still_blocks_beside_a_script_run() {
        let (outcome, message) = verdict(&script_dir(LEAKY), "bash probe.sh; sops -d s.yaml");
        assert_eq!(outcome, Outcome::Block);
        assert!(!message.contains("probe.sh"), "{message}");
    }

    #[test]
    fn a_listed_script_or_the_escape_silences_the_nudge() {
        let listed = repo(Some("scripts/check.sh\n"), true);
        std::fs::write(listed.path().join("scripts/check.sh"), LEAKY).unwrap();
        let run = "bash scripts/check.sh";
        // An uncommitted edit to a listed script loses the vouch.
        assert_eq!(verdict(&listed, run).0, Outcome::Nudge);
        git(listed.path(), &["commit", "-qam", "probe"]);
        assert_eq!(verdict(&listed, run).0, Outcome::Allow);

        let dir = script_dir(LEAKY);
        let input = cadence_hooks_core::test_builders::make_bash_with_cwd(
            "bash probe.sh",
            dir.path().to_str().unwrap(),
        );
        let r = SopsDecryptGuard.run_with_escape(&input, Some("1"));
        assert_eq!(r.outcome, Outcome::Allow);
        assert!(r.bypass.is_none());
    }
}
