//! Block git write operations inside an Obsidian vault unless scoped to `.claude/`.
//!
//! Enforces the single-writer git model for an Obsidian vault:
//! - A server-side backup process commits vault content.
//! - Client devices may only commit under `.claude/` (skills, settings, memory, agents).
//! - Read-only git operations, `git pull --ff-only`, and non-destructive `git push`
//!   are always allowed.
//!
//! Ported from `~/.dotfiles/private_dot_claude/hooks/executable_block-vault-git-writes.sh.tmpl`
//! (`CAM-1949`) so vault machines avoid booting Python on every `Bash` tool call.

use cadence_hooks_core::{Check, CheckResult, HookInput};
use regex::Regex;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

/// Group 1 is the whole `git` word, any path included.
const GIT_PREFIX_SRC: &str =
    r#"(?:^|[;&|`$(\s"'])(?:command\s+|env\s+|nohup\s+)?\\?((?:[\w.\-/]*/)?git)\s"#;

static OVERRIDE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)(?:^|[;&|(){}\n]|\bthen\b|\bdo\b|\belse\b)\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*CLAUDE_VAULT_GIT_OVERRIDE=1(?:\s|$)",
    )
    .expect("valid override regex")
});

static HEREDOC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<<-?\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?"#).expect("valid heredoc regex")
});

static GIT_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(GIT_PREFIX_SRC).expect("valid git prefix regex"));

static GIT_INVOKE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&GIT_PREFIX_SRC.replace(r"git)\s", r"git)\s+")).expect("valid git invoke regex")
});

static CD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)(?:^|[;&|(){}\n]|\bthen\b|\bdo\b|\belse\b)\s*(?:cd|pushd)\s+(?:-{1,2}[A-Za-z]*\s+)*((?:"(?:\\.|[^"])*"|'[^']*'|(?:\\.|[^\s;&|)}])+))"#,
    )
    .expect("valid cd regex")
});

static SCOPE_CLOSER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[)}]|\bpopd\b").expect("valid scope closer regex"));

static ENV_DIR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:GIT_DIR|GIT_WORK_TREE)=((?:"(?:\\.|[^"])*"|'[^']*'|(?:\\.|[^\s;&|])+))"#)
        .expect("valid env dir regex")
});

static READ_ONLY_VERBS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "status",
        "log",
        "diff",
        "show",
        "ls-files",
        "ls-tree",
        "ls-remote",
        "blame",
        "rev-parse",
        "rev-list",
        "describe",
        "reflog",
        "shortlog",
        "for-each-ref",
        "cat-file",
        "grep",
        "name-rev",
        "annotate",
        "verify-commit",
        "verify-tag",
        "whatchanged",
        "var",
        "help",
        "version",
        "show-ref",
        "merge-base",
        "diff-tree",
        "diff-index",
        "diff-files",
        "check-ignore",
        "check-attr",
        "count-objects",
        "fsck",
        "range-diff",
        "cherry",
        "show-branch",
        "patch-id",
        "interpret-trailers",
        "request-pull",
        "column",
        // Not `archive`: `git archive -o` writes archive files to disk.
        // Not `difftool`: `--dir-diff` can copy edited files back into the
        // work tree, and `--extcmd` runs any tool.
    ]
    .into_iter()
    .collect()
});

static WRITE_VERBS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "add",
        "rm",
        "mv",
        "commit",
        "amend",
        "reset",
        "restore",
        "checkout",
        "switch",
        "stash",
        "rebase",
        "merge",
        "cherry-pick",
        "revert",
        "apply",
        "am",
        "format-patch",
        "clean",
        "gc",
        "prune",
        "repack",
        "filter-branch",
        "filter-repo",
        "update-index",
        "update-ref",
        "symbolic-ref",
        "notes",
        "worktree",
        "init",
        "clone",
        "submodule",
        "lfs",
        "bisect",
        "checkout-index",
        "sparse-checkout",
        "read-tree",
        "fast-import",
        "send-pack",
        "hash-object",
        "write-tree",
        "commit-tree",
        "mktree",
        "stripspace",
        "replace",
        "unpack-objects",
        "index-pack",
        "instaweb",
        "credential",
    ]
    .into_iter()
    .collect()
});

static VALUE_FLAGS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "-m",
        "-F",
        "-C",
        "-c",
        "-o",
        "-S",
        "-X",
        "--message",
        "--file",
        "--author",
        "--date",
        "--cleanup",
        "--fixup",
        "--squash",
        "--gpg-sign",
        "--strategy",
        "--strategy-option",
        "--into-name",
        "--source",
        "--onto",
        "--exec",
        "--ref",
    ]
    .into_iter()
    .collect()
});

static TERMINATING_FLAGS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "-m",
        "-F",
        "--message",
        "--file",
        "-c",
        "-C",
        "--reuse-message",
        "--reedit-message",
        "--squash",
        "--fixup",
    ]
    .into_iter()
    .collect()
});

static GLOBAL_VALUE_FLAGS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--exec-path",
        "--config-env",
        "--super-prefix",
    ]
    .into_iter()
    .collect()
});

static BRANCH_LISTING_FLAGS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "-l",
        "--list",
        "--contains",
        "--no-contains",
        "--merged",
        "--no-merged",
        "--points-at",
        "--sort",
        "--format",
        "-v",
        "-vv",
        "--verbose",
        "-a",
        "--all",
        "-r",
        "--remotes",
        "--show-current",
    ]
    .into_iter()
    .collect()
});

static TAG_LISTING_FLAGS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "-l",
        "--list",
        "--contains",
        "--no-contains",
        "--merged",
        "--no-merged",
        "--points-at",
        "--sort",
        "--format",
        "-n",
    ]
    .into_iter()
    .collect()
});

/// The first positional word of a `git config` call, skipping options and the
/// values of the options that take one (`--file F get x` reads `get`).
fn config_subcommand(args: &[String]) -> Option<&str> {
    let mut iter = args.iter();
    while let Some(tok) = iter.next() {
        if tok == "--" {
            return iter.next().map(String::as_str);
        }
        if tok.starts_with('-') {
            if !tok.contains('=')
                && matches!(
                    tok.as_str(),
                    "-f" | "--file" | "--blob" | "--type" | "--default" | "--comment" | "--value"
                )
            {
                iter.next();
            }
            continue;
        }
        return Some(tok.as_str());
    }
    None
}

fn read_only_subcommands(verb: &str) -> Option<&'static [&'static str]> {
    match verb {
        "stash" => Some(&["list", "show"]),
        "submodule" => Some(&["status", "summary"]),
        "worktree" => Some(&["list"]),
        "notes" => Some(&["list", "show"]),
        "lfs" => Some(&["ls-files", "status", "env", "version"]),
        "bisect" => Some(&["log", "view"]),
        _ => None,
    }
}

/// Strip terminated heredoc bodies so literal `git` text inside `<<EOF ... EOF`
/// is not misread as a local git command. Unterminated heredocs are kept intact
/// so a real command on a later line cannot be hidden. The end marker stays, on
/// a line of its own: [`git_word_is_call`] pairs each opener with the next
/// matching end line, so an opener left without one would run on to a later
/// heredoc's end and hide every command between them.
fn strip_heredocs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pos = 0;

    while let Some(caps) = HEREDOC_RE.captures(&s[pos..]) {
        let m = caps.get(0).expect("group 0");
        let abs_start = pos + m.start();
        let abs_end = pos + m.end();

        // If `<<EOF` sits inside a quoted string on its own line (odd quote
        // count before the opener), it is literal text, not a heredoc opener.
        let line_start = s[..abs_start].rfind('\n').map_or(0, |i| i + 1);
        let prefix = &s[line_start..abs_start];
        let (dq, sq) = count_unescaped_quotes(prefix);
        if dq % 2 == 1 || sq % 2 == 1 {
            out.push_str(&s[pos..abs_end]);
            pos = abs_end;
            continue;
        }

        let marker = caps.get(1).expect("marker").as_str();
        let Some(rel_nl) = s[abs_end..].find('\n') else {
            out.push_str(&s[pos..]);
            pos = s.len();
            break;
        };
        let body_start = abs_end + rel_nl + 1;
        out.push_str(&s[pos..body_start]);

        // Scan lines after body_start for `^[ \t]*<marker>[ \t]*$`.
        let mut cursor = body_start;
        let mut closed_at = None;
        while cursor < s.len() {
            let line_end = s[cursor..].find('\n').map_or(s.len(), |rel| cursor + rel);
            let line = &s[cursor..line_end];
            if line.trim_matches(|c| c == ' ' || c == '\t') == marker {
                closed_at = Some(line_end);
                break;
            }
            if line_end == s.len() {
                break;
            }
            cursor = line_end + 1;
        }

        match closed_at {
            Some(end) => {
                out.push_str(marker);
                pos = end;
            }
            None => {
                // Unterminated heredoc: keep remainder so later lines stay visible.
                out.push_str(&s[body_start..]);
                pos = s.len();
                break;
            }
        }
    }

    if pos < s.len() {
        out.push_str(&s[pos..]);
    }
    out
}

fn count_unescaped_quotes(s: &str) -> (usize, usize) {
    let mut dq = 0;
    let mut sq = 0;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let _ = chars.next();
            }
            '"' => dq += 1,
            '\'' => sq += 1,
            _ => {}
        }
    }
    (dq, sq)
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            } else {
                out.push('\\');
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn expand_tilde(s: &str) -> String {
    if s == "~" {
        return home_dir().unwrap_or_else(|| "~".to_string());
    }
    if let Some(rest) = s.strip_prefix("~/")
        && let Some(home) = home_dir()
    {
        return format!("{}/{}", home.trim_end_matches('/'), rest);
    }
    s.to_string()
}

fn home_dir() -> Option<String> {
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var("USERPROFILE").ok().filter(|h| !h.is_empty()))
}

fn expand_env_vars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(close) = s[i + 2..].find('}') {
                    let var = &s[i + 2..i + 2 + close];
                    if !var.is_empty()
                        && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        if let Ok(val) = std::env::var(var) {
                            out.push_str(&val);
                        } else {
                            out.push_str(&s[i..=i + 2 + close]);
                        }
                        i = i + 2 + close + 1;
                        continue;
                    }
                }
            } else if i + 1 < bytes.len()
                && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
            {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let var = &s[start..end];
                if let Ok(val) = std::env::var(var) {
                    out.push_str(&val);
                } else {
                    out.push_str(&s[i..end]);
                }
                i = end;
                continue;
            }
        }
        let ch = s[i..].chars().next().expect("valid utf8");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn lexical_normpath(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(c) => out.push(c),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Resolve symlinks on the longest existing prefix of `path`, mirroring
/// Python's `os.path.realpath(os.path.normpath(path))` (which resolves symlinks
/// even when the final path component does not exist yet).
fn realpath_best_effort(path: &Path) -> PathBuf {
    let norm = lexical_normpath(path);
    if let Ok(canon) = std::fs::canonicalize(&norm) {
        return canon;
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = norm.as_path();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(canon) = std::fs::canonicalize(parent) {
            let mut full = canon;
            for seg in tail.into_iter().rev() {
                full.push(seg);
            }
            return full;
        }
        cur = parent;
    }
    norm
}

fn resolve_path(raw: &str, base: &str) -> Result<String, &'static str> {
    if raw.contains('\0') || base.contains('\0') {
        return Err("NUL byte in path");
    }
    let stripped = unescape(raw.trim())
        .trim_matches(|c| c == '"' || c == '\'')
        .to_string();
    let expanded = expand_tilde(&expand_env_vars(&stripped));
    let p = PathBuf::from(&expanded);
    let joined = if p.is_absolute() {
        p
    } else {
        let base_p = if base.is_empty() { "/" } else { base };
        Path::new(base_p).join(p)
    };
    Ok(realpath_best_effort(&joined).to_string_lossy().into_owned())
}

#[cfg(unix)]
fn file_ident(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn file_ident(_path: &str) -> Option<(u64, u64)> {
    None
}

fn is_path_under_casefold(path: &str, root: &str) -> bool {
    let p = path.to_lowercase();
    let r = root.to_lowercase();
    if p == r {
        return true;
    }
    let sep = std::path::MAIN_SEPARATOR;
    let prefix = format!("{}{}", r.trim_end_matches(sep), sep);
    p.starts_with(&prefix)
}

fn in_vault(path: &str, vault_real: &str, vault_id: Option<(u64, u64)>) -> bool {
    if let Some(vid) = vault_id {
        let mut probe = PathBuf::from(path);
        for _ in 0..64 {
            if let Some(s) = probe.to_str()
                && file_ident(s) == Some(vid)
            {
                return true;
            }
            let Some(parent) = probe.parent() else {
                break;
            };
            if parent == probe {
                break;
            }
            probe = parent.to_path_buf();
        }
    }
    is_path_under_casefold(path, vault_real)
}

/// Programs that run a quoted argument as shell code, so a `git` inside that
/// quote is still a git call.
const SHELL_RUNNERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "mksh",
    "ash",
    "fish",
    "csh",
    "tcsh",
    "eval",
    "ssh",
    "su",
    "runuser",
    "script",
    "watch",
    "xargs",
    "parallel",
    "nix-shell",
    "tmux",
    "screen",
];

/// Commands that run the command after them, so a path-spelled git
/// (`/usr/bin/git`) behind one is still in command position.
const COMMAND_PREFIXES: &[&str] = &[
    "command",
    "builtin",
    "env",
    "nohup",
    "sudo",
    "doas",
    "exec",
    "time",
    "xargs",
    "nice",
    "ionice",
    "stdbuf",
    "timeout",
    "flock",
    "chronic",
    "caffeinate",
    "then",
    "do",
    "else",
    "if",
    "while",
    "until",
    "!",
];

/// Whether a `#` right after `prev` starts a comment: at the start of the
/// text, or after a blank, a newline or an operator. A brace is neither, so
/// `${#files[@]}` counts an array and `${name}#1` is one word (#1962).
fn comment_can_follow(prev: Option<u8>) -> bool {
    prev.is_none_or(|b| {
        matches!(
            b,
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'`'
        )
    })
}

fn word_base(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

fn is_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && !name.starts_with(|c: char| c.is_ascii_digit())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

/// Decide whether the `git` word starting at `word_start` is a git call the
/// guard should judge (#1920).
///
/// Inside a quoted string, it is judged only when the command holding the
/// quote is a shell runner (`bash -c "git push"`); otherwise it is text, as in
/// `grep "git commit" notes/`. A quote that never closes is judged as before.
/// Inside a `#` comment or a terminated heredoc body it is text, unless a
/// shell runner reads the heredoc (`bash <<EOF`). Outside quotes, a bare `git`
/// is judged wherever it stands, as before, and so is an absolute path
/// (`/usr/bin/git`, as behind `find -exec` or `perl -e 'exec @ARGV'`); a
/// relative path-spelled one (`Tech/git`) only when it is the command word or
/// follows a runner prefix such as `sudo`, so `ls Tech/git` is not read as git.
fn git_word_is_call(s: &str, word_start: usize, path_spelled: bool) -> bool {
    enum Frame {
        Code {
            closer: Option<u8>,
            words: Vec<String>,
            cur: String,
            in_word: bool,
        },
        Single,
        Double,
        /// Inside `${ … }`, where a `#` never starts a comment.
        Expansion,
    }
    struct Heredoc {
        marker: String,
        strip_tabs: bool,
        runner: bool,
    }
    fn code(closer: Option<u8>) -> Frame {
        Frame::Code {
            closer,
            words: Vec::new(),
            cur: String::new(),
            in_word: false,
        }
    }
    fn has_runner(words: &[String], cur: &str) -> bool {
        words
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(cur))
            .any(|w| SHELL_RUNNERS.contains(&word_base(w)))
    }
    /// The end of the terminator line of a heredoc whose body starts at
    /// `body_start`, or `None` when it is never terminated.
    fn heredoc_end(s: &str, body_start: usize, doc: &Heredoc) -> Option<usize> {
        let mut cursor = body_start;
        while cursor <= s.len() {
            let line_end = s[cursor..].find('\n').map_or(s.len(), |rel| cursor + rel);
            let line = &s[cursor..line_end];
            let line = if doc.strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if line.trim_end_matches([' ', '\t', '\r']) == doc.marker {
                return Some(line_end);
            }
            if line_end == s.len() {
                return None;
            }
            cursor = line_end + 1;
        }
        None
    }

    let bytes = s.as_bytes();
    let mut stack: Vec<Frame> = vec![code(None)];
    let mut pending: Vec<Heredoc> = Vec::new();
    // Set once the scan passes `word_start` inside a quote that, closed,
    // makes the word text: the stack depth of that quote.
    let mut text_in_quote_at: Option<usize> = None;
    let mut i = 0;
    while i < bytes.len() {
        if i == word_start && text_in_quote_at.is_none() {
            match stack.last().expect("root frame") {
                Frame::Single | Frame::Double => {
                    let runner = stack.iter().rev().find_map(|f| match f {
                        Frame::Code { words, cur, .. } => Some(has_runner(words, cur)),
                        _ => None,
                    });
                    if runner.unwrap_or(true) {
                        return true;
                    }
                    text_in_quote_at = Some(stack.len());
                }
                Frame::Expansion => {
                    return !path_spelled || s[word_start..].starts_with('/');
                }
                Frame::Code { words, .. } => {
                    return !path_spelled
                        || s[word_start..].starts_with('/')
                        || words
                            .iter()
                            .find(|w| !is_assignment(w))
                            .is_none_or(|w| COMMAND_PREFIXES.contains(&word_base(w)));
                }
            }
        }
        if let Some(depth) = text_in_quote_at
            && stack.len() < depth
        {
            // The quote holding the word closed: the word was text.
            return false;
        }
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        match stack.last_mut().expect("root frame") {
            Frame::Single => {
                if b == b'\'' {
                    stack.pop();
                }
            }
            Frame::Expansion => match b {
                b'\\' => i += 1,
                b'}' => {
                    stack.pop();
                }
                b'\'' => stack.push(Frame::Single),
                b'"' => stack.push(Frame::Double),
                b'`' => stack.push(code(Some(b'`'))),
                b'$' if next == Some(b'(') => {
                    i += 1;
                    stack.push(code(Some(b')')));
                }
                b'$' if next == Some(b'{') => {
                    i += 1;
                    stack.push(Frame::Expansion);
                }
                _ => {}
            },
            Frame::Double => {
                if b == b'\\' {
                    i += 1;
                } else if b == b'"' {
                    stack.pop();
                } else if b == b'$' && next == Some(b'(') {
                    i += 1;
                    stack.push(code(Some(b')')));
                } else if b == b'`' {
                    stack.push(code(Some(b'`')));
                }
            }
            Frame::Code {
                closer,
                words,
                cur,
                in_word,
            } => {
                let end_word = |words: &mut Vec<String>, cur: &mut String, in_word: &mut bool| {
                    if *in_word {
                        words.push(std::mem::take(cur));
                        *in_word = false;
                    }
                };
                match b {
                    b'\\' => {
                        if let Some(n) = next {
                            cur.push(n as char);
                            *in_word = true;
                            i += 1;
                        }
                    }
                    b'#' if !*in_word && comment_can_follow(i.checked_sub(1).map(|p| bytes[p])) => {
                        // A comment runs to the end of the line; a `git` in
                        // it ran nothing.
                        let line_end = s[i..].find('\n').map_or(s.len(), |rel| i + rel);
                        if (i..line_end).contains(&word_start) && text_in_quote_at.is_none() {
                            return false;
                        }
                        i = line_end;
                        continue;
                    }
                    b'<' if next == Some(b'<') && bytes.get(i + 2) != Some(&b'<') => {
                        end_word(words, cur, in_word);
                        let mut j = i + 2;
                        let strip_tabs = bytes.get(j) == Some(&b'-');
                        if strip_tabs {
                            j += 1;
                        }
                        while matches!(bytes.get(j), Some(b' ' | b'\t')) {
                            j += 1;
                        }
                        let mut marker = String::new();
                        while let Some(&c) = bytes.get(j) {
                            match c {
                                b'\'' | b'"' => {
                                    let close = s[j + 1..].find(c as char).map(|r| j + 1 + r);
                                    let Some(close) = close else { break };
                                    marker.push_str(&s[j + 1..close]);
                                    j = close + 1;
                                }
                                b'\\' => j += 1,
                                c if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' => {
                                    marker.push(c as char);
                                    j += 1;
                                }
                                _ => break,
                            }
                        }
                        if !marker.is_empty() {
                            pending.push(Heredoc {
                                marker,
                                strip_tabs,
                                runner: has_runner(words, cur),
                            });
                        }
                        i = j;
                        continue;
                    }
                    b'\n' if !pending.is_empty() => {
                        end_word(words, cur, in_word);
                        words.clear();
                        let mut body_start = i + 1;
                        for doc in std::mem::take(&mut pending) {
                            let Some(end) = heredoc_end(s, body_start, &doc) else {
                                // Unterminated: scan the rest as code, so a
                                // real command on a later line stays visible.
                                break;
                            };
                            if (body_start..end).contains(&word_start) && text_in_quote_at.is_none()
                            {
                                return doc.runner;
                            }
                            body_start = (end + 1).min(s.len());
                        }
                        i = body_start;
                        continue;
                    }
                    b'\'' => {
                        *in_word = true;
                        stack.push(Frame::Single);
                    }
                    b'"' => {
                        *in_word = true;
                        stack.push(Frame::Double);
                    }
                    b'$' if next == Some(b'(') => {
                        *in_word = true;
                        i += 1;
                        stack.push(code(Some(b')')));
                    }
                    b'$' if next == Some(b'{') => {
                        // Ends the words before it, as a bare `{` does.
                        *in_word = true;
                        end_word(words, cur, in_word);
                        words.clear();
                        i += 1;
                        stack.push(Frame::Expansion);
                    }
                    b'`' if *closer == Some(b'`') => {
                        stack.pop();
                    }
                    b'`' => {
                        *in_word = true;
                        stack.push(code(Some(b'`')));
                    }
                    b')' if *closer == Some(b')') => {
                        stack.pop();
                    }
                    b';' | b'&' | b'|' | b'(' | b')' | b'{' | b'}' | b'\n' => {
                        end_word(words, cur, in_word);
                        words.clear();
                    }
                    b' ' | b'\t' | b'\r' => end_word(words, cur, in_word),
                    _ => {
                        cur.push(b as char);
                        *in_word = true;
                    }
                }
            }
        }
        i += 1;
    }
    // Reached the end. A word inside a quote that closed was returned above;
    // one inside a quote still open at the end is judged, as before.
    match text_in_quote_at {
        Some(depth) => stack.len() >= depth,
        None => true,
    }
}

fn invocation_tail(s: &str, start: usize) -> &str {
    let bytes = s.as_bytes();
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if matches!(b, b';' | b'&' | b'|' | b'`' | b')' | b'\n') {
            break;
        }
        i += 1;
    }
    &s[start..i]
}

fn split_tokens(s: &str) -> (Vec<String>, bool) {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars().peekable();

    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if q == '\'' {
                if c == '\'' {
                    quote = None;
                } else {
                    cur.push(c);
                }
            } else if c == '\\' {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                        chars.next();
                        cur.push(next);
                    } else {
                        cur.push('\\');
                    }
                } else {
                    return (s.split_whitespace().map(String::from).collect(), false);
                }
            } else if c == '"' {
                quote = None;
            } else {
                cur.push(c);
            }
        } else {
            match c {
                ' ' | '\t' | '\r' | '\n' => {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                }
                '\'' | '"' => {
                    quote = Some(c);
                    in_token = true;
                }
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                        in_token = true;
                    } else {
                        return (s.split_whitespace().map(String::from).collect(), false);
                    }
                }
                _ => {
                    cur.push(c);
                    in_token = true;
                }
            }
        }
    }

    if quote.is_some() {
        return (s.split_whitespace().map(String::from).collect(), false);
    }
    if in_token {
        tokens.push(cur);
    }
    (tokens, true)
}

/// Core judgement function, parameterized by `vault_path` for hermetic testing.
pub fn judge(input: &HookInput, vault_path: &str) -> CheckResult {
    if vault_path.is_empty() || input.tool_name.as_deref() != Some("Bash") {
        return CheckResult::allow();
    }

    let Some(command) = input.command() else {
        return CheckResult::allow();
    };
    if command.is_empty() || !command.contains("git") {
        return CheckResult::allow();
    }

    let scrubbed_owned;
    let scrubbed: &str = if command.contains("<<") {
        scrubbed_owned = strip_heredocs(command);
        &scrubbed_owned
    } else {
        command
    };

    if scrubbed.contains("CLAUDE_VAULT_GIT_OVERRIDE=1")
        && OVERRIDE_RE.find_iter(scrubbed).any(|m| {
            let (dq, sq) = count_unescaped_quotes(&scrubbed[..m.start()]);
            dq % 2 == 0 && sq % 2 == 0
        })
    {
        return CheckResult::allow();
    }

    if !GIT_PREFIX_RE.is_match(scrubbed) {
        return CheckResult::allow();
    }

    let session_cwd_raw = input.cwd.as_deref().unwrap_or("/");
    let Ok(vault_real) = resolve_path(vault_path, "/") else {
        return CheckResult::block(
            "BLOCKED: vault git guard failed to resolve vault path (invalid path).".to_string(),
        );
    };
    let Ok(session_cwd) = resolve_path(session_cwd_raw, "/") else {
        return CheckResult::block(
            "BLOCKED: vault git guard failed to resolve session cwd (invalid path).".to_string(),
        );
    };
    let vault_id = file_ident(&vault_real);
    let claude_root = Path::new(&vault_real)
        .join(".claude")
        .to_string_lossy()
        .into_owned();
    let claude_id = file_ident(&claude_root);

    let cd_events: Vec<(usize, &str)> = CD_RE
        .captures_iter(scrubbed)
        .filter_map(|c| c.get(1).map(|m| (m.start(), m.as_str())))
        .collect();
    let env_targets: Vec<&str> = ENV_DIR_RE
        .captures_iter(scrubbed)
        .filter_map(|c| c.get(1).map(|m| m.as_str()))
        .collect();

    let in_vault_at = |offset: usize| -> Result<bool, &'static str> {
        let mut state = in_vault(&session_cwd, &vault_real, vault_id);
        let mut cur = session_cwd.clone();
        for &(pos, target) in &cd_events {
            if pos >= offset {
                break;
            }
            if target.contains('$') || target.contains('`') {
                let probe = resolve_path(target, &cur)?;
                if in_vault(&probe, &vault_real, vault_id) {
                    state = true;
                    cur = probe;
                }
                continue;
            }
            let resolved = resolve_path(target, &cur)?;
            if in_vault(&resolved, &vault_real, vault_id) {
                state = true;
                cur = resolved;
                continue;
            }
            if SCOPE_CLOSER_RE.is_match(&scrubbed[pos..offset]) {
                continue;
            }
            state = false;
            cur = resolved;
        }
        Ok(state)
    };

    let cwd_at = |offset: usize| -> Result<String, &'static str> {
        let mut cur = session_cwd.clone();
        for &(pos, target) in &cd_events {
            if pos >= offset {
                break;
            }
            cur = resolve_path(target, &cur)?;
        }
        Ok(cur)
    };

    let mut violations: Vec<(String, String)> = Vec::new();

    for caps in GIT_INVOKE_RE.captures_iter(scrubbed) {
        let m = caps.get(0).expect("group 0");
        let word = caps.get(1).expect("match holds the git word");
        if !git_word_is_call(scrubbed, word.start(), word.as_str() != "git") {
            continue;
        }

        let tail = invocation_tail(scrubbed, m.end()).trim();
        if tail.is_empty() {
            continue;
        }

        let (tokens, quoted_ok) = split_tokens(tail);
        let Ok(base_cwd) = cwd_at(m.start()) else {
            return CheckResult::block(
                "BLOCKED: vault git guard failed to resolve cd path.".to_string(),
            );
        };

        let mut cd_flags: Vec<&str> = Vec::new();
        let mut tree_flags: Vec<&str> = Vec::new();
        let mut i = 0;
        while i < tokens.len() && tokens[i].starts_with('-') {
            let tok = tokens[i].as_str();
            let (name, inline) = match tok.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (tok, None),
            };
            if GLOBAL_VALUE_FLAGS.contains(name) {
                let value = if let Some(v) = inline {
                    i += 1;
                    v
                } else {
                    let v = tokens.get(i + 1).map(String::as_str).unwrap_or("");
                    i += 2;
                    v
                };
                if !value.is_empty() {
                    if name == "-C" {
                        cd_flags.push(value);
                    } else if matches!(name, "--work-tree" | "--git-dir") {
                        tree_flags.push(value);
                    }
                }
                continue;
            }
            i += 1;
        }

        if i >= tokens.len() {
            continue;
        }

        let verb = tokens[i].as_str();
        let arg_tokens = &tokens[i + 1..];
        let args = arg_tokens.join(" ");

        let mut op_cwd = base_cwd.clone();
        for d in &cd_flags {
            match resolve_path(d, &op_cwd) {
                Ok(r) => op_cwd = r,
                Err(_) => {
                    return CheckResult::block(
                        "BLOCKED: vault git guard failed to resolve -C path.".to_string(),
                    );
                }
            }
        }

        let mut cwd_is_vault = match in_vault_at(m.start()) {
            Ok(v) => v,
            Err(_) => {
                return CheckResult::block(
                    "BLOCKED: vault git guard failed to resolve working directory.".to_string(),
                );
            }
        };
        if !cd_flags.is_empty() {
            cwd_is_vault = in_vault(&op_cwd, &vault_real, vault_id);
        }

        let mut redirect_in_vault = false;
        for d in &tree_flags {
            let Ok(r) = resolve_path(d, &op_cwd) else {
                return CheckResult::block(
                    "BLOCKED: vault git guard failed to resolve git-dir/work-tree path."
                        .to_string(),
                );
            };
            if in_vault(&r, &vault_real, vault_id) {
                redirect_in_vault = true;
            }
        }
        for d in &env_targets {
            let Ok(r) = resolve_path(d, &base_cwd) else {
                return CheckResult::block(
                    "BLOCKED: vault git guard failed to resolve GIT_DIR/GIT_WORK_TREE path."
                        .to_string(),
                );
            };
            if in_vault(&r, &vault_real, vault_id) {
                redirect_in_vault = true;
            }
        }

        if !cwd_is_vault && !redirect_in_vault {
            continue;
        }

        if verb.starts_with('-') || READ_ONLY_VERBS.contains(verb) {
            continue;
        }

        if let Some(subs) = read_only_subcommands(verb) {
            let first = arg_tokens.iter().find(|t| !t.starts_with('-'));
            match first {
                None if verb != "stash" => continue,
                Some(sub) if subs.contains(&sub.as_str()) => continue,
                _ => {}
            }
        }

        if verb == "fetch" {
            if arg_tokens
                .iter()
                .any(|t| !t.starts_with('-') && t.contains(':'))
            {
                violations.push(("fetch (refspec writes a local ref)".to_string(), args));
            }
            continue;
        }

        if verb == "pull" {
            if arg_tokens.iter().any(|t| t == "--ff-only") {
                continue;
            }
            violations.push(("pull (non-ff-only)".to_string(), args));
            continue;
        }

        if verb == "push" {
            let destructive = arg_tokens.iter().any(|t| {
                matches!(
                    t.as_str(),
                    "--force" | "-f" | "--force-with-lease" | "--delete" | "-d" | "--mirror"
                )
            });
            let refspec_destructive = arg_tokens
                .iter()
                .any(|t| !t.starts_with('-') && (t.starts_with('+') || t.starts_with(':')));
            if destructive || refspec_destructive {
                let marks = arg_tokens
                    .iter()
                    .filter(|t| t.starts_with('-') || t.starts_with('+') || t.starts_with(':'))
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ");
                violations.push((format!("push ({marks})"), args));
            }
            continue;
        }

        if matches!(verb, "branch" | "tag") {
            if arg_tokens.iter().any(|t| {
                matches!(
                    t.as_str(),
                    "-d" | "-D" | "-m" | "-M" | "-f" | "-F" | "--delete" | "--move" | "--force"
                )
            }) {
                violations.push((format!("{verb} (destructive)"), args));
                continue;
            }
            let listing_set = if verb == "branch" {
                &*BRANCH_LISTING_FLAGS
            } else {
                &*TAG_LISTING_FLAGS
            };
            let listing = arg_tokens.iter().any(|t| {
                let name = t.split_once('=').map_or(t.as_str(), |(n, _)| n);
                listing_set.contains(name)
            });
            let has_positional = arg_tokens.iter().any(|t| !t.starts_with('-'));
            if has_positional && !listing {
                violations.push((format!("{verb} (creates a ref)"), args));
            }
            continue;
        }

        if verb == "remote" {
            if let Some(first) = arg_tokens.first()
                && matches!(
                    first.as_str(),
                    "add"
                        | "remove"
                        | "rm"
                        | "rename"
                        | "set-url"
                        | "set-head"
                        | "set-branches"
                        | "prune"
                        | "update"
                )
            {
                violations.push((format!("remote {first}"), args));
            }
            continue;
        }

        if verb == "config" {
            if arg_tokens
                .iter()
                .any(|t| t.starts_with("--get") || t == "--list" || t == "-l")
            {
                continue;
            }
            // git 2.46+ subcommand form: `git config get <key>`, `git config list`.
            if config_subcommand(arg_tokens).is_some_and(|sub| matches!(sub, "get" | "list")) {
                continue;
            }
            if arg_tokens.iter().any(|t| {
                matches!(
                    t.as_str(),
                    "--unset"
                        | "--unset-all"
                        | "--add"
                        | "--replace-all"
                        | "--rename-section"
                        | "--remove-section"
                        | "--edit"
                        | "-e"
                )
            }) {
                violations.push(("config (write)".to_string(), args));
                continue;
            }
            let positional_count = arg_tokens.iter().filter(|t| !t.starts_with('-')).count();
            if positional_count >= 2 {
                violations.push(("config (write)".to_string(), args));
            }
            continue;
        }

        if WRITE_VERBS.contains(verb) {
            let slice = match arg_tokens.iter().position(|t| t == "--") {
                Some(idx) => &arg_tokens[idx + 1..],
                None => arg_tokens,
            };

            let mut path_tokens: Vec<&str> = Vec::new();
            let mut skip_next = false;
            for tok in slice {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if tok == "--" {
                    continue;
                }
                if !quoted_ok {
                    let name = tok.split_once('=').map_or(tok.as_str(), |(n, _)| n);
                    if TERMINATING_FLAGS.contains(tok.as_str()) || TERMINATING_FLAGS.contains(name)
                    {
                        break;
                    }
                }
                if tok.starts_with('-') {
                    if !tok.contains('=') && VALUE_FLAGS.contains(tok.as_str()) {
                        skip_next = true;
                    }
                    continue;
                }
                path_tokens.push(tok.as_str());
            }

            if !path_tokens.is_empty()
                && matches!(verb, "stash" | "submodule" | "worktree" | "notes" | "lfs")
            {
                path_tokens.remove(0);
            }

            if matches!(verb, "reset" | "checkout" | "restore" | "switch")
                && path_tokens.len() > 1
                && let Ok(first_resolved) = resolve_path(path_tokens[0], &op_cwd)
                && !Path::new(&first_resolved).exists()
            {
                path_tokens.remove(0);
            }

            let all_claude = !path_tokens.is_empty()
                && path_tokens.iter().all(|tok| {
                    resolve_path(tok, &op_cwd)
                        .map(|r| in_vault(&r, &claude_root, claude_id))
                        .unwrap_or(false)
                });
            if all_claude {
                continue;
            }

            violations.push((verb.to_string(), args));
            continue;
        }

        violations.push((format!("{verb} (unrecognised verb in vault)"), args));
    }

    if violations.is_empty() {
        return CheckResult::allow();
    }

    let mut msg = vec![
        "BLOCKED: vault git write op detected.".to_string(),
        String::new(),
        "The Obsidian vault uses a single-writer git model:".to_string(),
        "  - Server backup commits ALL vault content".to_string(),
        "  - Client devices commit ONLY .claude/ (skills, settings, memory)".to_string(),
        String::new(),
        "Detected:".to_string(),
    ];
    for (label, args) in &violations {
        let mut snippet = format!("git {label} {args}").trim().to_string();
        if snippet.chars().count() > 140 {
            snippet = snippet.chars().take(137).collect::<String>();
            snippet.push_str("...");
        }
        msg.push(format!("  - {snippet}"));
    }
    msg.extend([
        String::new(),
        "Instead:".to_string(),
        "  - Vault content: edit on disk; Obsidian Sync propagates to server.".to_string(),
        "  - .claude/ only: scope paths explicitly, e.g.".to_string(),
        "      git add .claude/memory/foo.md".to_string(),
        "      git commit .claude/path".to_string(),
        "  - State inspection: git status / git log are always allowed.".to_string(),
        "  - Update from origin: git pull --ff-only is allowed.".to_string(),
        String::new(),
        "Override (rare, only with explicit user authorisation):".to_string(),
        "  CLAUDE_VAULT_GIT_OVERRIDE=1 <git command>".to_string(),
    ]);

    CheckResult::block(msg.join("\n"))
}

/// Blocks git write operations inside an Obsidian vault unless scoped to `.claude/`.
#[derive(Debug, Default, Clone)]
pub struct ObsidianVaultGitGuard {
    /// Explicit vault root from `--vault <PATH>` or `obsidian/vault-git-guard=<PATH>`.
    /// Overrides `OBSIDIAN_VAULT` when non-empty.
    pub vault_path: Option<String>,
}

impl ObsidianVaultGitGuard {
    pub fn new(vault_path: Option<String>) -> Self {
        Self { vault_path }
    }

    /// Resolve the active vault root:
    /// 1. Explicit `--vault` / `group` `=<PATH>` option when non-empty.
    /// 2. `OBSIDIAN_VAULT` in process env (an explicit empty `OBSIDIAN_VAULT=""`
    ///    disables the guard cleanly without falling back to user settings).
    /// 3. `env.OBSIDIAN_VAULT` in `<claude_config_dir>/settings.{local.,}json`.
    pub fn resolved_vault(&self) -> Option<String> {
        if let Some(vault) = self.vault_path.as_deref().filter(|v| !v.is_empty()) {
            return Some(vault.to_string());
        }
        match std::env::var("OBSIDIAN_VAULT") {
            Ok(vault) if !vault.is_empty() => Some(vault),
            Ok(_) => None,
            Err(_) => cadence_hooks_core::config::user_env_flag("OBSIDIAN_VAULT")
                .filter(|v| !v.is_empty()),
        }
    }
}

impl Check for ObsidianVaultGitGuard {
    fn name(&self) -> &str {
        "obsidian-vault-git-guard"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        match self.resolved_vault() {
            Some(vault) => judge(input, &vault),
            None => CheckResult::allow(),
        }
    }

    fn fails_closed_on_parse_error(&self) -> bool {
        self.resolved_vault().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::Outcome;
    use cadence_hooks_core::test_builders::make_bash;

    fn make_bash_cwd(cmd: &str, cwd: &str) -> HookInput {
        let mut input = make_bash(cmd);
        input.cwd = Some(cwd.to_string());
        input
    }

    fn is_block(res: &CheckResult) -> bool {
        res.outcome == Outcome::Block
    }

    #[test]
    fn allows_non_git_commands() {
        let dir = std::env::temp_dir().join("vault-git-guard-unit-1");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();
        let res = judge(&make_bash_cwd("ls -la", &v), &v);
        assert!(!is_block(&res));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blocks_git_add_in_vault_and_allows_claude_scope() {
        let dir = std::env::temp_dir().join("vault-git-guard-unit-2");
        let _ = std::fs::create_dir_all(dir.join(".claude"));
        let v = dir.to_string_lossy().into_owned();

        assert!(is_block(&judge(&make_bash_cwd("git add .", &v), &v)));
        assert!(is_block(&judge(
            &make_bash_cwd("git add .claude/../note.md", &v),
            &v
        )));
        assert!(!is_block(&judge(
            &make_bash_cwd("git add .claude/memory/x.md", &v),
            &v
        )));
        assert!(!is_block(&judge(&make_bash_cwd("git status", &v), &v)));
        assert!(!is_block(&judge(
            &make_bash_cwd("git pull --ff-only", &v),
            &v
        )));
        assert!(is_block(&judge(&make_bash_cwd("git pull", &v), &v)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blocks_git_c_from_outside_vault() {
        let dir = std::env::temp_dir().join("vault-git-guard-unit-3");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();

        let cmd = format!("git -C \"{v}\" add .");
        assert!(is_block(&judge(&make_bash_cwd(&cmd, "/tmp"), &v)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn override_must_be_in_env_assignment_position() {
        let dir = std::env::temp_dir().join("vault-git-guard-unit-4");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();

        assert!(is_block(&judge(
            &make_bash_cwd("git commit -m 'CLAUDE_VAULT_GIT_OVERRIDE=1'", &v),
            &v
        )));
        assert!(!is_block(&judge(
            &make_bash_cwd("CLAUDE_VAULT_GIT_OVERRIDE=1 git add .", &v),
            &v
        )));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nul_byte_in_cwd_fails_closed() {
        let dir = std::env::temp_dir().join("vault-git-guard-unit-5");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();

        assert!(is_block(&judge(
            &make_bash_cwd("git add .", "/tmp/a\0b"),
            &v
        )));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multibyte_utf8_over_140_chars_blocks_without_panicking() {
        let dir = std::env::temp_dir().join("vault-git-guard-unit-6");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();
        let long_msg = format!("git commit -m '{}'", "—".repeat(80));
        let res = judge(&make_bash_cwd(&long_msg, &v), &v);
        assert!(is_block(&res));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_line_heredoc_does_not_drop_trailing_git_command() {
        let dir = std::env::temp_dir().join("vault-git-guard-unit-7");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();
        assert!(is_block(&judge(
            &make_bash_cwd("cat <<EOF && git add .", &v),
            &v
        )));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn override_inside_heredoc_or_multiline_quote_does_not_bypass() {
        let dir = std::env::temp_dir().join("vault-git-guard-unit-8");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();
        let heredoc = "cat <<'EOF'\nCLAUDE_VAULT_GIT_OVERRIDE=1\nEOF\ngit add .";
        assert!(is_block(&judge(&make_bash_cwd(heredoc, &v), &v)));
        let quoted = "git commit -m \"docs\nCLAUDE_VAULT_GIT_OVERRIDE=1\n\"";
        assert!(is_block(&judge(&make_bash_cwd(quoted, &v), &v)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn boolean_flags_do_not_skip_following_path_token() {
        let dir = std::env::temp_dir().join("vault-git-guard-unit-9");
        let _ = std::fs::create_dir_all(dir.join(".claude"));
        let v = dir.to_string_lossy().into_owned();
        assert!(is_block(&judge(
            &make_bash_cwd("git commit --allow-empty-message note.md .claude/foo", &v),
            &v
        )));
        assert!(!is_block(&judge(
            &make_bash_cwd("git commit --allow-empty-message .claude/foo", &v),
            &v
        )));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_only_config_is_allowed_and_archive_blocks() {
        // #1921 + CAM-3726: read-only `git config` queries change nothing,
        // whereas `git archive` (`-o <file>`) writes files and must block.
        let dir = std::env::temp_dir().join("vault-git-guard-unit-1921");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();
        for cmd in [
            "git config get user.name",
            "git config --global get user.name",
            "git config --file .git/config get core.bare",
            "git config list",
            "git config list --show-origin",
            "git config --get user.name",
        ] {
            assert!(!is_block(&judge(&make_bash_cwd(cmd, &v), &v)), "{cmd}");
        }
        for cmd in [
            "git archive HEAD -o /tmp/x.tar",
            "git archive --output=vault.zip HEAD",
            "git archive --list",
            "git config set user.name x",
            "git config user.name x",
            "git config unset user.name",
            "git config --unset user.name",
            "git config --global set user.name x",
            "git config --global unset user.name",
            "git config --file .git/config set core.bare true",
            "git config -f .git/config unset core.bare",
            "git config -- set user.name x",
            "git difftool HEAD~1",
            "git difftool --dir-diff HEAD~1",
        ] {
            assert!(is_block(&judge(&make_bash_cwd(cmd, &v), &v)), "{cmd}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quoted_git_text_and_operand_paths_are_not_git_calls() {
        // #1920: `git` in quoted text or as a `<dir>/git` operand ran no git.
        let dir = std::env::temp_dir().join("vault-git-guard-unit-1920");
        let _ = std::fs::create_dir_all(dir.join(".claude"));
        let v = dir.to_string_lossy().into_owned();
        for cmd in [
            r#"grep -rn "git commit" notes/"#,
            r#"rg "git add" ."#,
            r#"echo "remember to git pull later""#,
            "echo 'git reset --hard'",
            r#"gh issue create --title x --body "Steps: git checkout main""#,
            r#"git log --grep="git reset""#,
            r#"git add .claude/x.md && git commit -m "note that git add needs scoping" .claude/x.md"#,
            "ls Tech/git Tech/rust",
            r#"echo "$(grep 'git add' notes.md)""#,
            "git add .claude/x.md && git commit -m \"$(cat <<'EOF'\nnote: git add notes.md first\nEOF\n)\" .claude/x.md",
            "gh pr create --title x --body \"$(cat <<'EOF'\nRun git add notes.md, then git push.\nEOF\n)\"",
            "# git add . would be wrong here\nls notes",
        ] {
            assert!(!is_block(&judge(&make_bash_cwd(cmd, &v), &v)), "{cmd}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_git_calls_stay_judged_beside_the_quote_rule() {
        let dir = std::env::temp_dir().join("vault-git-guard-unit-1920b");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();
        for cmd in [
            r#"bash -c "git add .""#,
            "sh -c 'git commit -am wip'",
            r#"echo "$(git add .)""#,
            "echo `git add .`",
            "/usr/bin/git add .",
            "FOO=1 /usr/bin/git add .",
            "sudo -u me /usr/bin/git add .",
            "ls && /usr/bin/git add .",
            "xargs git add < list",
            r#"grep -q x f && git commit -m "git add" ."#,
            "# Don't wait\ngit add .",
            "git add .claude/x.md && git commit -m \"$(cat <<'EOF'\ndon't forget\nEOF\n)\" .claude/x.md && git pull",
            "echo 'unclosed git add .",
            "find . -name '*.md' -exec /usr/bin/git add {} +",
            "perl -e 'alarm 60; exec @ARGV' /usr/bin/git add .",
        ] {
            assert!(is_block(&judge(&make_bash_cwd(cmd, &v), &v)), "{cmd}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hash_inside_a_word_or_expansion_is_not_a_comment() {
        // #1962: `${#files[@]}` counts an array; the rest of the line runs.
        let dir = std::env::temp_dir().join("vault-git-guard-unit-1962");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();
        for cmd in [
            "[ ${#files[@]} -gt 0 ] && git add .",
            "[[ ${#files[@]} -gt 0 ]] && git add .",
            "(( ${#files[@]} > 0 )) && git add .",
            "echo ${#name}; git commit -am wip",
            "echo ${name}#1 && git add .",
            "line=${line%% #*}; git add .",
            "x=${y/ #/}; git add .",
            "echo ${a:-${b%% #*}} && git add .",
            "echo ${a:-$(git add .)}",
            "echo ${a:-\"}\"} && git add .",
        ] {
            assert!(is_block(&judge(&make_bash_cwd(cmd, &v), &v)), "{cmd}");
        }
        // Real comments, after each kind of byte that lets one start.
        for cmd in [
            "ls # git add .",
            "ls\t# git add .",
            "ls;# git add .",
            "ls &&# git add .\nls notes",
            "ls |# git add .\ncat",
            "(# git add .\nls)",
            "(ls)# git add .",
            "[ ${#files[@]} -gt 0 ] && ls # then git add .",
            "echo ${line%% #*} # then git add .",
            // A folder named `git` in a default is text, not a call.
            "ls ${DIR:-my notes/git stuff}",
            "x=${T:-see Tech/git notes}",
        ] {
            assert!(!is_block(&judge(&make_bash_cwd(cmd, &v), &v)), "{cmd}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_path_with_a_combining_accent_is_read_whole() {
        // #1962: the word's start used to land inside the accent and panic,
        // so the guard failed open.
        let dir = std::env::temp_dir().join("vault-git-guard-unit-1962b");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();
        for cmd in [
            "ls Cafe\u{301}/git x && git add .",
            "Cafe\u{301}/git add .",
            "/opt/Cafe\u{301}/git add .",
        ] {
            assert!(is_block(&judge(&make_bash_cwd(cmd, &v), &v)), "{cmd}");
        }
        // A folder named `git` is an operand, as in `ls Tech/git x`.
        for cmd in ["ls Cafe\u{301}/git x", "ls Caf\u{e9}/git x"] {
            assert!(!is_block(&judge(&make_bash_cwd(cmd, &v), &v)), "{cmd}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_between_two_heredocs_with_one_marker_is_judged() {
        // The first heredoc's end line has to survive the body strip, or its
        // opener pairs with the second one's end and hides the `git add .`.
        let dir = std::env::temp_dir().join("vault-git-guard-unit-1920c");
        let _ = std::fs::create_dir_all(dir.join(".claude"));
        let v = dir.to_string_lossy().into_owned();
        for opener in ["<<'EOF'", "<<EOF", "<<-EOF"] {
            let cmd = |add: &str| {
                format!(
                    "cat > .claude/x.md {opener}\nnote: git add notes.md\nEOF\n{add}\n\
                     git commit -m \"$(cat <<'EOF'\nadd a note\nEOF\n)\" .claude/x.md"
                )
            };
            let bad = cmd("git add .");
            assert!(is_block(&judge(&make_bash_cwd(&bad, &v), &v)), "{bad}");
            let good = cmd("git add .claude/x.md");
            assert!(!is_block(&judge(&make_bash_cwd(&good, &v), &v)), "{good}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_vault_path_arms_guard_without_env() {
        let dir = std::env::temp_dir().join("vault-git-guard-explicit");
        let _ = std::fs::create_dir_all(&dir);
        let v = dir.to_string_lossy().into_owned();
        let guard = ObsidianVaultGitGuard::new(Some(v.clone()));
        assert!(guard.fails_closed_on_parse_error());
        assert!(is_block(&guard.run(&make_bash_cwd("git add .", &v))));
        assert!(!is_block(&guard.run(&make_bash_cwd("git status", &v))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lexical_normpath_clamps_parent_at_root() {
        assert_eq!(
            lexical_normpath(Path::new("/a/../../b")),
            PathBuf::from("/b")
        );
        assert_eq!(lexical_normpath(Path::new("/..")), PathBuf::from("/"));
    }
}
