//! PreToolUse Bash nudge for shell traps that turn a failing gate green
//! (cameronsjo/cadence-hooks#1567).
//!
//! Field reports record the same six zsh/macOS shell traps recurring even when
//! documented in prose, most commonly turning a failing test, lint, merge, or
//! commit into a green exit code. Each shape has legitimate uses, so this hook
//! only nudges (`Outcome::Nudge`, exit 0 with `additionalContext`) and never
//! blocks.
//!
//! Pure text/token inspection: no subprocesses, no filesystem I/O, and no
//! command text echoed back into the nudge.

use cadence_hooks_core::shell::{
    command_word, executable_tokens, executable_tokens_marked, peel_command_runners,
    skip_git_global_options, split_segments_with_ops, strip_group_wrappers, unescape_word,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};

const NUDGE_GATE_PIPED: &str = "The pipeline's exit status is the last command's, so this gate \
    can fail and read green. Capture first: `cmd > log 2>&1; rc=$?`.";

const NUDGE_PIPESTATUS: &str =
    "The Bash tool is zsh; `${PIPESTATUS[0]}` is empty there. Capture `rc=$?` directly.";

const NUDGE_UNBRACED_MODIFIER: &str = "zsh reads `$NAME:x` as a modifier. Brace it: `${NAME}:…`.";

const NUDGE_LEADING_EQUALS: &str =
    "zsh expands a leading `=` as a command path, and the command fails. Quote it.";

const NUDGE_VAR_COMMAND: &str =
    "zsh does not word-split `$VAR`. Inline the command or use `${=VAR}`.";

const NUDGE_MACOS_TIMEOUT: &str = "macOS has no `timeout`; this exits 127 without running. \
    Use `perl -e 'alarm N; exec @ARGV' -- cmd`.";

/// PreToolUse Bash nudge on shell traps that mask failing gates or fail under zsh/macOS.
pub struct WarnShellGateTraps;

impl Check for WarnShellGateTraps {
    fn name(&self) -> &str {
        "warn-shell-gate-traps"
    }

    fn spawns_subprocesses(&self) -> bool {
        false
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let Some(command) = input.command() else {
            return CheckResult::allow();
        };
        match check_command(command, cfg!(target_os = "macos"), shell_is_zsh()) {
            Some(msg) => CheckResult::nudge(msg),
            None => CheckResult::allow(),
        }
    }
}

/// Whether the Bash tool runs zsh, read from the live environment. See
/// [`is_zsh_shell`].
fn shell_is_zsh() -> bool {
    is_zsh_shell(
        std::env::var_os("CLAUDE_CODE_SHELL").as_deref(),
        std::env::var_os("SHELL").as_deref(),
        cfg!(target_os = "macos"),
    )
}

/// Whether the Bash tool runs zsh. A non-empty `CLAUDE_CODE_SHELL` (the shell
/// Claude Code is told to use) decides first, then a non-empty `SHELL`; with
/// neither, the host decides: zsh on macOS, bash elsewhere. On Linux and in
/// cloud sessions the tool runs bash, where `${PIPESTATUS[0]}`, `$NAME:x`, a
/// leading `=` and `$VAR` as a command all work, so the zsh rows stay quiet
/// there (#1936).
fn is_zsh_shell(
    claude_code_shell: Option<&std::ffi::OsStr>,
    shell: Option<&std::ffi::OsStr>,
    is_macos: bool,
) -> bool {
    let named = [claude_code_shell, shell]
        .into_iter()
        .flatten()
        .find(|value| !value.is_empty());
    match named {
        Some(value) => std::path::Path::new(value)
            .file_name()
            .is_some_and(|name| name == "zsh"),
        None => is_macos,
    }
}

/// Evaluate all six shell-trap matchers against `command`. Pure and
/// OS- and shell-parameterized so every row is testable on every platform.
/// The four zsh rows fire only when `is_zsh`.
fn check_command(command: &str, is_macos: bool, is_zsh: bool) -> Option<String> {
    if command.trim().is_empty() {
        return None;
    }

    let segments = split_segments_with_ops(command);
    let mut nudges: Vec<&'static str> = Vec::new();

    if has_gate_piped_to_filter(command, &segments) {
        nudges.push(NUDGE_GATE_PIPED);
    }
    if is_zsh && has_pipestatus_literal(command) {
        nudges.push(NUDGE_PIPESTATUS);
    }
    if is_zsh && has_unbraced_zsh_modifier(command) {
        nudges.push(NUDGE_UNBRACED_MODIFIER);
    }
    if is_zsh && has_leading_equals_arg(&segments) {
        nudges.push(NUDGE_LEADING_EQUALS);
    }
    if is_zsh && has_var_command(&segments) {
        nudges.push(NUDGE_VAR_COMMAND);
    }
    if is_macos && has_timeout_command(&segments) {
        nudges.push(NUDGE_MACOS_TIMEOUT);
    }

    if nudges.is_empty() {
        None
    } else {
        Some(nudges.join("\n"))
    }
}

/// Row 1: a gate command followed in the same pipeline by `tail`, `head`,
/// `grep -v`, or `tee`, with no `PIPESTATUS`/`pipestatus`/`pipefail` capture.
fn has_gate_piped_to_filter(command: &str, segments: &[(String, Option<&'static str>)]) -> bool {
    if command.contains("PIPESTATUS")
        || command.contains("pipestatus")
        || command.contains("pipefail")
    {
        return false;
    }

    let mut seen_gate_in_pipeline = false;
    for (seg, op) in segments {
        let tokens = executable_tokens(strip_group_wrappers(seg));
        let argv = peel_command_runners(&tokens);
        if seen_gate_in_pipeline && is_filter_command(argv) {
            return true;
        }
        let piped_next = matches!(*op, Some("|" | "|&"));
        if piped_next {
            if is_gate_command(argv) {
                seen_gate_in_pipeline = true;
            }
        } else {
            seen_gate_in_pipeline = false;
        }
    }
    false
}

/// Gate commands whose exit code matters: `npm test`, `pnpm test`, `cargo test`,
/// `cargo nextest`, `go test`, `pytest`, `make`, `just`, `gh pr merge`,
/// `gh pr checks`, `git commit`, `git push`.
fn is_gate_command(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let w0 = command_word(first);
    match w0.as_ref() {
        "pytest" | "make" | "just" => true,
        "npm" | "pnpm" => argv
            .get(1)
            .is_some_and(|w| unescape_word(w).as_ref() == "test"),
        "cargo" => argv
            .get(1)
            .is_some_and(|w| matches!(unescape_word(w).as_ref(), "test" | "nextest")),
        "go" => argv
            .get(1)
            .is_some_and(|w| unescape_word(w).as_ref() == "test"),
        "git" => {
            let rest = skip_git_global_options(&argv[1..]);
            rest.first()
                .is_some_and(|w| matches!(unescape_word(w).as_ref(), "commit" | "push"))
        }
        "gh" => {
            argv.get(1)
                .is_some_and(|w| unescape_word(w).as_ref() == "pr")
                && argv
                    .get(2)
                    .is_some_and(|w| matches!(unescape_word(w).as_ref(), "merge" | "checks"))
        }
        _ => false,
    }
}

/// Pipeline filters that mask an upstream failure: `tail`, `head`, `tee`, or
/// `grep -v` (including `--invert-match` and short-flag clusters such as `-iv`).
fn is_filter_command(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    match command_word(first).as_ref() {
        "tail" | "head" | "tee" => true,
        "grep" => argv[1..].iter().any(|arg| {
            let w = unescape_word(arg);
            if w == "--" {
                return false;
            }
            if w == "--invert-match" {
                return true;
            }
            w.strip_prefix('-')
                .is_some_and(|flags| !flags.starts_with('-') && flags.contains('v'))
        }),
        _ => false,
    }
}

/// Row 2: literal `${PIPESTATUS[` outside single-quoted spans.
fn has_pipestatus_literal(command: &str) -> bool {
    const NEEDLE: &[u8] = b"${PIPESTATUS[";
    let bytes = command.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(NEEDLE) {
            return true;
        }
        i += 1;
    }
    false
}

/// Row 3: `"$NAME:` followed by an ASCII letter inside double quotes.
fn has_unbraced_zsh_modifier(command: &str) -> bool {
    let bytes = command.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if in_double && b == b'$' {
            let name_start = i + 1;
            if name_start < bytes.len()
                && (bytes[name_start].is_ascii_alphabetic() || bytes[name_start] == b'_')
            {
                let mut j = name_start + 1;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                if j + 1 < bytes.len() && bytes[j] == b':' && bytes[j + 1].is_ascii_alphabetic() {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Row 4: an unquoted argument word starting with `=` (excluding comparison
/// operators `=`, `==`, `=~`).
fn has_leading_equals_arg(segments: &[(String, Option<&'static str>)]) -> bool {
    for (seg, _) in segments {
        let (tokens, unquoted_prefix_lens) = executable_tokens_marked(strip_group_wrappers(seg));
        if tokens.len() < 2 {
            continue;
        }
        for (arg, &unquoted_len) in tokens[1..].iter().zip(&unquoted_prefix_lens[1..]) {
            if unquoted_len > 0
                && arg.starts_with('=')
                && arg.len() > 1
                && arg != "=~"
                && !arg.bytes().all(|b| b == b'=')
            {
                return true;
            }
        }
    }
    false
}

/// Row 5: `set -- $VAR`, or a command word that is an unquoted `$VAR` /
/// `${VAR}` (not `${=VAR}`).
fn has_var_command(segments: &[(String, Option<&'static str>)]) -> bool {
    for (seg, _) in segments {
        let (tokens, unquoted_prefix_lens) = executable_tokens_marked(strip_group_wrappers(seg));
        let Some(first) = tokens.first() else {
            continue;
        };
        if unquoted_prefix_lens[0] == first.len() && is_unquoted_var_ref(first) {
            return true;
        }
        if command_word(first).as_ref() == "set"
            && tokens.get(1).is_some_and(|w| w == "--")
            && tokens
                .get(2)
                .zip(unquoted_prefix_lens.get(2))
                .is_some_and(|(w, &ulen)| ulen == w.len() && is_unquoted_var_ref(w))
        {
            return true;
        }
    }
    false
}

/// True when `raw` is an unquoted `$NAME` or `${NAME}` (never `${=NAME}`,
/// `"$NAME"`, `'$NAME'`, `$(...)`, or `$((...))`).
fn is_unquoted_var_ref(raw: &str) -> bool {
    let name = if let Some(inner) = raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        if inner.starts_with('=') {
            return false;
        }
        inner
    } else if let Some(rest) = raw.strip_prefix('$') {
        rest
    } else {
        return false;
    };
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Row 6: command word `timeout` on macOS.
///
/// `peel_command_runners` treats `timeout` itself as a runner and peels it off,
/// so we inspect both the peeled runner prefix (`env FOO=1 timeout 5 ...`) and
/// the remaining command word (`timeout` bare).
fn has_timeout_command(segments: &[(String, Option<&'static str>)]) -> bool {
    for (seg, _) in segments {
        let tokens = executable_tokens(strip_group_wrappers(seg));
        let peeled = peel_command_runners(&tokens);
        let prefix = &tokens[..tokens.len() - peeled.len()];
        if prefix.iter().any(|w| command_word(w) == "timeout")
            || peeled.first().is_some_and(|w| command_word(w) == "timeout")
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::Outcome;
    use cadence_hooks_core::test_builders::{make_bash, make_write};

    fn assert_nudges(cmd: &str, is_macos: bool, expected: &str) {
        let got = check_command(cmd, is_macos, true);
        assert!(
            got.as_deref().is_some_and(|m| m.contains(expected)),
            "expected nudge containing {expected:?} for {cmd:?}, got {got:?}"
        );
    }

    fn assert_silent(cmd: &str, is_macos: bool) {
        let got = check_command(cmd, is_macos, true);
        assert!(got.is_none(), "expected silence for {cmd:?}, got {got:?}");
    }

    // --- Row 1: Gate piped into a filter ---

    #[test]
    fn gate_piped_into_filter_nudges() {
        for cmd in [
            "cargo test | tail -3",
            "cargo nextest run | head -20",
            "npm test | grep -v PASS",
            "pnpm test | grep -iv ok",
            "go test ./... | tee test.log",
            "pytest | tail -n 50",
            "make ci | head -40",
            "just test | tee out.txt",
            "gh pr merge 42 --squash | tail -5",
            "gh pr checks 42 | grep -v pending",
            "git commit -m 'msg' | tail -1",
            "git -C /repo push origin main | tee push.log",
        ] {
            assert_nudges(cmd, false, NUDGE_GATE_PIPED);
        }
    }

    #[test]
    fn gate_without_filter_pipe_or_with_capture_stays_silent() {
        for cmd in [
            "cargo test > log 2>&1; rc=$?; tail -3 log",
            "set -o pipefail; cargo test | tail -3",
            "cargo test | tail -3; rc=${pipestatus[1]}",
            "cargo test | grep FAILED",
            "git status | head -10",
            "echo 'cargo test | tail -3'",
            "cargo test && tail -3 log",
        ] {
            assert_silent(cmd, false);
        }
    }

    // --- Row 2: ${PIPESTATUS[ ---

    #[test]
    fn pipestatus_literal_nudges() {
        assert_nudges(
            "cargo test | tee log; rc=${PIPESTATUS[0]}",
            false,
            NUDGE_PIPESTATUS,
        );
        assert_nudges("echo \"${PIPESTATUS[1]}\"", false, NUDGE_PIPESTATUS);
    }

    #[test]
    fn pipestatus_single_quoted_or_zsh_pipestatus_stays_silent() {
        assert_silent("echo '${PIPESTATUS[0]}'", false);
        assert_silent("cargo test > log 2>&1; rc=$?", false);
        assert_silent("echo ${pipestatus[1]}", false);
    }

    // --- Row 3: Unbraced zsh modifier ---

    #[test]
    fn unbraced_zsh_modifier_in_double_quotes_nudges() {
        assert_nudges(
            r#"git push origin "$SHA:refs/heads/feat""#,
            false,
            NUDGE_UNBRACED_MODIFIER,
        );
        assert_nudges(r#"echo "$HOST:port""#, false, NUDGE_UNBRACED_MODIFIER);
    }

    #[test]
    fn braced_single_quoted_or_digit_after_colon_stays_silent() {
        assert_silent(r#"git push origin "${SHA}:refs/heads/feat""#, false);
        assert_silent(r#"git push origin '$SHA:refs/heads/feat'"#, false);
        assert_silent(r#"echo "$HOST:8080""#, false);
        assert_silent(r#"echo "\$HOST:port""#, false);
    }

    // --- Row 4: Leading `=` word ---

    #[test]
    fn leading_equals_unquoted_arg_nudges() {
        assert_nudges("echo =foo", false, NUDGE_LEADING_EQUALS);
        assert_nudges("grep =pattern file.txt", false, NUDGE_LEADING_EQUALS);
        assert_nudges(
            "curl -d =bar https://example.com",
            false,
            NUDGE_LEADING_EQUALS,
        );
    }

    #[test]
    fn quoted_equals_and_comparison_operators_stay_silent() {
        assert_silent("echo '=foo'", false);
        assert_silent(r#"echo "=foo""#, false);
        assert_silent(r#"[ "$a" = "$b" ]"#, false);
        assert_silent(r#"[[ "$a" == "$b" ]]"#, false);
        assert_silent(r#"[[ "$a" =~ foo ]]"#, false);
        assert_silent("FOO=bar echo ok", false);
    }

    // --- Row 5: Command held in a variable ---

    #[test]
    fn unquoted_var_command_or_set_dash_dash_var_nudges() {
        assert_nudges("CMD='git status'; $CMD", false, NUDGE_VAR_COMMAND);
        assert_nudges("${CMD} --version", false, NUDGE_VAR_COMMAND);
        assert_nudges("set -- $ARGS", false, NUDGE_VAR_COMMAND);
        assert_nudges("set -- ${ARGS}", false, NUDGE_VAR_COMMAND);
    }

    #[test]
    fn word_split_quoted_or_arg_var_stays_silent() {
        assert_silent("${=CMD} --version", false);
        assert_silent("set -- ${=ARGS}", false);
        assert_silent(r#""$BIN" --version"#, false);
        assert_silent("echo $CMD", false);
    }

    // --- Row 6: `timeout` on macOS ---

    #[test]
    fn timeout_on_macos_nudges_and_non_macos_stays_silent() {
        assert_nudges("timeout 10 cargo test", true, NUDGE_MACOS_TIMEOUT);
        assert_nudges("env FOO=1 timeout 5 make build", true, NUDGE_MACOS_TIMEOUT);
        assert_silent("timeout 10 cargo test", false);
        assert_silent("perl -e 'alarm 10; exec @ARGV' -- cargo test", true);
        assert_silent("gtimeout 10 cargo test", true);
        assert_silent("echo timeout 10", true);
    }

    // --- zsh rows on bash (#1936) ---

    #[test]
    fn zsh_rows_stay_silent_on_bash() {
        for cmd in [
            r#"cargo test 2>&1 | tail -5; echo "rc=${PIPESTATUS[0]}""#,
            r#"git push origin "$SHA:refs/heads/feat""#,
            "echo =foo",
            "CMD='git status'; $CMD",
            "set -- $ARGS",
        ] {
            let got = check_command(cmd, false, false);
            assert!(
                got.is_none(),
                "expected silence on bash for {cmd:?}, got {got:?}"
            );
        }
        // The shell-agnostic rows still fire on bash.
        let piped = check_command("cargo test | tail -3", false, false);
        assert!(piped.is_some_and(|m| m.contains(NUDGE_GATE_PIPED)));
        let timeout = check_command("timeout 10 cargo test", true, false);
        assert!(timeout.is_some_and(|m| m.contains(NUDGE_MACOS_TIMEOUT)));
    }

    // --- Check trait contract ---

    #[test]
    fn hook_nudges_never_blocks_and_ignores_non_bash() {
        let res = WarnShellGateTraps.run(&make_bash("cargo test | tail -3"));
        assert_eq!(res.outcome, Outcome::Nudge);
        assert!(res.message.as_deref().unwrap().contains(NUDGE_GATE_PIPED));

        let clean = WarnShellGateTraps.run(&make_bash("git status"));
        assert_eq!(clean.outcome, Outcome::Allow);
        assert!(clean.message.is_none());

        let non_bash = WarnShellGateTraps.run(&make_write("foo.sh", "cargo test | tail -3\n"));
        assert_eq!(non_bash.outcome, Outcome::Allow);
    }

    #[test]
    fn multiple_matched_shapes_join_into_one_nudge() {
        let msg = check_command(
            r#"timeout 5 git push origin "$SHA:refs/heads/b" | tail -3"#,
            true,
            true,
        )
        .expect("should nudge");
        assert!(msg.contains(NUDGE_GATE_PIPED), "{msg}");
        assert!(msg.contains(NUDGE_UNBRACED_MODIFIER), "{msg}");
        assert!(msg.contains(NUDGE_MACOS_TIMEOUT), "{msg}");
    }

    #[test]
    fn zsh_decision_reads_claude_code_shell_then_shell_then_host() {
        use std::ffi::OsStr;
        let zsh = Some(OsStr::new("/bin/zsh"));
        let bash = Some(OsStr::new("/bin/bash"));
        let fish = Some(OsStr::new("/opt/homebrew/bin/fish"));
        let empty = Some(OsStr::new(""));
        for is_macos in [true, false] {
            assert!(is_zsh_shell(None, zsh, is_macos), "SHELL=zsh");
            assert!(!is_zsh_shell(None, bash, is_macos), "SHELL=bash");
            assert!(!is_zsh_shell(None, fish, is_macos), "SHELL=fish");
            assert!(is_zsh_shell(zsh, bash, is_macos), "CLAUDE_CODE_SHELL wins");
            assert!(!is_zsh_shell(bash, zsh, is_macos), "CLAUDE_CODE_SHELL wins");
            assert!(is_zsh_shell(empty, zsh, is_macos), "empty is unset");
        }
        assert!(is_zsh_shell(None, None, true), "unset on macOS");
        assert!(!is_zsh_shell(None, None, false), "unset on Linux");
        assert!(is_zsh_shell(empty, empty, true));
        assert!(!is_zsh_shell(empty, empty, false));
    }
}
