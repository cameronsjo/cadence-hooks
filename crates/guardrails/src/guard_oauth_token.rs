//! Block a Bash command that sets `CLAUDE_CODE_OAUTH_TOKEN` on a Mac.
//!
//! A `claude` started with that variable can delete the profile's login from
//! the macOS Keychain when it exits (anthropics/claude-code#37512). Every
//! other session on that profile is then signed out, and only the operator
//! can sign back in, so this is harm ADR-0046 rule 2 counts as costly to undo.
//! On any other system there is no Keychain to lose, and the variable is the
//! normal way to run headless, so the guard judges nothing there.
//!
//! It blocks on two shapes, read from the command text:
//!
//! - the variable set for one `claude` or `claunch` run
//!   (`CLAUDE_CODE_OAUTH_TOKEN=… claude -p …`, with or without `env`);
//! - the variable exported for everything after it (`export`, `declare -x`,
//!   `typeset -x`, `launchctl setenv`).
//!
//! It allows clearing it (`unset`, `env -u`, an empty value), setting it for
//! some other program, naming it (`gh secret set`, a grep, a commit message),
//! and any shape it does not read: a file edit, a script, `eval`. The message
//! never repeats the value.

use crate::guard_op_vault_scan::executed_argv;
use cadence_hooks_core::shell::{command_segments, command_word, executable_tokens, unescape_word};
use cadence_hooks_core::{Check, CheckResult, HookInput};

const VAR: &str = "CLAUDE_CODE_OAUTH_TOKEN";

const BLOCK_MESSAGE: &str = "🚫 guard-oauth-token: this sets `CLAUDE_CODE_OAUTH_TOKEN`. On a \
Mac, a `claude` that runs with it can delete this profile's login from the Keychain when it \
exits, which signs out every other session on the profile (anthropics/claude-code#37512).\n   \
Fix: run `claude` without the variable, and it uses the profile's own login. For another \
account, start it with that profile's `CLAUDE_CONFIG_DIR`. If the work needs the token, stop \
and ask the operator.";

/// Blocks setting `CLAUDE_CODE_OAUTH_TOKEN` on macOS.
pub struct GuardOauthToken;

/// `NAME=value` for the token, with a value.
fn assigns_token(word: &str) -> bool {
    let word = unescape_word(word);
    word.strip_prefix(VAR)
        .map(|rest| rest.strip_prefix('+').unwrap_or(rest))
        .and_then(|rest| rest.strip_prefix('='))
        .is_some_and(|value| !value.is_empty())
}

/// Does this segment set the token for a `claude` run or export it?
fn segment_sets_token(segment: &str) -> bool {
    let tokens = executable_tokens(segment);
    let argv = executed_argv(&tokens);
    let Some(head) = argv.first() else {
        return false;
    };
    let operands = &argv[1..];
    match command_word(head).as_ref() {
        "claude" | "claunch" => {
            let before = &tokens[..tokens.len() - argv.len()];
            before.iter().any(|word| assigns_token(word))
        }
        // `export NAME` publishes a value set earlier; `-n` takes it back.
        "export" => {
            !has_flag(operands, 'n') && operands.iter().any(|w| w == VAR || assigns_token(w))
        }
        // `-p` prints the variable and sets nothing, whatever else is given.
        "declare" | "typeset" => {
            has_flag(operands, 'x')
                && !has_flag(operands, 'p')
                && operands.iter().any(|w| w == VAR || assigns_token(w))
        }
        "launchctl" => {
            matches!(operands, [sub, name, value, ..] if sub == "setenv" && name == VAR && !value.is_empty())
        }
        _ => false,
    }
}

/// A one-letter option anywhere in the leading `-abc` words.
fn has_flag(operands: &[String], flag: char) -> bool {
    operands
        .iter()
        .take_while(|w| w.starts_with('-'))
        .any(|w| w[1..].contains(flag))
}

/// Judge a command. OS-parameterized so the macOS verdict is tested everywhere.
fn sets_token(command: &str, macos: bool) -> bool {
    macos
        && command.contains(VAR)
        && command_segments(command)
            .iter()
            .any(|segment| segment_sets_token(segment))
}

impl Check for GuardOauthToken {
    fn name(&self) -> &str {
        "guard-oauth-token"
    }

    fn spawns_subprocesses(&self) -> bool {
        false
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        match input.command() {
            Some(command) if sets_token(command, cfg!(target_os = "macos")) => {
                CheckResult::block(BLOCK_MESSAGE)
            }
            _ => CheckResult::allow(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_the_token_for_claude_or_the_shell_is_seen() {
        for cmd in [
            "CLAUDE_CODE_OAUTH_TOKEN=abc claude -p hi",
            "CLAUDE_CODE_OAUTH_TOKEN=\"$T\" claude -p hi",
            "CLAUDE_CODE_OAUTH_TOKEN=$(cat tok) claude -p hi",
            "FOO=1 CLAUDE_CODE_OAUTH_TOKEN=abc ~/.local/bin/claude",
            "env CLAUDE_CODE_OAUTH_TOKEN=abc claude -p hi",
            "env -u ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN=abc claude",
            "CLAUDE_CODE_OAUTH_TOKEN=abc timeout 60 claude -p hi",
            "CLAUDECODE= CLAUDE_CODE_OAUTH_TOKEN=abc claunch",
            "cd /x && CLAUDE_CODE_OAUTH_TOKEN=abc claude -p hi | tail -5",
            "export CLAUDE_CODE_OAUTH_TOKEN=abc",
            "export CLAUDE_CODE_OAUTH_TOKEN=\"$(claude setup-token)\"",
            "export FOO=1 CLAUDE_CODE_OAUTH_TOKEN=abc && claude",
            "read -rs CLAUDE_CODE_OAUTH_TOKEN; export CLAUDE_CODE_OAUTH_TOKEN",
            "declare -x CLAUDE_CODE_OAUTH_TOKEN=abc",
            "typeset -gx CLAUDE_CODE_OAUTH_TOKEN=abc",
            "launchctl setenv CLAUDE_CODE_OAUTH_TOKEN abc",
            "bash -c 'export CLAUDE_CODE_OAUTH_TOKEN=abc; claude'",
        ] {
            assert!(sets_token(cmd, true), "{cmd}");
            assert!(!sets_token(cmd, false), "off macOS: {cmd}");
        }
    }

    #[test]
    fn clearing_naming_and_other_programs_are_not() {
        for cmd in [
            "unset CLAUDE_CODE_OAUTH_TOKEN",
            "unset CLAUDE_CODE_OAUTH_TOKEN; claude -p hi",
            "export -n CLAUDE_CODE_OAUTH_TOKEN",
            "declare -xp CLAUDE_CODE_OAUTH_TOKEN",
            "typeset -p -x CLAUDE_CODE_OAUTH_TOKEN",
            "export CLAUDE_CODE_OAUTH_TOKEN=",
            "export CLAUDE_CODE_OAUTH_TOKEN=''",
            "CLAUDE_CODE_OAUTH_TOKEN= claude -p hi",
            "env -u CLAUDE_CODE_OAUTH_TOKEN claude -p hi",
            "launchctl unsetenv CLAUDE_CODE_OAUTH_TOKEN",
            "launchctl getenv CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN=x bash cloud-sessions.test.sh",
            "CLAUDE_CODE_OAUTH_TOKEN=x python3 -m pytest evals/tests",
            "CLAUDE_CODE_OAUTH_TOKEN=x",
            "gh secret set CLAUDE_CODE_OAUTH_TOKEN --repo o/r",
            "rg CLAUDE_CODE_OAUTH_TOKEN docs",
            "echo \"${CLAUDE_CODE_OAUTH_TOKEN:+set}\"",
            "[ -n \"$CLAUDE_CODE_OAUTH_TOKEN\" ] && echo set",
            "git commit -m 'never export CLAUDE_CODE_OAUTH_TOKEN=x'",
            "claude -p 'explain export CLAUDE_CODE_OAUTH_TOKEN=x'",
            "cat <<'E' > notes.md\nexport CLAUDE_CODE_OAUTH_TOKEN=x\nE",
            "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3 claude",
            "export CLAUDE_CODE_OAUTH_TOKEN_NOTE=x",
            "claude --version",
        ] {
            assert!(!sets_token(cmd, true), "{cmd}");
        }
    }

    #[test]
    fn the_message_names_the_fix_and_not_the_value() {
        assert!(BLOCK_MESSAGE.starts_with("🚫 guard-oauth-token:"));
        assert!(BLOCK_MESSAGE.contains("Fix: run `claude` without the variable"));
        assert!(!BLOCK_MESSAGE.contains("CLAUDE_CODE_OAUTH_TOKEN="));
    }

    #[test]
    fn the_hook_judges_only_on_macos() {
        use cadence_hooks_core::Outcome;
        use cadence_hooks_core::test_builders::make_bash;
        let got = GuardOauthToken
            .run(&make_bash("export CLAUDE_CODE_OAUTH_TOKEN=abc"))
            .outcome;
        let want = if cfg!(target_os = "macos") {
            Outcome::Block
        } else {
            Outcome::Allow
        };
        assert_eq!(got, want);
    }
}
