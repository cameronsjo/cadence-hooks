//! Nudge on `hc send`, which presses Enter after it pastes.
//!
//! `hc` drives the terminals of a herdr window. `hc send <terminal> <text>`
//! pastes the text, wrapped as a message from the sending terminal, and then
//! presses Enter. That is right for a message to an agent, and wrong in three
//! cases a session meets:
//!
//! - an empty text still presses Enter, so whatever is typed at that prompt
//!   runs: every time;
//! - a slash command arrives as chat, so it never runs: every time;
//! - any other text is submitted at once, so it cannot leave a step ready for
//!   a person to start. The hook cannot see who the text is for, so it says
//!   this once a session.
//!
//! Always a nudge: `hc` itself refuses a terminal whose program is waiting on
//! an answer, and sending is a normal thing to do (ADR-0046). It reads command
//! text only.

use crate::guard_op_vault_scan::executed_argv;
use cadence_hooks_core::markers::{session_marker, write_marker};
use cadence_hooks_core::shell::{
    command_segments, command_word, executable_tokens_without_redirects,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};

const EMPTY: &str = "warn-hc-send: an empty `hc send` still presses Enter, so it runs whatever is \
typed at that prompt. To look at the terminal, use `hc read <terminal>`. To press one key, use \
`hc keys <terminal> <key>`, after you read the screen: a key can answer an open dialog.";

const SLASH: &str = "warn-hc-send: `hc send` wraps the text as a message, so this slash command \
arrives as chat and does not run. Read the screen with `hc read <terminal>`, then type it one key \
at a time with `hc keys <terminal> / …` and `hc keys <terminal> enter`.";

const SUBMITS: &str = "warn-hc-send: `hc send` presses Enter after it pastes, so the text is \
submitted at once. That is fine for a message to an agent. It cannot leave a step for a person to \
start: tell them the command in chat instead. `hc keys <terminal> <key>` types single keys and \
adds no Enter. (Said once a session.)";

/// `hc send` options that take a value as the next word.
const VALUE_OPTIONS: &[&str] = &["--timeout", "--if"];

/// Nudges on `hc send`.
pub struct WarnHcSend;

/// What one `hc send` would do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Send {
    Empty,
    Slash,
    Text,
}

/// Read a segment as `hc send`; `None` when it is not one, or only asks for
/// help.
fn read_send(segment: &str) -> Option<Send> {
    let tokens = executable_tokens_without_redirects(segment);
    let (head, operands) = executed_argv(&tokens).split_first()?;
    if command_word(head).as_ref() != "hc" {
        return None;
    }
    let mut positionals = Vec::new();
    let mut options_ended = false;
    let mut words = operands.iter();
    while let Some(word) = words.next() {
        if options_ended || !word.starts_with('-') || word == "-" {
            positionals.push(word.as_str());
        } else if word == "--" {
            options_ended = true;
        } else if word == "--help" || word == "-h" {
            return None;
        } else if VALUE_OPTIONS.contains(&word.as_str()) {
            words.next();
        }
    }
    let ["send", _terminal, text @ ..] = positionals.as_slice() else {
        return None;
    };
    Some(match text {
        // No text word at all: hc reads it elsewhere or refuses, so the
        // general note is the most that is known.
        [] => Send::Text,
        [only] if only.trim().is_empty() => Send::Empty,
        [first, ..] if is_slash_command(first) => Send::Slash,
        _ => Send::Text,
    })
}

/// `/compact`, `/cadence:outro now`: a slash, a name, no second slash in the
/// first word. `/Users/me/plan.md` is a path.
fn is_slash_command(text: &str) -> bool {
    let first = text.split_whitespace().next().unwrap_or_default();
    first.strip_prefix('/').is_some_and(|name| {
        name.starts_with(|c: char| c.is_ascii_lowercase()) && !name.contains(['/', '.'])
    })
}

impl Check for WarnHcSend {
    fn name(&self) -> &str {
        "warn-hc-send"
    }

    fn spawns_subprocesses(&self) -> bool {
        false
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let Some(command) = input.command() else {
            return CheckResult::allow();
        };
        if !command.contains("hc") {
            return CheckResult::allow();
        }
        let sends: Vec<Send> = command_segments(command)
            .iter()
            .filter_map(|segment| read_send(segment))
            .collect();
        if sends.contains(&Send::Empty) {
            return CheckResult::nudge(EMPTY);
        }
        if sends.contains(&Send::Slash) {
            return CheckResult::nudge(SLASH);
        }
        if sends.is_empty() {
            return CheckResult::allow();
        }
        let marker = session_marker(input, "hc-send", None);
        if marker.exists() {
            return CheckResult::allow();
        }
        // A failed write only repeats the nudge (ADR-0001).
        let _ = write_marker(&marker, "");
        CheckResult::nudge(SUBMITS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::Outcome;
    use cadence_hooks_core::test_builders::{make_bash, with_marker_dir};

    fn first(cmd: &str) -> Option<Send> {
        command_segments(cmd).iter().find_map(|s| read_send(s))
    }

    #[test]
    fn an_empty_send_is_named() {
        for cmd in [
            "hc send t7 ''",
            "hc send t7 \"\"",
            "hc send t7 ' '",
            "hc send --wait --timeout 30 t7 ''",
            "cd /x && hc send t7 ''",
            "hc send t7 '' >/dev/null",
            "hc send t7 '' 2> /tmp/log",
        ] {
            assert_eq!(first(cmd), Some(Send::Empty), "{cmd}");
        }
    }

    #[test]
    fn a_slash_command_is_named_and_a_path_is_not() {
        for cmd in [
            "hc send t7 /compact",
            "hc send t7 '/cadence:outro now'",
            "hc send --if idle t7 /quit",
        ] {
            assert_eq!(first(cmd), Some(Send::Slash), "{cmd}");
        }
        for cmd in [
            "hc send t7 '/Users/me/plan.md is ready'",
            "hc send t7 /plan.md",
            "hc send t7 'run the tests'",
            "hc send --json --wait --timeout 60 -- t7 'run the tests'",
            "hc send t7 use /compact when full",
        ] {
            assert_eq!(first(cmd), Some(Send::Text), "{cmd}");
        }
    }

    #[test]
    fn other_verbs_help_and_prose_are_not_sends() {
        for cmd in [
            "hc ls --json",
            "hc read t7 --lines 50",
            "hc keys t7 enter",
            "hc run --label k=v -- send x ''",
            "hc send --help",
            "hc send t7 --help",
            "hc label t7 send=1",
            "git commit -m \"hc send t7 ''\"",
            "echo hc send t7 ''",
            "rg 'hc send' docs",
        ] {
            assert_eq!(first(cmd), None, "{cmd}");
        }
    }

    #[test]
    fn plain_text_nudges_once_a_session_and_the_traps_every_time() {
        let dir = tempfile::tempdir().unwrap();
        with_marker_dir(dir.path(), || {
            let run = |cmd: &str, session: &str| {
                let mut input = make_bash(cmd);
                input.session_id = Some(session.into());
                let got = WarnHcSend.run(&input);
                (got.outcome, got.message.unwrap_or_default())
            };
            for _ in 0..2 {
                let (outcome, message) = run("hc send t7 ''", "hc-a");
                assert_eq!(outcome, Outcome::Nudge);
                assert!(message.contains("still presses Enter"), "{message}");
            }
            // The empty send above did not use up the general note.
            let (outcome, message) = run("hc send t7 'hello'", "hc-a");
            assert_eq!(outcome, Outcome::Nudge);
            assert!(message.contains("hc keys"), "{message}");
            assert_eq!(run("hc send t7 'again'", "hc-a").0, Outcome::Allow);
            assert_eq!(run("hc send t7 'hello'", "hc-b").0, Outcome::Nudge);
            assert_eq!(run("hc send t7 /quit", "hc-a").0, Outcome::Nudge);
        });
    }
}
