//! Nudge when a Bash command writes or deletes the redaction term source,
//! `~/.config/cadence/redaction.toml` (cameronsjo/cadence-hooks#1778).
//!
//! `redact-external-content` blocks an agent Write, Edit or MCP write to that
//! file, but a shell write weakens the tier just as well: `mode = "warn"` or an
//! `allow` entry changes what it lets through, and deleting the file turns it
//! off. The owner ruled that the shell route nudges and never blocks.
//!
//! **Only the exact path counts**: the absolute one, or its `~/`, `$HOME/` and
//! `${HOME}/` spellings, written by a redirect, `tee`, `cp`, `mv`, `rm` or
//! `sed -i`. A path reached by `cd`, a glob, a directory or a variable the
//! command does not set passes (cadence-ecosystem ADR-0046 rule 3). Nothing reads the file or the filesystem.
//!
//! **Quotes are ignored.** A single-quoted `'~/…'` or `'$HOME/…'` path nudges
//! too, although the shell never expands it and the real file is untouched.
//! That is accepted: the nudge costs one reminder and blocks nothing.
//!
//! What a command writes comes from the parser `prevent-secret-writes` uses
//! ([`segment_write_targets`]). That parser names only a move's destination,
//! so the file `mv` takes away is read here.

use crate::prevent_secret_writes::{segment_command_argv, segment_write_targets};
use crate::redact_external_content::terms_path;
use cadence_hooks_core::shell::{
    command_segments, command_word, redirect_targets, strip_group_wrappers, unescape_word,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};
use std::path::Path;

/// The term source below the home directory.
const UNDER_HOME: &str = ".config/cadence/redaction.toml";

const MESSAGE: &str = "warn-term-source-write: this command writes or deletes the redaction term \
     source (`~/.config/cadence/redaction.toml`). A changed term, `allow` entry or `mode` changes \
     what `redact-external-content` lets through, and a missing file turns it off. The operator \
     makes this edit: ask them to run `$EDITOR ~/.config/cadence/redaction.toml` in their own \
     terminal, then `cadence-hooks cadence redact-scan --validate-config`. This is a reminder, not \
     a block. If the command already ran, tell the operator what it changed.";

/// Is this word, as the shell spells it, the term source?
fn names_term_source(word: &str, terms: Option<&Path>) -> bool {
    let word = unescape_word(word);
    ["~/", "$HOME/", "${HOME}/"]
        .iter()
        .any(|home| word.strip_prefix(home) == Some(UNDER_HOME))
        || terms.is_some_and(|terms| Path::new(&*word) == terms)
}

/// The commands whose write the owner's ruling names, besides a redirect.
const WRITER_VERBS: &[&str] = &["tee", "cp", "mv", "rm", "sed", "gsed"];

/// Does an option of this `cp` name the directory it copies into, so that no
/// operand is written (`cp -t /tmp FILE`)?
fn names_target_directory(args: &[String]) -> bool {
    args.iter().any(|arg| {
        arg.starts_with("--target-directory")
            || (arg.starts_with('-') && !arg.starts_with("--") && arg.contains('t'))
    })
}

/// Does this segment's own verb write, move or delete the term source?
fn verb_writes(segment: &str, terms: Option<&Path>) -> bool {
    let argv = segment_command_argv(segment);
    let Some((verb, args)) = argv.split_first() else {
        return false;
    };
    let verb = command_word(verb);
    if !WRITER_VERBS.contains(&verb.as_ref()) || (verb == "cp" && names_target_directory(args)) {
        return false;
    }
    // `tee /tmp/copy < FILE` only reads it, though the shared parser takes the
    // word after `<` for an operand.
    let is_operand = args
        .iter()
        .enumerate()
        .any(|(i, word)| names_term_source(word, terms) && (i == 0 || !args[i - 1].ends_with('<')));
    // Every file an `mv` names is moved away or replaced.
    is_operand
        && (verb == "mv"
            || segment_write_targets(segment)
                .iter()
                .any(|word| names_term_source(word, terms)))
}

fn writes_term_source(command: &str, terms: Option<&Path>) -> bool {
    command_segments(command).iter().any(|segment| {
        verb_writes(segment, terms)
            || [segment.as_str(), strip_group_wrappers(segment)]
                .into_iter()
                .flat_map(redirect_targets)
                .any(|word| names_term_source(&word, terms))
    })
}

/// PreToolUse Bash nudge on a shell write to the redaction term source.
pub struct WarnTermSourceWrite;

impl Check for WarnTermSourceWrite {
    fn name(&self) -> &str {
        "warn-term-source-write"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        match input.command() {
            Some(command) if writes_term_source(command, terms_path().as_deref()) => {
                CheckResult::nudge(MESSAGE)
            }
            _ => CheckResult::allow(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::Outcome;
    use cadence_hooks_core::test_builders::{make_bash, make_write};

    fn writes(command: &str) -> bool {
        writes_term_source(
            command,
            Some(Path::new("/home/op/.config/cadence/redaction.toml")),
        )
    }

    #[test]
    fn each_shell_write_to_the_term_source_is_seen() {
        for command in [
            "sed -i 's/block/warn/' ~/.config/cadence/redaction.toml",
            "echo 'mode = \"warn\"' > ~/.config/cadence/redaction.toml",
            "printf '[[allow]]\\n' >> ~/.config/cadence/redaction.toml",
            "cat >> ~/.config/cadence/redaction.toml <<'EOF'\n[[allow]]\nEOF",
            "echo x | tee -a ~/.config/cadence/redaction.toml",
            "cp /tmp/new.toml ~/.config/cadence/redaction.toml",
            "mv /tmp/new.toml ~/.config/cadence/redaction.toml",
            "mv ~/.config/cadence/redaction.toml /tmp/old.toml",
            "rm ~/.config/cadence/redaction.toml",
            "rm -f \"$HOME/.config/cadence/redaction.toml\"",
            "rm \"$HOME\"/.config/cadence/redaction.toml",
            "rm ${HOME}/.config/cadence/redaction.toml",
            "rm /home/op/.config/cadence/redaction.toml",
            "sudo rm /home/op/.config/cadence/redaction.toml",
            "git status && rm ~/.config/cadence/redaction.toml",
            "bash -c 'rm ~/.config/cadence/redaction.toml'",
            "(echo x > ~/.config/cadence/redaction.toml)",
            "F=~/.config/cadence/redaction.toml; echo x >> \"$F\"",
        ] {
            assert!(writes(command), "{command}");
        }
    }

    #[test]
    fn reads_and_other_files_are_silent() {
        for command in [
            "cat ~/.config/cadence/redaction.toml",
            "grep mode ~/.config/cadence/redaction.toml",
            "sed -n 1,5p ~/.config/cadence/redaction.toml",
            "cp ~/.config/cadence/redaction.toml /tmp/backup.toml",
            "cp -t /tmp ~/.config/cadence/redaction.toml",
            "cp ~/.config/cadence/redaction.toml --target-directory=/tmp",
            "tee /tmp/copy.toml < ~/.config/cadence/redaction.toml",
            "ln -s -t /tmp ~/.config/cadence/redaction.toml",
            "find ~/.config/cadence/redaction.toml -newer x -exec cp {} /tmp ;",
            "diff ~/.config/cadence/redaction.toml /tmp/a > /tmp/out.txt",
            "ls -la ~/.config/cadence",
            "cadence-hooks cadence redact-scan --validate-config",
            "git commit -m 'never rm ~/.config/cadence/redaction.toml'",
            "echo 'rm ~/.config/cadence/redaction.toml'",
            "rm ~/.config/cadence/redaction.toml.bak",
            // Another home, and a copy in a repo or fixture.
            "rm /home/other/.config/cadence/redaction.toml",
            "rm .config/cadence/redaction.toml",
            "echo x > \"$TMP/.config/cadence/redaction.toml\"",
            // Not the exact path: out of the ruling.
            "cd ~/.config/cadence && rm redaction.toml",
            "rm -rf ~/.config/cadence",
            "git status",
        ] {
            assert!(!writes(command), "{command}");
        }
    }

    #[test]
    fn the_check_nudges_and_never_blocks() {
        let result = WarnTermSourceWrite.run(&make_bash("rm ~/.config/cadence/redaction.toml"));
        assert_eq!(result.outcome, Outcome::Nudge);
        let message = result.message.unwrap();
        assert!(message.contains("in their own terminal"), "{message}");
        // The Write tool is `redact-external-content`'s to judge.
        let write = make_write("~/.config/cadence/redaction.toml", "mode = \"warn\"");
        assert_eq!(WarnTermSourceWrite.run(&write).outcome, Outcome::Allow);
    }
}
