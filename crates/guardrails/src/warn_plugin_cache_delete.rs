//! Nudge when a Bash command deletes from Claude Code's plugin cache.
//!
//! A session fixes each plugin's version folder at start and runs every hook,
//! skill and agent from it until it ends or `/reload-plugins` picks a new one.
//! Deleting that folder makes every later hook of the session fail with
//! `Plugin directory does not exist`, which reads like a broken plugin. It
//! happened on 2026-07-12, when a prune removed 95 folders.
//!
//! The hook cannot tell a folder a session uses from one nothing uses, and the
//! fix takes one command, so this is a nudge and never a block (ADR-0046).
//! It reads command text only: a recursive `rm` with an operand under
//! `plugins/cache` in a Claude config folder. A relative path after a `cd`, a
//! script, and any other way to delete are not seen.

use crate::guard_op_vault_scan::executed_argv;
use cadence_hooks_core::shell::{
    command_segments, command_word, executable_tokens_without_redirects, unescape_word,
};
use cadence_hooks_core::{Check, CheckResult, HookInput};

const NUDGE: &str = "warn-plugin-cache-delete: running sessions load their hooks and skills from \
this folder. After the delete, hooks fail in this session, and in any other session using that \
plugin, until someone runs `/reload-plugins` there. You cannot run it yourself, so tell the \
operator to run it right after. To move a plugin to its latest version, run `claude plugin \
marketplace update <marketplace>` and then `claude plugin update <plugin>@<marketplace>` instead: \
that adds a folder and leaves the one in use.";

/// Nudges on a recursive `rm` under the plugin cache.
pub struct WarnPluginCacheDelete;

/// Is this operand the plugin cache of a Claude config folder, or inside it?
/// The folder has to be spelled as one (`.claude`, `.claude-alt`,
/// `$CLAUDE_CONFIG_DIR`), so a scratch `plugins/cache` is not it.
fn in_plugin_cache(operand: &str) -> bool {
    let operand = unescape_word(operand);
    let Some((config, rest)) = operand.split_once("/plugins/cache") else {
        return false;
    };
    let ends_a_component = rest.is_empty() || rest.starts_with(['/', '*']);
    let last = config.rsplit('/').next().unwrap_or(config);
    ends_a_component && (last.starts_with(".claude") || config.contains("CLAUDE_CONFIG_DIR"))
}

/// Does this segment run a recursive `rm` on the plugin cache?
fn segment_deletes_cache(segment: &str) -> bool {
    let tokens = executable_tokens_without_redirects(segment);
    let [head, operands @ ..] = executed_argv(&tokens) else {
        return false;
    };
    if command_word(head).as_ref() != "rm" {
        return false;
    }
    let recursive = operands.iter().any(|w| {
        w == "--recursive" || (w.starts_with('-') && !w.starts_with("--") && w.contains(['r', 'R']))
    });
    recursive && operands.iter().any(|w| in_plugin_cache(w))
}

fn deletes_cache(command: &str) -> bool {
    command.contains("plugins/cache")
        && command_segments(command)
            .iter()
            .any(|segment| segment_deletes_cache(segment))
}

impl Check for WarnPluginCacheDelete {
    fn name(&self) -> &str {
        "warn-plugin-cache-delete"
    }

    fn spawns_subprocesses(&self) -> bool {
        false
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        match input.command() {
            Some(command) if deletes_cache(command) => CheckResult::nudge(NUDGE),
            _ => CheckResult::allow(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::Outcome;
    use cadence_hooks_core::test_builders::make_bash;

    #[test]
    fn a_recursive_rm_in_the_cache_nudges() {
        for cmd in [
            "rm -rf ~/.claude/plugins/cache",
            "rm -rf ~/.claude/plugins/cache/",
            "rm -rf ~/.claude/plugins/cache/workbench 2>/dev/null",
            "rm -rf ~/.claude/plugins/cache/*",
            "rm -fr ~/.claude/plugins/cache/workbench/cadence/abc123",
            "rm -r -f \"$HOME/.claude/plugins/cache/workbench\"",
            "rm --recursive --force /Users/me/.claude-alt/plugins/cache/workbench/cadence",
            "rm -rf \"${CLAUDE_CONFIG_DIR:-$HOME/.claude}\"/plugins/cache/workbench/cadence/",
            "rm -rf \"$CLAUDE_CONFIG_DIR/plugins/cache/workbench\"",
            "claude plugin list && rm -rf ~/.claude/plugins/cache/workbench/cadence",
            "sudo rm -rf /root/.claude/plugins/cache",
        ] {
            let got = WarnPluginCacheDelete.run(&make_bash(cmd));
            assert_eq!(got.outcome, Outcome::Nudge, "{cmd}");
        }
    }

    #[test]
    fn reads_scratch_folders_and_prose_are_quiet() {
        for cmd in [
            "ls ~/.claude/plugins/cache/workbench/cadence",
            "du -sh ~/.claude/plugins/cache",
            "rg foo ~/.claude/plugins/cache",
            "rm ~/.claude/plugins/cache/workbench/note.txt",
            "rm -rf /tmp/x/plugins/cache/workbench",
            "rm -rf ~/.claude/plugins/cache-old",
            "rm -rf ~/.claude/plugins/cachet",
            "rm -rf ~/.cache/pip",
            "rm -rf target",
            "rm -rf /tmp/x 2> ~/.claude/plugins/cache/cleanup.log",
            "rm -rf /tmp/x >~/.claude/plugins/cache/cleanup.log",
            "git commit -m 'docs: do not rm -rf ~/.claude/plugins/cache'",
            "echo 'rm -rf ~/.claude/plugins/cache'",
            "ls ~/.claude/plugins/cache && rm -rf /tmp/x",
            "CLAUDECODE= claude plugin update cadence@workbench",
        ] {
            let got = WarnPluginCacheDelete.run(&make_bash(cmd));
            assert_eq!(got.outcome, Outcome::Allow, "{cmd}");
        }
    }
}
