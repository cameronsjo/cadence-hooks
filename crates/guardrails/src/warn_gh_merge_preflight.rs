//! Pre-flight checklist nudge before `gh pr merge`.
//!
//! Three gotchas bite repeatedly when merging PRs from the CLI:
//!
//! 1. **Draft PRs silently block merge** — `gh pr view --json mergeable,mergeStateStatus`
//!    reports `MERGEABLE`/`CLEAN` on drafts, then the merge fails with
//!    `GraphQL: Pull Request is still a draft`. Only `isDraft` reveals it.
//! 2. **Worktree checkouts break `--delete-branch`** — the server-side merge
//!    succeeds, but gh's local checkout/branch-delete step fails when the
//!    branch (or main) is checked out in another worktree, leaving the remote
//!    branch undeleted.
//! 3. **A failed `gh pr merge` may have merged anyway** — always verify with
//!    `gh pr view <n> --json mergedAt,mergeCommit` before retrying or assuming
//!    failure.
//!
//! The text never changes, so it shows once per session per agent
//! (cadence-hooks#2053). A session whose state cannot be read or written gets
//! it every time.

use cadence_hooks_core::markers::{marker_dir_is_private, session_marker, write_marker};
use cadence_hooks_core::shell::{gh_pr_subcommand, pr_flip_segments};
use cadence_hooks_core::{Check, CheckResult, HookInput};

/// Nudges a pre-flight checklist on an agent's first `gh pr merge` of a session.
pub struct WarnGhMergePreflight;

/// Returns true if `command` contains a `gh pr merge` token sequence.
///
/// Token- and segment-based to avoid substring false positives (hyphenated
/// script names, prose) while recognizing shell-wrapper bodies. Only the
/// command word folds; the `pr merge` subcommands remain case-sensitive.
fn is_gh_pr_merge(command: &str) -> bool {
    // The shared `gh pr` matcher: reserved words, transparent prefixes and
    // assignments, gh's global `-R`, and a `pr`-level `-R` are all skipped
    // (cadence-hooks#545, #778).
    pr_flip_segments(command)
        .iter()
        .any(|tokens| gh_pr_subcommand(tokens) == Some("merge"))
}

/// The marker kind of one agent's checklist in one session.
const REMINDED_MARKER_KIND: &str = "merge-preflight-reminded";

/// Has this agent of this session seen the checklist? When not, that is
/// recorded, since the caller is about to show it.
///
/// Every doubt is `false`, which reminds: no session id, a marker directory
/// another user could plant files in, or a marker that cannot be read or
/// written.
fn already_reminded(input: &HookInput) -> bool {
    if input.session_id().is_none_or(|id| id.trim().is_empty()) || !marker_dir_is_private() {
        return false;
    }
    // A subagent's reminder reaches the subagent, not the main thread.
    let marker = session_marker(input, REMINDED_MARKER_KIND, input.agent_id());
    // A regular file only: anything else squatting the name is no record.
    if std::fs::symlink_metadata(&marker).is_ok_and(|m| m.is_file()) {
        return true;
    }
    // A failed write costs a repeated reminder, never a missed one.
    let _ = write_marker(&marker, "");
    false
}

impl Check for WarnGhMergePreflight {
    fn name(&self) -> &str {
        "warn-gh-merge-preflight"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        let Some(command) = input.command() else {
            return CheckResult::allow();
        };

        if !is_gh_pr_merge(command) || already_reminded(input) {
            return CheckResult::allow();
        }

        CheckResult::nudge(
            "gh pr merge preflight: (1) drafts report MERGEABLE but fail with a GraphQL error — \
             check `gh pr view <n> --json isDraft`, run `gh pr ready <n>` first; (2) a branch \
             checked out in any worktree makes `--delete-branch` fail locally after the \
             server-side merge — delete remotely (`git push origin --delete <branch>`) and tear \
             down the clean worktree from the primary checkout (`git worktree remove <path>` + \
             delete the local branch); \
             (3) on any merge error, verify `gh pr view <n> --json mergedAt,mergeCommit` before \
             retrying — the merge may have landed.",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::Outcome;
    use cadence_hooks_core::test_builders::make_bash;

    // --- guard clause: non-matching commands stay allowed ---

    #[test]
    fn no_command_allowed() {
        let input = HookInput {
            tool_name: Some("Bash".into()),
            tool_input: None,
            cwd: None,
            ..Default::default()
        };
        let result = WarnGhMergePreflight.run(&input);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn unrelated_command_allowed() {
        let result = WarnGhMergePreflight.run(&make_bash("git status"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn gh_pr_view_allowed() {
        let result = WarnGhMergePreflight.run(&make_bash("gh pr view 5 --json mergedAt"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn gh_pr_create_allowed() {
        let result = WarnGhMergePreflight.run(&make_bash("gh pr create --title test"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn git_merge_allowed() {
        // git merge is not gh pr merge
        let result = WarnGhMergePreflight.run(&make_bash("git merge feature-branch"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    // --- happy path: gh pr merge nudges ---

    #[test]
    fn gh_pr_merge_nudges() {
        let result = WarnGhMergePreflight.run(&make_bash("gh pr merge 5 --squash"));
        assert_eq!(result.outcome, Outcome::Nudge);
        let msg = result.message.unwrap_or_default();
        assert!(
            msg.contains("git worktree remove"),
            "merge preflight should remind about worktree teardown: {msg}"
        );
    }

    #[test]
    fn case_folded_gh_pr_merge_nudges() {
        let result = WarnGhMergePreflight.run(&make_bash("GH pr merge 5 --squash"));
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    #[test]
    fn case_fold_does_not_fold_merge_subcommands() {
        let result = WarnGhMergePreflight.run(&make_bash("GH PR merge 5 --squash"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn gh_pr_merge_with_delete_branch_nudges() {
        let result = WarnGhMergePreflight.run(&make_bash("gh pr merge 5 --squash --delete-branch"));
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    #[test]
    fn gh_pr_merge_auto_nudges() {
        let result = WarnGhMergePreflight.run(&make_bash("gh pr merge --auto --squash"));
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    #[test]
    fn gh_pr_merge_in_chain_nudges() {
        let result = WarnGhMergePreflight.run(&make_bash("cd /repo && gh pr merge 12 --merge"));
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    #[test]
    fn gh_pr_merge_with_repo_flag_nudges() {
        let result = WarnGhMergePreflight.run(&make_bash("gh pr merge 7 -R owner/repo --squash"));
        assert_eq!(result.outcome, Outcome::Nudge);
    }

    // --- nudge message quality: all three gotchas present ---

    #[test]
    fn nudge_message_covers_draft_check() {
        let result = WarnGhMergePreflight.run(&make_bash("gh pr merge 5 --squash"));
        let msg = result.message.unwrap_or_default();
        assert!(
            msg.contains("isDraft"),
            "nudge should mention the isDraft pre-check: {msg}"
        );
    }

    #[test]
    fn nudge_message_covers_merged_at_verification() {
        let result = WarnGhMergePreflight.run(&make_bash("gh pr merge 5 --squash"));
        let msg = result.message.unwrap_or_default();
        assert!(
            msg.contains("mergedAt"),
            "nudge should mention post-error mergedAt verification: {msg}"
        );
    }

    #[test]
    fn nudge_message_covers_worktree_gotcha() {
        let result = WarnGhMergePreflight.run(&make_bash("gh pr merge 5 --delete-branch"));
        let msg = result.message.unwrap_or_default();
        assert!(
            msg.contains("worktree"),
            "nudge should mention the worktree/--delete-branch gotcha: {msg}"
        );
    }

    // --- once per session per agent ---

    use cadence_hooks_core::test_builders::with_marker_dir;

    fn in_session(sid: &str, agent: Option<&str>, command: &str) -> Outcome {
        let mut input = make_bash(command);
        input.session_id = Some(sid.into());
        input.agent_id = agent.map(Into::into);
        WarnGhMergePreflight.run(&input).outcome
    }

    #[test]
    fn the_checklist_shows_once_per_session_per_agent() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            // Another command never uses the reminder up.
            assert_eq!(in_session("s", None, "gh pr view 5"), Outcome::Allow);
            assert_eq!(in_session("s", None, "gh pr merge 5"), Outcome::Nudge);
            assert_eq!(in_session("s", None, "gh pr merge 6 -s"), Outcome::Allow);
            for agent in ["sub-1", "sub-2"] {
                let at = || in_session("s", Some(agent), "gh pr merge 5");
                assert_eq!(at(), Outcome::Nudge, "{agent}");
                assert_eq!(at(), Outcome::Allow, "{agent}");
            }
            assert_eq!(in_session("s2", None, "gh pr merge 5"), Outcome::Nudge);
        });
    }

    #[test]
    fn unreadable_session_state_shows_the_checklist_every_time() {
        let markers = tempfile::tempdir().unwrap();
        // The marker base is a file, so no marker can be read or written.
        let base = markers.path().join("not-a-dir");
        std::fs::write(&base, "").unwrap();
        with_marker_dir(&base, || {
            for _ in 0..2 {
                assert_eq!(in_session("s", None, "gh pr merge 5"), Outcome::Nudge);
            }
        });
        with_marker_dir(markers.path(), || {
            // No session id: nothing to key the record on.
            for sid in ["", "  "] {
                for _ in 0..2 {
                    assert_eq!(in_session(sid, None, "gh pr merge 5"), Outcome::Nudge);
                }
            }
            // A directory squats the marker's name: there, but no record.
            assert_eq!(in_session("s", None, "gh pr merge 5"), Outcome::Nudge);
            for entry in std::fs::read_dir(cadence_hooks_core::markers::marker_dir()).unwrap() {
                let path = entry.unwrap().path();
                std::fs::remove_file(&path).unwrap();
                std::fs::create_dir(&path).unwrap();
            }
            for _ in 0..2 {
                assert_eq!(in_session("s", None, "gh pr merge 5"), Outcome::Nudge);
            }
        });
    }

    // --- edge cases ---

    #[test]
    fn quoted_prose_mentioning_merge_allowed() {
        let result = WarnGhMergePreflight.run(&make_bash("echo 'remember to gh pr merge later'"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn empty_command_allowed() {
        let result = WarnGhMergePreflight.run(&make_bash(""));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn hyphenated_lookalike_allowed() {
        let result = WarnGhMergePreflight.run(&make_bash("./gh-pr-merge-helper.sh"));
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn prefixed_and_keyword_wrapped_merge_nudges() {
        // cadence-hooks#545: each was silent because the segment head was
        // compared without skipping prefixes or reserved words.
        for command in [
            "GH_TOKEN=x gh pr merge 5",
            "env GH_TOKEN=x gh pr merge 5",
            "time gh pr merge 5 --squash",
            "command gh pr merge 5",
            "nohup gh pr merge 5",
            "exec gh pr merge 5",
            "for p in 1 2; do gh pr merge $p; done",
            "if true; then gh pr merge 5; fi",
        ] {
            let result = WarnGhMergePreflight.run(&make_bash(command));
            assert_eq!(result.outcome, Outcome::Nudge, "{command}");
        }
    }

    #[test]
    fn the_rewrites_wins_and_controls_hold() {
        for command in ["bash -c 'gh pr merge 5'", "/opt/homebrew/bin/gh pr merge 5"] {
            let result = WarnGhMergePreflight.run(&make_bash(command));
            assert_eq!(result.outcome, Outcome::Nudge, "{command}");
        }
        for command in [
            "echo 'gh pr merge 5'",
            "gh pr comment 5 --body 'run gh pr merge 5 next'",
            "GH_TOKEN=x gh pr view 5",
        ] {
            let result = WarnGhMergePreflight.run(&make_bash(command));
            assert_eq!(result.outcome, Outcome::Allow, "{command}");
        }
    }

    #[test]
    fn retargeted_merge_nudges() {
        // cadence-hooks#1070 review I4: gh's global and `pr`-level `-R`.
        for command in [
            "gh -R o/r pr merge 5",
            "gh --repo=o/r pr merge 5",
            "gh pr -R o/r merge 5",
        ] {
            let result = WarnGhMergePreflight.run(&make_bash(command));
            assert_eq!(result.outcome, Outcome::Nudge, "{command}");
        }
        let result = WarnGhMergePreflight.run(&make_bash("gh -R o/r pr view 5"));
        assert_eq!(result.outcome, Outcome::Allow);
    }
}
