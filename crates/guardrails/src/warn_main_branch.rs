//! Warn when editing on the main branch without a feature branch.
//!
//! Fires once per session (tracked via a temp-file marker) to nudge the
//! user toward creating a feature branch before making changes.
//!
//! Three ways to silence:
//! - **Per-repo, time-bounded**: `cadence-hooks guardrails dismiss-main-branch-warn --for <duration>`
//!   — see [`crate::dismiss_main_branch_warn`]. Caps at 24h.
//! - **Per-repo, permanent**: set `CADENCE_ALLOW_MAIN=true` in
//!   `<repo>/.claude/settings.json`'s `env` block. For repos where main IS
//!   the working branch by design (personal scratchpads, dotfiles, vaults).
//! - **User-global, permanent**: same env var in `~/.claude/settings.json`.
//!
//! Edits inside any `.claude/` directory are exempt automatically — worktrees
//! under `.claude/worktrees/` (always on an intentional feature branch) and the
//! user's `~/.claude/` config and memory tree. Plan documents under `docs/plans/`
//! are exempt too: cadence mandates copying approved plans there on the default
//! branch. That work is never the branch-worthy product change the warning targets.

use crate::dismiss_main_branch_warn;
use cadence_hooks_core::{BypassKind, BypassProvenance, Check, CheckResult, HookInput, Outcome};
use std::path::{Path, PathBuf};

// `git_dir_for_input`, `is_claude_managed_dir`, and `is_any_plans_dir` all live
// in `cadence_hooks_core::worktree` now, so `warn-main-branch` and
// `enforce-worktree` each import the single core definition rather than
// `enforce` borrowing this guard's copy (`git_dir_for_input` relocated in
// cadence-hooks#164; the carve-out predicates in #236).
use cadence_hooks_core::worktree::{git_dir_for_input, is_any_plans_dir, is_claude_managed_dir};

/// Returns true if the branch name is a default branch (`main` or `master`).
fn is_default_branch(branch: &str) -> bool {
    branch == "main" || branch == "master"
}

/// Resolve `CADENCE_ALLOW_MAIN` for a repo the same way `enforce-worktree`
/// does — the shared resolution, not warn's old env-only read (cadence-hooks#164).
///
/// Two truthy sources, either opts the repo out permanently: the **process
/// env** (session-wide), or — when process env doesn't set it — the target
/// **repo's own tracked Claude settings** (`.claude/settings.json`'s `env`
/// block), gated on a primary checkout so a linked worktree's settings can't
/// speak for the repo. Before this collapse, warn honored *only* the process
/// env, so a by-design-main repo (dotfiles, a vault) that declared the flag in
/// its settings — as `enforce-worktree` already respects — still got nudged on
/// `main`. Truthy is `"1"`/`"true"`/`"yes"` (trimmed, case-insensitive) via the
/// shared [`is_truthy`](cadence_hooks_core::worktree::is_truthy). Absent /
/// unparsable settings declare nothing and fall through (ADR-0001).
///
/// The process-env `CADENCE_ALLOW_MAIN` value is passed in (`env_value`) rather
/// than read here, so tests need no env mutation (cadence-hooks#486).
fn is_main_allowed_with(repo_root: &Path, env_value: Option<&str>) -> bool {
    use cadence_hooks_core::worktree::{is_truthy, settings_speak_for_repo};
    let env_allowed = is_truthy(env_value);
    if env_allowed {
        return true;
    }
    // Repo-declared: the target repo's own tracked settings, gated on a primary
    // checkout so a linked worktree's settings can't speak for the repo. A
    // submodule inside a linked worktree speaks for its own repo (#1937 review).
    settings_speak_for_repo(&repo_root.to_string_lossy())
        && is_truthy(
            cadence_hooks_core::config::repo_env_flag(repo_root, "CADENCE_ALLOW_MAIN").as_deref(),
        )
}

/// What the on-disk read of `.git` can say about a directory.
enum DiskRead {
    /// The answer git would give: `Some((branch, repo_root))`, or `None` when
    /// git would find no repository at all.
    Certain(Option<(String, String)>),
    /// A layout where the disk read and git can disagree. Ask git.
    Uncertain,
}

/// The checked-out branch and repo root for `dir`, or `None` when git reports
/// no branch (not a repo, detached HEAD, refused repo). Advisory, so every
/// failure is `None` and the check allows (ADR-0001).
///
/// The common case reads `.git` from disk through the shared `GitState`
/// resolver. That replaced two `git -C` spawns that ran on every Edit/Write
/// and made this the slowest hook on the Write path (~24 ms against a ~3 ms
/// process floor). `repo_root` is canonicalized exactly as `--show-toplevel`
/// is, so session-marker keys are unchanged. Wherever the disk read could
/// disagree with git ([`read_from_disk`] lists them), git answers instead, so
/// the verdict is git's in every layout.
fn branch_and_root(dir: &Path) -> Option<(String, String)> {
    match read_from_disk(dir) {
        DiskRead::Certain(answer) => answer,
        DiskRead::Uncertain => ask_git(dir),
    }
}

/// The disk read, and whether it is certain to match git. Uncertain when:
/// - git's discovery is redirected by environment (`GIT_DIR`, `GIT_WORK_TREE`,
///   `GIT_CEILING_DIRECTORIES`, `GIT_DISCOVERY_ACROSS_FILESYSTEM`);
/// - the path runs through a `.git` directory (git has no work tree there);
/// - `GitState` finds nothing but some ancestor has a `.git` entry (git skips
///   a `.git` without `HEAD` and keeps climbing; the walk stops);
/// - HEAD is detached, names something other than a branch, or is the reftable
///   placeholder `refs/heads/.invalid`;
/// - a bare repository sits between the directory and the work tree root (git
///   finds the bare repository first);
/// - the work tree is owned by another user (git may refuse it as dubious
///   ownership, depending on `safe.directory`);
/// - the repository config moves or removes the work tree (`core.worktree`,
///   `core.bare = true`) or may do so from elsewhere (per-worktree config via
///   `extensions.worktreeConfig`, or an `include`);
/// - the platform is Windows, where `std::fs::canonicalize` returns a
///   `\\?\C:\…` path and git prints `C:/…`. The root keys the session marker
///   and the `dismiss-main-branch-warn` snooze (written from git's form), so a
///   different spelling of the same root would silently ignore a snooze.
fn read_from_disk(dir: &Path) -> DiskRead {
    read_from_disk_with_env(dir, |v| std::env::var_os(v).is_some())
}

/// [`read_from_disk`] with the env lookup injected, so a test can exercise the
/// discovery-env deferral without mutating process env that every concurrent
/// test's `git` child would inherit (cameronsjo/cadence-hooks#1112).
fn read_from_disk_with_env(dir: &Path, env_is_set: impl Fn(&str) -> bool) -> DiskRead {
    if cfg!(windows) {
        return DiskRead::Uncertain;
    }
    use cadence_hooks_core::gitstate::GitState;
    const DISCOVERY_ENV: [&str; 4] = [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    ];
    if DISCOVERY_ENV.iter().any(|v| env_is_set(v)) {
        return DiskRead::Uncertain;
    }
    // A directory that does not exist fails `git -C` too.
    let Ok(canonical) = std::fs::canonicalize(dir) else {
        return DiskRead::Certain(None);
    };
    if canonical.components().any(|c| c.as_os_str() == ".git") {
        return DiskRead::Uncertain;
    }
    let Some(state) = GitState::resolve(&canonical) else {
        let any_dot_git = canonical.ancestors().any(|a| a.join(".git").exists());
        return if any_dot_git {
            DiskRead::Uncertain
        } else {
            DiskRead::Certain(None)
        };
    };
    let Some(branch) = state.branch.filter(|b| b != ".invalid") else {
        return DiskRead::Uncertain;
    };
    let bare_in_between = canonical
        .ancestors()
        .take_while(|a| *a != state.repo_root.as_path())
        .any(looks_like_bare_repo);
    if bare_in_between
        || owned_by_someone_else(&state.repo_root)
        || config_moves_work_tree(&state.git_common_dir)
    {
        return DiskRead::Uncertain;
    }
    DiskRead::Certain(Some((
        branch,
        state.repo_root.to_string_lossy().into_owned(),
    )))
}

/// Whether the repository's config could make git's work tree differ from
/// the `.git` parent the disk walk found: `core.worktree` set, `core.bare`
/// true, per-worktree config enabled, or any include (whose target this does
/// not follow). Deliberately coarse; a false positive only costs a git call.
/// An unreadable config (other than a missing one) is uncertain too.
fn config_moves_work_tree(common_dir: &Path) -> bool {
    let text = match std::fs::read_to_string(common_dir.join("config")) {
        Ok(text) => text,
        Err(e) => return e.kind() != std::io::ErrorKind::NotFound,
    };
    let truthy = |v: &str| matches!(v.to_ascii_lowercase().as_str(), "true" | "yes" | "on" | "1");
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('#') || line.starts_with(';') || line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            // `[core]`, `[include]`, `[includeIf "gitdir:..."]`: the section
            // name is the first word, compared case-insensitively.
            section = header
                .trim_end_matches(']')
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if section == "include" || section == "includeif" {
                return true;
            }
            continue;
        }
        let (key, value) = match line.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
            // A bare key is boolean true in git config.
            None => (line.to_ascii_lowercase(), "true"),
        };
        match (section.as_str(), key.as_str()) {
            ("core", "worktree") => return true,
            ("core", "bare") if truthy(value) => return true,
            ("extensions", "worktreeconfig") if truthy(value) => return true,
            _ => {}
        }
    }
    false
}

/// The shape git's discovery accepts as a bare repository.
fn looks_like_bare_repo(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && dir.join("objects").is_dir() && dir.join("refs").is_dir()
}

#[cfg(unix)]
fn owned_by_someone_else(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    std::fs::metadata(path).is_ok_and(|m| m.uid() != me)
}

/// Non-Unix targets never reach the ownership check: Windows defers to git at
/// the top of [`read_from_disk`], and this stub only keeps other targets
/// compiling.
#[cfg(not(unix))]
fn owned_by_someone_else(_path: &Path) -> bool {
    false
}

/// The pre-`GitState` resolution: ask git for the branch and the root.
fn ask_git(dir: &Path) -> Option<(String, String)> {
    use cadence_hooks_core::shell::{GitSpawn, run_git_bounded};
    use std::process::Command;
    let dir_arg = dir.to_string_lossy();
    let query = |args: &[&str]| -> Option<String> {
        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(&*dir_arg).args(args);
        match run_git_bounded(&mut cmd) {
            GitSpawn::Completed(out) if out.status.success() => {
                Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
            }
            // Advisory: a truncated answer is a wrong answer.
            GitSpawn::Completed(_)
            | GitSpawn::Truncated(_)
            | GitSpawn::SpawnFailed
            | GitSpawn::TimedOut => None,
        }
    };
    let branch = query(&["symbolic-ref", "--short", "HEAD"])?;
    let root = query(&["rev-parse", "--show-toplevel"])?;
    Some((branch, root))
}

/// Pure decision: should we warn about editing on this branch?
///
/// Returns `Nudge` if on a default branch, not already warned this session,
/// not currently snoozed, and not permanently allowed via env var.
fn should_warn(branch: &str, already_warned: bool, snoozed: bool, allowed: bool) -> CheckResult {
    if !is_default_branch(branch) {
        return CheckResult::allow();
    }

    if allowed || snoozed || already_warned {
        return CheckResult::allow();
    }

    CheckResult::nudge(format!(
        "You're editing files directly on '{branch}'. \
         Ask the user: should this work be on a feature branch instead?\n\
         To silence for this session: cadence-hooks guardrails dismiss-main-branch-warn --for 2h\n\
         To silence permanently for this repo: set CADENCE_ALLOW_MAIN=true in .claude/settings.json"
    ))
}

/// Warns once per session when the current branch is `main` or `master`.
pub struct WarnMainBranch;

impl WarnMainBranch {
    /// Build the per-session marker path scoped to a specific repo root.
    ///
    /// Delegates to the shared [`cadence_hooks_core::markers::session_marker`]
    /// primitive: keyed on the Claude Code session id (stable across a session's
    /// many separate hook processes — the pre-CP0 `PPID`→pid scheme re-warned
    /// every edit because `PPID` is never exported, #133) and the repo-root hash,
    /// under the private 0700 marker dir.
    fn marker_path(input: &HookInput, repo_root: &str) -> PathBuf {
        cadence_hooks_core::markers::session_marker(input, "main-branch-warned", Some(repo_root))
    }
}

impl Check for WarnMainBranch {
    fn name(&self) -> &str {
        "warn-main-branch"
    }

    fn spawns_subprocesses(&self) -> bool {
        true
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        self.run_with_env_allow(input, std::env::var("CADENCE_ALLOW_MAIN").ok().as_deref())
    }
}

impl WarnMainBranch {
    /// [`Check::run`] with the process-env `CADENCE_ALLOW_MAIN` value passed in
    /// rather than read live, so tests need no env mutation (cadence-hooks#486).
    fn run_with_env_allow(&self, input: &HookInput, env_allow: Option<&str>) -> CheckResult {
        let dir = git_dir_for_input(input);

        // Edits inside a `.claude/` directory are tooling, config, or worktree
        // work, and plan docs under `docs/plans/` are mandated on the default
        // branch — never the branch-worthy product change this warns about. Skip
        // the warning (and the git-state walk below) entirely. (issues #33, #35, #226)
        if is_claude_managed_dir(&dir) || is_any_plans_dir(&dir) {
            return CheckResult::allow();
        }

        // Branch detection scoped to the edited file's repo, not CWD's repo, so
        // a nested checkout under a parent session still resolves its own
        // `.git`. Read from disk when that answer is certain to match git's,
        // else asked of git itself (see `branch_and_root`).
        let Some((branch, repo_root)) = branch_and_root(&dir) else {
            return CheckResult::allow();
        };

        if !is_default_branch(&branch) {
            return CheckResult::allow();
        }

        let marker = Self::marker_path(input, &repo_root);
        let already_warned = marker.exists();
        let snoozed = dismiss_main_branch_warn::is_snoozed_now(input, Path::new(&repo_root));
        let allowed = is_main_allowed_with(Path::new(&repo_root), env_allow);

        let result = should_warn(&branch, already_warned, snoozed, allowed);

        if result.outcome == Outcome::Nudge {
            let _ = cadence_hooks_core::markers::write_marker(&marker, "");
            return result;
        }

        // The nudge was suppressed. Attribute it to an active dismissal when that
        // is *why* it went quiet — a default branch, not already warned this
        // session, and snoozed. A permanent `CADENCE_ALLOW_MAIN` allow is the
        // by-design config for main-mode repos (dotfiles, vaults), not a bypass
        // worth a line per edit, so it stays a bare allow.
        if snoozed && is_default_branch(&branch) && !already_warned {
            let meta = dismiss_main_branch_warn::read_meta(input, Path::new(&repo_root));
            return CheckResult::allow_bypassed(BypassProvenance {
                kind: BypassKind::Dismissal,
                mechanism: "dismiss-main-branch-warn".to_string(),
                reason: meta.as_ref().and_then(|m| m.reason.clone()),
                expires_at: meta.as_ref().and_then(|m| m.expires_at),
                armed_by_session: meta.and_then(|m| m.session_id),
            });
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::test_builders::with_marker_dir;
    use cadence_hooks_core::worktree::is_plan_doc_dir;
    use std::process::Command;

    #[test]
    fn main_branch_warns() {
        let result = should_warn("main", false, false, false);
        assert_eq!(result.outcome, Outcome::Nudge);
        assert!(
            result
                .message
                .as_deref()
                .expect("nudge should have a message")
                .contains("main")
        );
    }

    #[test]
    fn master_branch_warns() {
        let result = should_warn("master", false, false, false);
        assert_eq!(result.outcome, Outcome::Nudge);
        assert!(
            result
                .message
                .as_deref()
                .expect("nudge should have a message")
                .contains("master")
        );
    }

    #[test]
    fn feature_branch_allows() {
        let result = should_warn("feat/new-feature", false, false, false);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn develop_branch_allows() {
        let result = should_warn("develop", false, false, false);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn already_warned_allows() {
        let result = should_warn("main", true, false, false);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn already_warned_master_allows() {
        let result = should_warn("master", true, false, false);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn empty_branch_allows() {
        let result = should_warn("", false, false, false);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn is_default_branch_main() {
        assert!(is_default_branch("main"));
    }

    #[test]
    fn is_default_branch_master() {
        assert!(is_default_branch("master"));
    }

    #[test]
    fn is_default_branch_feature() {
        assert!(!is_default_branch("feat/something"));
    }

    #[test]
    fn is_default_branch_not_substring() {
        assert!(!is_default_branch("main-backup"));
        assert!(!is_default_branch("hotfix/master-fix"));
    }

    // --- edge case hardening ---

    #[test]
    fn release_branch_allows() {
        let result = should_warn("release/1.0", false, false, false);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn warn_message_contains_branch() {
        let result = should_warn("master", false, false, false);
        assert!(
            result
                .message
                .as_deref()
                .expect("nudge should have a message")
                .contains("master")
        );
    }

    // --- Regression: nested-repo branch resolution (issue #26) ---
    // When CWD is an outer repo and the edited file is in a nested inner repo,
    // branch resolution must follow the file path, not CWD. Using `git -C
    // <file_parent>` lets git walk upward to find the nearest .git.

    fn make_edit_input(file_path: Option<&str>) -> HookInput {
        HookInput {
            tool_name: Some("Edit".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: file_path.map(Into::into),
                path: None,
                command: None,
                content: None,
                new_string: None,
                old_string: None,
                ..Default::default()
            }),
            cwd: None,
            ..Default::default()
        }
    }

    #[test]
    fn git_dir_uses_file_parent_for_nested_path() {
        let input = make_edit_input(Some("/tmp/outer/inner/file.txt"));
        assert_eq!(
            git_dir_for_input(&input),
            PathBuf::from("/tmp/outer/inner"),
            "git -C target should be the directory containing the edited file"
        );
    }

    #[test]
    fn git_dir_falls_back_to_cwd_for_bash() {
        let input = HookInput {
            tool_name: Some("Bash".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: None,
                path: None,
                command: Some("git status".into()),
                content: None,
                new_string: None,
                old_string: None,
                ..Default::default()
            }),
            cwd: None,
            ..Default::default()
        };
        assert_eq!(
            git_dir_for_input(&input),
            PathBuf::from("."),
            "Bash hooks have no file path; should fall back to CWD"
        );
    }

    #[test]
    fn git_dir_falls_back_for_bare_filename() {
        // Path with no parent (or empty parent) should fall back to CWD
        // rather than passing an empty string to `git -C`.
        let input = make_edit_input(Some("file.txt"));
        assert_eq!(git_dir_for_input(&input), PathBuf::from("."));
    }

    #[test]
    fn git_dir_handles_no_tool_input() {
        let input = HookInput {
            tool_name: Some("Edit".into()),
            tool_input: None,
            cwd: None,
            ..Default::default()
        };
        assert_eq!(git_dir_for_input(&input), PathBuf::from("."));
    }

    fn input_with_session(sid: &str) -> HookInput {
        HookInput {
            session_id: Some(sid.into()),
            ..Default::default()
        }
    }

    #[test]
    fn marker_path_differs_per_repo() {
        // Two different repo roots should produce distinct marker paths
        // so a snooze in one repo doesn't suppress warnings in another.
        let input = input_with_session("sid");
        let a = WarnMainBranch::marker_path(&input, "/tmp/repo-a");
        let b = WarnMainBranch::marker_path(&input, "/tmp/repo-b");
        assert_ne!(a, b, "marker path must include a repo-specific hash");
    }

    #[test]
    fn marker_path_stable_for_same_repo() {
        // Same repo root and session, called twice, should produce the same
        // marker path so suppression works.
        let input = input_with_session("sid");
        let a = WarnMainBranch::marker_path(&input, "/tmp/repo");
        let b = WarnMainBranch::marker_path(&input, "/tmp/repo");
        assert_eq!(a, b);
    }

    #[test]
    fn marker_path_differs_per_session() {
        // The #133 fix: the marker is keyed on the session id, so two sessions
        // in the same repo each get their own once-per-session nudge.
        let a = WarnMainBranch::marker_path(&input_with_session("sid-a"), "/tmp/repo");
        let b = WarnMainBranch::marker_path(&input_with_session("sid-b"), "/tmp/repo");
        assert_ne!(a, b, "marker must be session-scoped");
    }

    #[test]
    fn main_with_prefix_allows() {
        // "fix/main-page" is not the main branch
        let result = should_warn("fix/main-page", false, false, false);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    // --- snooze (issue #16) ---

    #[test]
    fn snoozed_main_allows() {
        // Active snooze suppresses the nudge even on a fresh session.
        let result = should_warn("main", false, true, false);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn snoozed_master_allows() {
        let result = should_warn("master", false, true, false);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn snoozed_takes_precedence_over_already_warned() {
        // Both flags set is still allow — order doesn't matter.
        let result = should_warn("main", true, true, false);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn warn_message_mentions_dismiss_command() {
        let result = should_warn("main", false, false, false);
        let msg = result
            .message
            .as_deref()
            .expect("nudge should have a message");
        assert!(
            msg.contains("dismiss-main-branch-warn"),
            "warn message should hint at the dismiss command: {msg}"
        );
    }

    // --- permanent allow via CADENCE_ALLOW_MAIN ---

    #[test]
    fn allowed_main_allows() {
        let result = should_warn("main", false, false, true);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn allowed_master_allows() {
        let result = should_warn("master", false, false, true);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn allowed_overrides_warned_and_snoozed() {
        // Permanent allow trumps every other input. A repo opted out via
        // CADENCE_ALLOW_MAIN should never see the warning, regardless of
        // session state.
        let result = should_warn("main", true, true, true);
        assert_eq!(result.outcome, Outcome::Allow);
    }

    #[test]
    fn warn_message_mentions_permanent_allow() {
        let result = should_warn("main", false, false, false);
        let msg = result
            .message
            .as_deref()
            .expect("nudge should have a message");
        assert!(
            msg.contains("CADENCE_ALLOW_MAIN"),
            "warn message should mention the permanent opt-out: {msg}"
        );
    }

    #[test]
    fn warn_message_uses_2h_default_duration() {
        let result = should_warn("main", false, false, false);
        let msg = result
            .message
            .as_deref()
            .expect("nudge should have a message");
        assert!(
            msg.contains("--for 2h"),
            "warn message should suggest 2h default snooze: {msg}"
        );
    }

    // `CADENCE_ALLOW_MAIN` truthy parsing is now the shared
    // `core::worktree::is_truthy` (tested there); warn's own duplicate was
    // removed with the #164 resolution collapse. Repo-declared resolution is
    // covered by `run()`-level tests below.

    // --- .claude/ directory carve-out (issues #33, #35) ---

    #[test]
    fn claude_worktree_dir_is_managed() {
        // #33 scenarios 1 & 2: a worktree path is exempt regardless of the
        // branch it sits on (feat-foo or main).
        assert!(is_claude_managed_dir(Path::new(
            "/Users/x/repo/.claude/worktrees/feat-foo"
        )));
    }

    #[test]
    fn claude_worktree_nested_repo_is_managed() {
        // #33 scenario 4: a nested-repo worktree layout still matches because
        // the `.claude` component appears anywhere in the path.
        assert!(is_claude_managed_dir(Path::new(
            "/Users/x/repo/inner/.claude/worktrees/x/crates/guardrails/src"
        )));
    }

    #[test]
    fn home_claude_memory_dir_is_managed() {
        // #35: the auto-written memory tree under ~/.claude is exempt even
        // though ~/.claude is itself a git repo that can sit on main.
        assert!(is_claude_managed_dir(Path::new(
            "/Users/x/.claude/projects/some-proj/memory"
        )));
    }

    #[test]
    fn plain_repo_dir_is_not_managed() {
        // #33 scenario 3: a normal checkout still gets the warning on main.
        assert!(!is_claude_managed_dir(Path::new("/Users/x/repo/src")));
    }

    #[test]
    fn claude_lookalike_dirs_are_not_managed() {
        // Exact-component match: names that merely contain "claude" are not a
        // `.claude` segment and must still warn.
        assert!(!is_claude_managed_dir(Path::new("/Users/x/repo/myclaude")));
        assert!(!is_claude_managed_dir(Path::new(
            "/Users/x/.claude-old/foo"
        )));
    }

    #[test]
    fn relative_dot_dir_is_not_managed() {
        // The Bash fallback resolves to ".", which has no `.claude` component.
        assert!(!is_claude_managed_dir(Path::new(".")));
    }

    #[test]
    fn claude_parentdir_escape_still_warns() {
        // #152: a crafted `..` that escapes the `.claude` segment must not spoof
        // the carve-out — the normalized dir is `.../src`, so it still warns.
        assert!(!is_claude_managed_dir(Path::new(
            "/Users/x/repo/.claude/../src"
        )));
    }

    #[test]
    fn claude_curdir_segment_still_managed() {
        // A `.` segment inside a `.claude` path is a no-op and stays exempt.
        assert!(is_claude_managed_dir(Path::new(
            "/Users/x/repo/.claude/./worktrees/f"
        )));
    }

    // --- docs/plans carve-out (#226) ---
    // Approved plans are copied to docs/plans/ on the default branch by design
    // (cadence's plan-execution rule mandates it), so plan-doc authoring there
    // is not the branch-worthy product change this warning targets.

    #[test]
    fn docs_plans_dir_is_plan_doc() {
        assert!(is_plan_doc_dir(Path::new("/Users/x/repo/docs/plans")));
    }

    #[test]
    fn nested_under_docs_plans_is_plan_doc() {
        // A subdirectory beneath docs/plans/ (e.g. an archive folder) still counts.
        assert!(is_plan_doc_dir(Path::new(
            "/Users/x/repo/docs/plans/2026/q2"
        )));
    }

    #[test]
    fn plan_doc_dir_requires_docs_parent() {
        // A bare `plans/` without an immediate `docs/` parent is not exempt —
        // a product `plans/` dir must still warn on main.
        assert!(!is_plan_doc_dir(Path::new("/Users/x/repo/plans")));
        assert!(!is_plan_doc_dir(Path::new("/Users/x/repo/src/plans")));
    }

    #[test]
    fn docs_without_plans_is_not_plan_doc() {
        // Other docs subdirs (adr, architecture) are process/product docs that
        // should still warn on main.
        assert!(!is_plan_doc_dir(Path::new("/Users/x/repo/docs")));
        assert!(!is_plan_doc_dir(Path::new("/Users/x/repo/docs/adr")));
    }

    #[test]
    fn plan_doc_lookalike_dirs_are_not_exempt() {
        // Exact-component match: `mydocs/plans` or `docs-old/plans` are not the
        // canonical docs/plans path.
        assert!(!is_plan_doc_dir(Path::new("/Users/x/repo/mydocs/plans")));
        assert!(!is_plan_doc_dir(Path::new("/Users/x/repo/docs-old/plans")));
    }

    #[test]
    fn plan_doc_dir_components_must_be_consecutive() {
        // `docs/` then a different dir then `plans/` is not the canonical path.
        assert!(!is_plan_doc_dir(Path::new("/Users/x/repo/docs/foo/plans")));
    }

    #[test]
    fn plan_doc_parentdir_escape_still_warns() {
        // #152: `docs/plans/../../src` normalizes to `.../src`, so a crafted `..`
        // escaping the plan-doc carve-out must still warn for a real product file.
        assert!(!is_plan_doc_dir(Path::new(
            "/Users/x/repo/docs/plans/../../src"
        )));
    }

    #[test]
    fn plan_doc_curdir_segment_still_exempt() {
        // A `.` segment inside docs/plans is a no-op and stays exempt.
        assert!(is_plan_doc_dir(Path::new("/Users/x/repo/docs/plans/./q2")));
    }

    #[test]
    fn plan_doc_leading_parentdir_relative_still_exempt() {
        // A leading `..` with no preceding component to pop leaves `docs/plans`
        // intact, so a relative plan-doc path stays exempt.
        assert!(is_plan_doc_dir(Path::new("../docs/plans")));
    }

    // --- bypass attribution via run() (real repo on main) ---
    //
    // The `should_warn` tests above cover the pure decision; these exercise the
    // full `run()` path where a suppressed nudge is (or isn't) attributed to an
    // active dismissal. A real git repo on `main` is needed because run()
    // resolves branch + toplevel from the on-disk `.git`.
    //
    // Every test that reaches `run()` runs inside `with_marker_dir` with its
    // own tempdir. `session_marker` re-reads the process-global
    // `CADENCE_MARKER_DIR` on every call, and other modules in this test binary
    // (`enforce_worktree`, `guard_container_rm`, `guard_op_vault_scan`,
    // `warn_entry_posture`, `guard_browser_device`) set it under the shared
    // lock. Without the lock, a test that plants a marker and then calls
    // `run()` can write and read in two different directories (CAM-2368, the
    // same shape as #1672).

    /// Init a git repo checked out on `main` in a fresh tempdir; return the
    /// tempdir plus the git-resolved (canonical) repo root.
    fn init_repo_on_main() -> (tempfile::TempDir, String) {
        let tmp = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| git_in(tmp.path(), args);
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "t@t"]);
        git(&["config", "user.name", "t"]);
        std::fs::write(tmp.path().join("f.txt"), "x").unwrap();
        git(&["add", "f.txt"]);
        git(&["commit", "-q", "-m", "init"]);
        let root = cadence_hooks_core::shell::git_command(
            &tmp.path().to_string_lossy(),
            &["rev-parse", "--show-toplevel"],
        )
        .expect("temp repo resolves a toplevel");
        (tmp, root)
    }

    fn edit_input_in(repo: &Path, session: &str) -> HookInput {
        HookInput {
            tool_name: Some("Edit".into()),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: Some(repo.join("src.rs").to_string_lossy().into_owned()),
                new_string: Some("x".into()),
                old_string: Some("y".into()),
                ..Default::default()
            }),
            cwd: Some(repo.to_string_lossy().into_owned()),
            session_id: Some(session.into()),
            ..Default::default()
        }
    }

    /// Write the session-scoped snooze marker + provenance sidecar the guard
    /// reads, keyed on the same `(input, repo_root)` as the reader.
    fn arm_snooze(input: &HookInput, repo_root: &str, reason: Option<&str>) {
        let marker = cadence_hooks_core::markers::session_marker(
            input,
            "main-branch-snooze",
            Some(repo_root),
        );
        let until = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        cadence_hooks_core::markers::write_marker(&marker, &format!("{until}\n")).unwrap();
        let sidecar = crate::snooze_meta::sidecar_for(&marker);
        let meta = crate::snooze_meta::SnoozeMeta {
            reason: reason.map(str::to_string),
            session_id: input.session_id().map(str::to_string),
            armed_at: Some(1),
            expires_at: Some(until as i64),
        };
        cadence_hooks_core::markers::write_marker(&sidecar, &meta.to_json()).unwrap();
    }

    /// `CADENCE_ALLOW_WORKTREE_ELSEWHERE` belongs to `warn-worktree-location`
    /// alone and silences nothing here; `CADENCE_ALLOW_MAIN` in the same file
    /// is the control that proves the file is read.
    #[test]
    fn worktree_elsewhere_switch_does_not_silence_the_nudge() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            let (tmp, _root) = init_repo_on_main();
            let settings = tmp.path().join(".claude").join("settings.json");
            std::fs::create_dir_all(tmp.path().join(".claude")).unwrap();
            std::fs::write(
                &settings,
                r#"{"env":{"CADENCE_ALLOW_WORKTREE_ELSEWHERE":"true"}}"#,
            )
            .unwrap();
            let input = edit_input_in(tmp.path(), "elsewhere-switch-a");
            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(r.outcome, Outcome::Nudge, "{:?}", r.message);

            std::fs::write(&settings, r#"{"env":{"CADENCE_ALLOW_MAIN":"true"}}"#).unwrap();
            let input = edit_input_in(tmp.path(), "elsewhere-switch-b");
            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(r.outcome, Outcome::Allow, "control: {:?}", r.message);
        });
    }

    #[test]
    fn snooze_suppressed_nudge_attributes_dismissal() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            let (tmp, root) = init_repo_on_main();
            let input = edit_input_in(tmp.path(), "warn-bypass-a");
            arm_snooze(&input, &root, Some("wrap-up edits on dotfiles"));

            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(
                r.outcome,
                Outcome::Allow,
                "active snooze suppresses the nudge"
            );
            let prov = r.bypass.expect("suppressed nudge carries provenance");
            assert_eq!(prov.kind, BypassKind::Dismissal);
            assert_eq!(prov.mechanism, "dismiss-main-branch-warn");
            assert_eq!(prov.reason.as_deref(), Some("wrap-up edits on dotfiles"));
            assert_eq!(prov.armed_by_session.as_deref(), Some("warn-bypass-a"));
        });
    }

    #[test]
    fn snooze_without_sidecar_attributes_dismissal_with_none_reason() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            // A snooze armed before the sidecar existed still attributes a Dismissal,
            // just with no reason/session (the guard tolerates a missing sidecar).
            let (tmp, root) = init_repo_on_main();
            let input = edit_input_in(tmp.path(), "warn-bypass-legacy");
            let marker = cadence_hooks_core::markers::session_marker(
                &input,
                "main-branch-snooze",
                Some(&root),
            );
            let until = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 3600;
            cadence_hooks_core::markers::write_marker(&marker, &format!("{until}\n")).unwrap();

            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(r.outcome, Outcome::Allow);
            let prov = r.bypass.expect("still attributes a dismissal");
            assert_eq!(prov.kind, BypassKind::Dismissal);
            assert_eq!(prov.reason, None, "missing sidecar → no reason");
            assert_eq!(prov.armed_by_session, None);
        });
    }

    #[test]
    fn already_warned_allow_carries_no_bypass() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            // Once the session has been warned, a later edit is a plain dedup allow —
            // NOT a bypass — even if a snooze is also present. The `!already_warned`
            // guard on attribution must hold.
            let (tmp, root) = init_repo_on_main();
            let input = edit_input_in(tmp.path(), "warn-bypass-warned");
            arm_snooze(&input, &root, Some("some reason"));
            // Pre-plant the once-per-session "warned" marker.
            let warned = cadence_hooks_core::markers::session_marker(
                &input,
                "main-branch-warned",
                Some(&root),
            );
            cadence_hooks_core::markers::write_marker(&warned, "").unwrap();

            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(r.outcome, Outcome::Allow);
            assert!(
                r.bypass.is_none(),
                "an already-warned dedup allow is not a bypass"
            );
        });
    }

    #[test]
    fn feature_branch_edit_carries_no_bypass() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            // Off a default branch there's nothing to bypass — bare allow.
            let (tmp, _root) = init_repo_on_main();
            git_in(tmp.path(), &["checkout", "-q", "-b", "feat/x"]);
            let input = edit_input_in(tmp.path(), "warn-bypass-feat");
            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(r.outcome, Outcome::Allow);
            assert!(r.bypass.is_none(), "feature-branch allow is not a bypass");
        });
    }

    // --- repo-declared CADENCE_ALLOW_MAIN (#164 resolution collapse) ---
    //
    // These tests drive `run_with_env_allow(.., None)`, so the process-env
    // `CADENCE_ALLOW_MAIN` (which a Claude session may ambiently set) is never
    // read and the *repo-declared* source is what allows; no env lock is needed
    // (cadence-hooks#486).

    /// A submodule checked out inside a linked worktree is not a primary
    /// checkout (#1937), but its own settings still speak for its own repo,
    /// so a by-design-main submodule stays silent (#1937 review).
    #[test]
    fn linked_worktree_submodule_honors_its_own_allow_main() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            let tmp = tempfile::tempdir().unwrap();
            let (_primary_sub, linked_sub) =
                cadence_hooks_core::git_fixtures::superproject_with_linked_submodule(tmp.path());
            git_in(&linked_sub, &["checkout", "-q", "main"]);
            let input = edit_input_in(&linked_sub, "warn-allow-linked-submodule");
            assert_eq!(
                WarnMainBranch.run_with_env_allow(&input, None).outcome,
                Outcome::Nudge,
                "control: on main with no declaration it nudges"
            );
            let claude = linked_sub.join(".claude");
            std::fs::create_dir_all(&claude).unwrap();
            std::fs::write(
                claude.join("settings.json"),
                r#"{"env":{"CADENCE_ALLOW_MAIN":"true"}}"#,
            )
            .unwrap();
            let input = edit_input_in(&linked_sub, "warn-allow-linked-submodule-2");
            assert_eq!(
                WarnMainBranch.run_with_env_allow(&input, None).outcome,
                Outcome::Allow
            );
        });
    }

    #[test]
    fn repo_declared_allow_main_suppresses_nudge() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            // #164: warn now honors a repo-declared CADENCE_ALLOW_MAIN in the repo's
            // own `.claude/settings.json`, matching enforce-worktree — a
            // by-design-main repo that opted out in settings is no longer nudged on
            // `main`. This is the intended behavior change; everything else is
            // verdict-locked.
            let (tmp, _root) = init_repo_on_main();
            let claude = tmp.path().join(".claude");
            std::fs::create_dir_all(&claude).unwrap();
            std::fs::write(
                claude.join("settings.json"),
                r#"{"env":{"CADENCE_ALLOW_MAIN":"true"}}"#,
            )
            .unwrap();

            let input = edit_input_in(tmp.path(), "warn-allow-repo-declared");
            let r = WarnMainBranch.run_with_env_allow(&input, None);

            assert_eq!(
                r.outcome,
                Outcome::Allow,
                "repo-declared allow-main suppresses the nudge"
            );
            assert!(
                r.bypass.is_none(),
                "a by-design allow-main is a bare allow, not a bypass"
            );
        });
    }

    #[test]
    fn configured_plans_folder_edit_on_main_stays_silent() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            // cadence-hooks#1842: the repo's CADENCE_PLANS_DIR folder gets the
            // docs/plans carve-out. The control edit in the same folder, before
            // the setting exists, nudges.
            let (tmp, _root) = init_repo_on_main();
            let plans = tmp.path().join("Meta").join("plans");
            std::fs::create_dir_all(&plans).unwrap();
            let file = plans.join("2026-12-01-x.md");
            let control = edit_input_at(&file, tmp.path(), "warn-1842-control");
            assert_eq!(
                WarnMainBranch.run_with_env_allow(&control, None).outcome,
                Outcome::Nudge,
                "without the setting the folder is ordinary"
            );
            let claude = tmp.path().join(".claude");
            std::fs::create_dir_all(&claude).unwrap();
            std::fs::write(
                claude.join("settings.json"),
                r#"{"env":{"CADENCE_PLANS_DIR":"Meta/plans"}}"#,
            )
            .unwrap();
            let input = edit_input_at(&file, tmp.path(), "warn-1842-configured");
            assert_eq!(
                WarnMainBranch.run_with_env_allow(&input, None).outcome,
                Outcome::Allow,
                "an edit in the configured plans folder is exempt"
            );
        });
    }

    // --- GitState resolution parity (replaced two `git -C` spawns) ---
    //
    // Each case pins the verdict AND the marker key the old git spawns
    // produced: `repo_root` must equal `git rev-parse --show-toplevel` byte for
    // byte, or a session already warned under the old key would be re-warned.

    /// Run git in a fixture repo. Repository-location variables are removed:
    /// set (as they are when `cargo test` runs from a git hook), they override
    /// `-C` and would point these commands at the developer's real repo.
    fn git_in(dir: &Path, args: &[&str]) {
        let mut cmd = Command::new("git");
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_COMMON_DIR",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        ] {
            cmd.env_remove(var);
        }
        // A global `tag.gpgSign=true` turns the fixture's lightweight
        // `git tag` into a signed one that needs a key and a message, and it
        // fails (cameronsjo/cadence-hooks#1026). Pin signing off per command so
        // the operator's global config cannot reach the fixture.
        let ok = cmd
            .args(["-c", "tag.gpgSign=false", "-c", "commit.gpgSign=false"])
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "git {args:?} failed");
    }

    fn edit_input_at(file: &Path, cwd: &Path, session: &str) -> HookInput {
        let mut input = edit_input_in(cwd, session);
        input.tool_input.as_mut().unwrap().file_path = Some(file.to_string_lossy().into_owned());
        input
    }

    #[test]
    fn main_edit_nudges_and_marks_git_toplevel() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            let (tmp, root) = init_repo_on_main();
            let input = edit_input_in(tmp.path(), "warn-parity-main");
            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(r.outcome, Outcome::Nudge, "an edit on main nudges");
            let marker = WarnMainBranch::marker_path(&input, &root);
            assert!(
                marker.exists(),
                "the once-per-session marker is keyed on git's own --show-toplevel"
            );
        });
    }

    #[test]
    fn subdirectory_edit_keys_marker_on_repo_root() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            let (tmp, root) = init_repo_on_main();
            let sub = tmp.path().join("a").join("b");
            std::fs::create_dir_all(&sub).unwrap();
            let input = edit_input_at(&sub.join("f.rs"), tmp.path(), "warn-parity-sub");
            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(r.outcome, Outcome::Nudge);
            assert!(WarnMainBranch::marker_path(&input, &root).exists());
        });
    }

    #[test]
    fn linked_worktree_reports_its_own_branch() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            // Primary on a feature branch, linked worktree on `main`: the edit in
            // the worktree must read the worktree's HEAD, not the primary's.
            let (tmp, _root) = init_repo_on_main();
            git_in(tmp.path(), &["checkout", "-q", "-b", "feat/primary"]);
            let wt_parent = tempfile::tempdir().unwrap();
            let wt = wt_parent.path().join("wt");
            git_in(
                tmp.path(),
                &["worktree", "add", "-q", &wt.to_string_lossy(), "main"],
            );
            let wt_root = cadence_hooks_core::shell::git_command(
                &wt.to_string_lossy(),
                &["rev-parse", "--show-toplevel"],
            )
            .unwrap();

            let in_wt = edit_input_in(&wt, "warn-parity-wt");
            let r = WarnMainBranch.run_with_env_allow(&in_wt, None);
            assert_eq!(r.outcome, Outcome::Nudge, "worktree on main nudges");
            assert!(WarnMainBranch::marker_path(&in_wt, &wt_root).exists());

            let in_primary = edit_input_in(tmp.path(), "warn-parity-wt-primary");
            let r = WarnMainBranch.run_with_env_allow(&in_primary, None);
            assert_eq!(
                r.outcome,
                Outcome::Allow,
                "primary on a feature branch allows"
            );
        });
    }

    #[test]
    fn detached_head_allows() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            let (tmp, _root) = init_repo_on_main();
            git_in(tmp.path(), &["checkout", "-q", "--detach"]);
            let input = edit_input_in(tmp.path(), "warn-parity-detached");
            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(r.outcome, Outcome::Allow);
        });
    }

    #[test]
    fn missing_parent_dir_allows() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            // `git -C <missing>` failed → allow; the walk must fail the same way,
            // not climb into the enclosing repo.
            let (tmp, _root) = init_repo_on_main();
            let file = tmp.path().join("not").join("yet").join("f.rs");
            let input = edit_input_at(&file, tmp.path(), "warn-parity-missing");
            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(r.outcome, Outcome::Allow);
        });
    }

    #[test]
    fn outside_any_repo_allows() {
        let markers = tempfile::tempdir().unwrap();
        with_marker_dir(markers.path(), || {
            let tmp = tempfile::tempdir().unwrap();
            let input = edit_input_in(tmp.path(), "warn-parity-norepo");
            let r = WarnMainBranch.run_with_env_allow(&input, None);
            assert_eq!(r.outcome, Outcome::Allow);
        });
    }

    /// The disk read must give git's answer in every layout the review of the
    /// GitState switch found a disagreement in, plus the ordinary ones.
    #[test]
    fn branch_and_root_matches_git_across_layouts() {
        let (tmp, _root) = init_repo_on_main();
        let repo = tmp.path();
        std::fs::create_dir_all(repo.join("src/deep")).unwrap();
        // A `.git` directory with no HEAD: git skips it, the walk must not stop.
        std::fs::create_dir_all(repo.join("stray/.git")).unwrap();
        std::fs::create_dir_all(repo.join("stray/inner")).unwrap();
        // A bare repository nested in the work tree.
        git_in(repo, &["init", "-q", "--bare", "nested.git"]);
        std::fs::create_dir_all(repo.join("nested.git/objects/info")).unwrap();
        let outside = tempfile::tempdir().unwrap();
        let dirs = [
            repo.to_path_buf(),
            repo.join("src/deep"),
            repo.join(".git"),
            repo.join(".git/hooks"),
            repo.join("stray/inner"),
            repo.join("nested.git"),
            repo.join("nested.git/objects/info"),
            repo.join("missing/dir"),
            outside.path().to_path_buf(),
        ];
        let check = |label: &str| {
            for dir in &dirs {
                assert_eq!(
                    branch_and_root(dir),
                    ask_git(dir),
                    "{label}: disk read disagrees with git for {}",
                    dir.display()
                );
            }
        };
        check("on main");
        git_in(repo, &["checkout", "-q", "--detach"]);
        check("detached");
        git_in(repo, &["tag", "main-tag"]);
        std::fs::write(repo.join(".git/HEAD"), "ref: refs/tags/main-tag\n").unwrap();
        check("HEAD naming a tag");
        std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        check("back on main");
        let elsewhere = tempfile::tempdir().unwrap();
        git_in(
            repo,
            &[
                "config",
                "core.worktree",
                &elsewhere.path().to_string_lossy(),
            ],
        );
        check("core.worktree pointing elsewhere");
        git_in(repo, &["config", "--unset", "core.worktree"]);
        git_in(repo, &["config", "core.bare", "true"]);
        check("core.bare = true");
        git_in(repo, &["config", "core.bare", "false"]);
        check("core.bare = false again");
    }

    #[test]
    fn config_moves_work_tree_reads_the_keys_that_matter() {
        let tmp = tempfile::tempdir().unwrap();
        let with = |config: &str| {
            std::fs::write(tmp.path().join("config"), config).unwrap();
            config_moves_work_tree(tmp.path())
        };
        assert!(!with("[core]\n\tbare = false\n\tfilemode = true\n"));
        assert!(with("[core]\n\tworktree = /elsewhere\n"));
        assert!(with("[Core]\n\tBare = TRUE\n"));
        assert!(with("[core]\n\tbare\n"), "a bare key is boolean true");
        assert!(with("[extensions]\n\tworktreeConfig = true\n"));
        assert!(with("[include]\n\tpath = other.cfg\n"));
        assert!(with("[includeIf \"gitdir:~/x/\"]\n\tpath = y\n"));
        assert!(!with("[remote \"origin\"]\n\tworktree = not-core\n"));
        std::fs::remove_file(tmp.path().join("config")).unwrap();
        assert!(
            !config_moves_work_tree(tmp.path()),
            "no config file moves nothing"
        );
    }

    #[test]
    fn git_discovery_env_defers_to_git() {
        // Env is injected, never set on the process: a process-wide
        // GIT_CEILING_DIRECTORIES leaks into every concurrently running
        // test's git child, which does not hold this lock (#1112).
        let (tmp, _root) = init_repo_on_main();
        let sub = tmp.path().join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        ] {
            let fast = read_from_disk_with_env(&sub, |v| v == var);
            assert!(
                matches!(fast, DiskRead::Uncertain),
                "{var} redirects discovery, so the disk read must defer to git"
            );
        }
    }
}
