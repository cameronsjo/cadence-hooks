//! `PreToolUse:Bash` — snapshot HEAD before a `git commit` so the post-commit
//! logger can tell whether the commit actually landed.
//!
//! Port of `pre-commit-snapshot.sh`. Writes the current HEAD SHA to
//! `<state_dir>/<session_id>.before`, and on a second line the directory it was
//! read from. That is the repo the commit runs in when the command's
//! unconditional leading `cd` chain or the commit's `git -C` names one inside
//! the session's tree, so `log-commit` reads the after-SHA, branch and repo
//! from the same place (cameronsjo/cadence-hooks#1734, #1767). With neither it
//! is the PreToolUse `cwd`. When the repo cannot be named it is the `cwd` too,
//! marked `unresolved`, and `log-commit` drops a row whose own `cwd` is in
//! another repo (#1768). Silent no-op on anything unexpected.

use crate::common;
use cadence_hooks_core::{Logger, MetricsInput};

/// Snapshots HEAD before a git commit.
pub struct Snapshot;

impl Logger for Snapshot {
    fn name(&self) -> &str {
        "snapshot"
    }

    fn run(&self, input: &MetricsInput) {
        let Some(command) = input.command() else {
            return;
        };
        if !common::is_logged_commit(command) {
            return;
        }

        let Some(session_id) = input
            .session_id
            .as_deref()
            .filter(|s| common::is_safe_session_id(s))
        else {
            return;
        };

        let dir = common::state_dir();
        if common::create_private_dir(&dir).is_err() {
            return;
        }

        // PreToolUse `cwd` is the directory before the command runs, so the
        // `cd` chain and a relative `-C` resolve against the right base.
        // `commit_repo_dir` returns `cwd` itself when the command has neither,
        // and names only repos inside the session's own tree, so git never
        // runs in a repo that only the command's text points at.
        let cwd = input.cwd.as_deref();
        // A directory name holding a newline cannot ride the line-based
        // marker, so it reads as unresolved, and as absent when it is `cwd`.
        let fits = |d: &String| !d.contains('\n');
        let repo_dir = cwd
            .and_then(|c| cadence_hooks_core::target_repo::commit_repo_dir(command, c))
            .filter(fits);
        let unresolved = repo_dir.is_none();
        let read_from = repo_dir.or_else(|| cwd.map(String::from));
        if let Some(sha) = common::head_sha(read_from.as_deref())
            && let Ok(mut file) =
                common::open_state_marker(&dir.join(format!("{session_id}.before")), false)
        {
            let marker = common::BeforeMarker {
                sha,
                dir: read_from.filter(fits),
                unresolved,
            };
            let _ = std::io::Write::write_all(&mut file, marker.format().as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input_with(command: &str, session: Option<&str>) -> MetricsInput {
        MetricsInput {
            session_id: session.map(String::from),
            tool_input: Some(cadence_hooks_core::ToolInput {
                file_path: None,
                path: None,
                command: Some(command.to_string()),
                content: None,
                new_string: None,
                old_string: None,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn name_is_snapshot() {
        assert_eq!(Snapshot.name(), "snapshot");
    }

    #[test]
    fn non_commit_is_noop() {
        // No panic, no write attempt path taken — the command isn't a commit.
        Snapshot.run(&input_with("git status", Some("s1")));
    }

    #[test]
    fn missing_session_is_noop() {
        Snapshot.run(&input_with("git commit -m x", None));
        Snapshot.run(&input_with("git commit -m x", Some("")));
    }

    #[test]
    fn unsafe_session_id_is_noop() {
        // A traversal-laden session_id must be rejected before any path is built.
        Snapshot.run(&input_with("git commit -m x", Some("../../etc/passwd")));
        Snapshot.run(&input_with("git commit -m x", Some("a/b")));
    }

    #[test]
    fn missing_command_is_noop() {
        Snapshot.run(&MetricsInput {
            session_id: Some("s1".into()),
            ..Default::default()
        });
    }
}
