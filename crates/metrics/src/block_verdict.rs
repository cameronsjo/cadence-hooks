//! Was a guard's block a real catch or a false alarm? (cameronsjo/cadence-hooks#1737)
//!
//! `denials.jsonl` records that a guard blocked, not whether it was right.
//! This module watches what the session does next with the same hook:
//!
//! - A block leaves a pending marker at `<state>/blocks/<session>/<hook>`
//!   holding a digest of the tool name and input, and the block time.
//! - The hook's next allowed run in that session settles it: the same input
//!   let through by a bypass is `false-alarm`; a changed input is `changed`
//!   (the session reworked what it sent, likely a real catch); the same input
//!   allowed with no bypass is `unclear`.
//! - A repeat block keeps the marker, so a retry is not a verdict.
//!
//! The verdict row goes to `block-verdicts.jsonl`: hook, verdict, session and
//! milliseconds since the block. The digest stays in local state and is
//! removed when the verdict lands or the session ends, so no content, and no
//! fingerprint of content, reaches a ledger. A bypass that skips the hook
//! entirely (`CADENCE_DISABLE`, `CADENCE_BYPASS`) is never seen here.
//! Every step fails open (ADR-0001).

use crate::common;
use cadence_hooks_core::{HookInput, Outcome};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The state subdirectory that holds each session's pending blocks.
pub const KIND: &str = "blocks";

/// What a later run made of an earlier block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The same input went through on a bypass.
    FalseAlarm,
    /// The input changed before it went through.
    Changed,
    /// The same input went through with no bypass ridden.
    Unclear,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::FalseAlarm => "false-alarm",
            Verdict::Changed => "changed",
            Verdict::Unclear => "unclear",
        }
    }
}

/// Pure: the verdict for an allowed run, given whether its digest matches the
/// pending block's and whether it rode a bypass.
pub fn verdict(same_input: bool, bypassed: bool) -> Verdict {
    match (same_input, bypassed) {
        (false, _) => Verdict::Changed,
        (true, true) => Verdict::FalseAlarm,
        (true, false) => Verdict::Unclear,
    }
}

fn marker_path(state_dir: &Path, session_id: &str, hook: &str) -> Option<PathBuf> {
    let safe_hook = !hook.is_empty()
        && hook
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    (safe_hook && common::is_safe_session_id(session_id))
        .then(|| state_dir.join(KIND).join(session_id).join(hook))
}

/// Hex SHA-256 of the tool name and input, as JSON. Stays in local state.
pub(crate) fn input_digest(input: &HookInput) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.tool_name.as_deref().unwrap_or("").as_bytes());
    hasher.update([0]);
    if let Some(tool_input) = &input.tool_input
        && let Ok(bytes) = serde_json::to_vec(tool_input)
    {
        hasher.update(bytes);
    }
    format!("{:x}", hasher.finalize())
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Watch one hook decision. `winner` is the strictest outcome the call got;
/// `bypassed` is whether any target rode a bypass.
pub fn observe(hook: &str, input: &HookInput, winner: Outcome, bypassed: bool) {
    let Some(session) = input.session_id() else {
        return;
    };
    let dir = common::metrics_dir();
    observe_in(
        (&dir, &dir.join("state")),
        hook,
        session,
        input,
        winner,
        bypassed,
        now_ms(),
    );
}

pub(crate) fn observe_in(
    (metrics_dir, state_dir): (&Path, &Path),
    hook: &str,
    session: &str,
    input: &HookInput,
    winner: Outcome,
    bypassed: bool,
    now: u64,
) {
    let Some(marker) = marker_path(state_dir, session, hook) else {
        return;
    };
    match winner {
        Outcome::Block | Outcome::Ask => {
            // A retry keeps the first block's time, so `afterMs` measures from
            // the block the session first hit.
            let since = read_marker(&marker).map_or(now, |(_, at)| at);
            if let Some(dir) = marker.parent()
                && common::create_private_dir(dir).is_ok()
                && let Ok(mut file) = common::open_state_marker(&marker, false)
            {
                use std::io::Write as _;
                let _ = file.write_all(format!("{} {since}", input_digest(input)).as_bytes());
            }
        }
        Outcome::Allow | Outcome::Nudge => {
            // The common case: no pending block, one failed open.
            let Some((digest, at)) = read_marker(&marker) else {
                return;
            };
            let _ = std::fs::remove_file(&marker);
            let found = verdict(digest == input_digest(input), bypassed);
            write_row_to(metrics_dir, hook, session, found, now.saturating_sub(at));
        }
    }
}

#[cfg(test)]
fn observe_at(
    state_dir: &Path,
    hook: &str,
    session: &str,
    input: &HookInput,
    winner: Outcome,
    bypassed: bool,
    now: u64,
) {
    observe_in(
        (&common::metrics_dir(), state_dir),
        hook,
        session,
        input,
        winner,
        bypassed,
        now,
    );
}

fn read_marker(marker: &Path) -> Option<(String, u64)> {
    let text = cadence_hooks_core::paths::read_capped_nofollow(marker, 256)?;
    let (digest, at) = text.trim().split_once(' ')?;
    Some((digest.to_string(), at.parse().ok()?))
}

fn write_row_to(metrics_dir: &Path, hook: &str, session: &str, found: Verdict, after_ms: u64) {
    let row = json!({
        "ts": common::utc_timestamp(),
        "hook": hook,
        "verdict": found.as_str(),
        "sessionId": session,
        "afterMs": after_ms,
        "harness": common::harness(),
        "machineId": common::machine_id(),
    });
    common::append_row(metrics_dir, "block-verdicts.jsonl", &row);
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::ToolInput;

    fn bash(command: &str) -> HookInput {
        HookInput {
            tool_name: Some("Bash".into()),
            tool_input: Some(ToolInput {
                command: Some(command.into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn verdict_table() {
        assert_eq!(verdict(false, false), Verdict::Changed);
        assert_eq!(verdict(false, true), Verdict::Changed);
        assert_eq!(verdict(true, true), Verdict::FalseAlarm);
        assert_eq!(verdict(true, false), Verdict::Unclear);
    }

    #[test]
    fn a_block_then_a_change_settles_once() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        let marker = state.join("blocks/s1/git-safety");
        observe_at(
            state,
            "git-safety",
            "s1",
            &bash("git push -f"),
            Outcome::Allow,
            false,
            1,
        );
        assert!(
            !marker.exists(),
            "an allow with nothing pending writes nothing"
        );

        observe_at(
            state,
            "git-safety",
            "s1",
            &bash("git push -f"),
            Outcome::Block,
            false,
            1_000,
        );
        observe_at(
            state,
            "git-safety",
            "s1",
            &bash("git push -f"),
            Outcome::Block,
            false,
            2_000,
        );
        let (_, at) = read_marker(&marker).expect("pending");
        assert_eq!(at, 1_000, "a retry keeps the first block's time");
        assert!(!std::fs::read_to_string(&marker).unwrap().contains("push"));

        let pending = read_marker(&marker).unwrap().0;
        assert_ne!(pending, input_digest(&bash("git push")));
        assert_eq!(pending, input_digest(&bash("git push -f")));
        assert!(marker_path(state, "s1", "../x").is_none());
        assert!(marker_path(state, "../s", "git-safety").is_none());
    }
}
