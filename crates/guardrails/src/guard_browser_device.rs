//! Confirm the target Chrome/device before the first Claude-in-Chrome action.
//!
//! `claude-in-chrome` MCP tools (`navigate`, `computer`, `tabs_context_mcp`, …)
//! land on whichever Chrome the extension last paired with. When multiple
//! Chrome browsers are signed into the same account (e.g. two laptops), an
//! unconfirmed first action can execute on the *wrong physical device* — a
//! side effect that is not cleanly reversible.
//!
//! The MCP server ships `list_connected_browsers` →
//! `select_browser`/`switch_browser` for exactly this, and
//! `list_connected_browsers`'s description *mandates* an `AskUserQuestion`
//! listing every browser — but that mandate is advisory; the model can skip
//! it. This guard surfaces the handshake with a one-time hard stop: it blocks
//! the **first** claude-in-chrome tool call of a session (exit 2, re-clarify
//! message), writes a per-session marker, and allows every subsequent call —
//! including a blind retry of the same call. It *prompts* the selection; it
//! does not *enforce* that a device was actually chosen (see the policy note
//! below). By design a deliberate soft confirmation, not a hard gate.
//!
//! **Policy note (deliberate exception to `developing-guards`).** The
//! block-vs-nudge heuristic would route "a single connected browser makes
//! selection unnecessary" to a nudge. But a nudge is exit 0 — the tool still
//! runs, so its context would arrive *after* the action already hit a device.
//! Stopping *before* the action lands requires exit 2. This is a narrowly
//! scoped confirmation handshake: it fires at most **once per session**, it
//! **fails open** on any error (ADR-0001), and it guards a high-cost,
//! not-cleanly-reversible side effect. It does not verify a device was
//! actually chosen — it trusts the model to act on the message, then opens
//! the gate for the rest of the session.

use cadence_hooks_core::{Check, CheckResult, HookInput};
use std::path::PathBuf;

/// Fully-qualified prefix shared by every claude-in-chrome MCP tool.
const CHROME_TOOL_PREFIX: &str = "mcp__claude-in-chrome__";

/// The re-clarify message emitted on the first (blocked) call.
const BLOCK_MESSAGE: &str = "BLOCKED: first Claude-in-Chrome action this session — target \
device unconfirmed (multiple browsers may be paired). Fix: list_connected_browsers, then \
AskUserQuestion listing each browser (display name, deviceId in parens), then select_browser \
with the chosen deviceId. Re-run the tool after — confirmed for the rest of the session.";

/// Block the first Claude-in-Chrome tool call per session until the target
/// device is confirmed.
pub struct GuardBrowserDevice;

impl GuardBrowserDevice {
    /// Per-session marker path (session-global — no repo component).
    ///
    /// The device handshake is once per *session*, independent of any repo, so
    /// the marker carries no repo scope. Delegates to the shared
    /// [`cadence_hooks_core::markers::session_marker`] primitive, which supplies
    /// the session-id key (with a per-process fallback) under the private 0700
    /// marker dir.
    fn marker_path(input: &HookInput) -> PathBuf {
        cadence_hooks_core::markers::session_marker(input, "browser-device", None)
    }
}

impl Check for GuardBrowserDevice {
    fn name(&self) -> &str {
        "guard-browser-device"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        // Phase 1 — early exit: only claude-in-chrome MCP tools are in scope.
        let is_chrome_tool = input
            .tool_name()
            .is_some_and(|t| t.starts_with(CHROME_TOOL_PREFIX));
        if !is_chrome_tool {
            return CheckResult::allow();
        }

        // Marker present → handshake already done this session → allow.
        let marker = Self::marker_path(input);
        if marker.exists() {
            return CheckResult::allow();
        }

        // First call: record the handshake *before* returning so the marker
        // persists even though we exit 2, then block. A write failure is not a
        // reason to keep blocking — fail open (ADR-0001).
        let _ = cadence_hooks_core::markers::write_marker(&marker, "");
        CheckResult::block(BLOCK_MESSAGE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::Outcome;
    use cadence_hooks_core::test_builders::with_marker_dir;

    /// Build a minimal MCP-tool `HookInput` with a given tool name and a
    /// unique session id so tests don't share marker state.
    fn make_mcp(tool: &str, session: &str) -> HookInput {
        HookInput {
            tool_name: Some(tool.into()),
            session_id: Some(session.into()),
            ..Default::default()
        }
    }

    #[test]
    fn wrong_tool_allows() {
        // A non-chrome tool (Bash) is never in scope, even with no marker.
        let dir = tempfile::tempdir().unwrap();
        with_marker_dir(dir.path(), || {
            let input = make_mcp("Bash", "guard-bd-wrong-tool");
            let result = GuardBrowserDevice.run(&input);
            assert_eq!(result.outcome, Outcome::Allow);
            // And it must not create a marker.
            assert!(!GuardBrowserDevice::marker_path(&input).exists());
        });
    }

    #[test]
    fn first_chrome_call_blocks_and_creates_marker() {
        let dir = tempfile::tempdir().unwrap();
        with_marker_dir(dir.path(), || {
            let input = make_mcp("mcp__claude-in-chrome__navigate", "guard-bd-first-call");
            let marker = GuardBrowserDevice::marker_path(&input);

            let result = GuardBrowserDevice.run(&input);
            assert_eq!(result.outcome, Outcome::Block);
            assert!(
                result
                    .message
                    .as_deref()
                    .expect("block should carry a message")
                    .contains("target device unconfirmed")
            );
            assert!(marker.exists(), "first call must write the session marker");
        });
    }

    #[test]
    fn second_chrome_call_allows_with_marker() {
        // Hold the shared `CADENCE_MARKER_DIR` lock via `with_marker_dir` so
        // concurrent tests in this binary (`enforce_worktree`,
        // `guard_container_rm`, `guard_op_vault_scan`, `warn_entry_posture`)
        // cannot flip `CADENCE_MARKER_DIR` between the two calls (#1672).
        let dir = tempfile::tempdir().unwrap();
        with_marker_dir(dir.path(), || {
            let input = make_mcp("mcp__claude-in-chrome__computer", "guard-bd-second-call");
            let marker = GuardBrowserDevice::marker_path(&input);

            // First call blocks and writes the marker.
            assert_eq!(GuardBrowserDevice.run(&input).outcome, Outcome::Block);
            assert!(marker.exists());

            // Identical second call sees the marker → allow.
            assert_eq!(GuardBrowserDevice.run(&input).outcome, Outcome::Allow);
        });
    }

    /// Every claude-in-chrome MCP tool the extension exposes, as of 2026-07-30.
    ///
    /// The list is spelled out rather than sampled because the regression this
    /// pins was *name-shaped*: `HookInput::from_json`'s harness-neutral alias
    /// pass rewrote any `mcp__*` tool name it could classify, and the four names
    /// carrying `read` plus the two carrying `create` were rewritten to
    /// `Read`/`Write` — so the guard's `starts_with(CHROME_TOOL_PREFIX)` test
    /// failed and the first browser action of a session executed against an
    /// unconfirmed device. A sampled list would have missed exactly the names
    /// that broke.
    const ALL_CHROME_TOOLS: &[&str] = &[
        "browser_batch",
        "computer",
        "file_upload",
        "find",
        "form_input",
        "get_page_text",
        "gif_creator",
        "javascript_tool",
        "list_connected_browsers",
        "navigate",
        "read_console_messages",
        "read_network_requests",
        "read_page",
        "resize_window",
        "select_browser",
        "shortcuts_execute",
        "shortcuts_list",
        "switch_browser",
        "tabs_close_mcp",
        "tabs_context_mcp",
        "tabs_create_mcp",
        "upload_image",
    ];

    /// Every claude-in-chrome tool must still reach this guard as a block on the
    /// session's first call — driven through the real `HookInput::from_json`
    /// parse path, which is where the alias rewrite lives.
    #[test]
    fn every_chrome_tool_reaches_the_guard_through_from_json() {
        assert_eq!(ALL_CHROME_TOOLS.len(), 22, "tool roster changed");
        let dir = tempfile::tempdir().unwrap();
        with_marker_dir(dir.path(), || {
            let mut escaped = Vec::new();
            for (index, tool) in ALL_CHROME_TOOLS.iter().enumerate() {
                let payload = format!(
                    r#"{{"tool_name":"mcp__claude-in-chrome__{tool}","session_id":"guard-bd-roster-{index}","tool_input":{{}}}}"#
                );
                let input = HookInput::from_json(&payload).expect("parse chrome payload");
                if GuardBrowserDevice.run(&input).outcome != Outcome::Block {
                    escaped.push(*tool);
                }
            }
            assert!(
                escaped.is_empty(),
                "these claude-in-chrome tools escaped the device handshake: {escaped:?}"
            );
        });
    }

    /// The harness-neutral view may still classify a chrome tool — that is what
    /// makes the *separate* field load-bearing. This pins the two apart so a
    /// future edit cannot quietly go back to overwriting `tool_name`.
    #[test]
    fn chrome_tool_keeps_its_name_while_the_normalized_view_may_differ() {
        let input = HookInput::from_json(
            r#"{"tool_name":"mcp__claude-in-chrome__read_page","tool_input":{}}"#,
        )
        .expect("parse chrome payload");
        assert_eq!(
            input.tool_name(),
            Some("mcp__claude-in-chrome__read_page"),
            "the literal harness tool name must survive normalization"
        );
        assert_eq!(input.normalized_tool_name(), Some("Read"));
    }

    #[test]
    fn marker_path_differs_per_session() {
        let dir = tempfile::tempdir().unwrap();
        with_marker_dir(dir.path(), || {
            let a = GuardBrowserDevice::marker_path(&make_mcp(
                "mcp__claude-in-chrome__navigate",
                "session-a",
            ));
            let b = GuardBrowserDevice::marker_path(&make_mcp(
                "mcp__claude-in-chrome__navigate",
                "session-b",
            ));
            assert_ne!(a, b, "different sessions must not share a marker");
        });
    }
}
