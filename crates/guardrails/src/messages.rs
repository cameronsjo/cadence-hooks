//! Shared message text for guardrails checks that duplicated wording across
//! call sites (message-tightening audit: cadence-hooks#327).
//!
//! Each item here has 2+ call sites that must read identically — a literal
//! duplicate, not a thematic echo. Consolidating them means a future wording
//! change lands once instead of drifting between copies.

use crate::warn_unreviewed_ready_flip::is_safe_host;
use cadence_hooks_core::display::{MAX_PATH_DISPLAY, mask_url_userinfo, sanitize_field};

/// The worktree-creation recipe: `enforce_worktree`'s block message, its
/// subprocess-mutation nudge, and `warn_branch_base`'s worktree-first nudge
/// all point here. Includes its own code-span backticks so callers just
/// interpolate it inline. Names the one worktree home under the primary
/// checkout, the path `warn-worktree-location` checks for.
pub const WORKTREE_CREATE_RECIPE: &str =
    "`git worktree add <primary>/.claude/worktrees/<slug> -b feat/<slug>` (or EnterWorktree)";

/// The longest host name DNS allows.
const MAX_HOST_NAME: usize = 253;

/// The text after `Host scope:` that `guard_push_remote` and `guard_gh_write`
/// print when a target's host is neither `default` nor in
/// `CADENCE_EXTRA_HOSTS`.
///
/// The host is often read from a remote URL in `.git/config`. The settings
/// this offers are text to copy, so they reuse the host only when it is a
/// plain host name ([`is_safe_host`]) of at most 253 characters, the longest
/// DNS allows. Any other host is named flattened, with no setting
/// (cameronsjo/cadence-hooks#1526; the bound is code review N2 on #1539).
pub fn host_scope_advice(default: &str, host: &str) -> String {
    if host.len() <= MAX_HOST_NAME && is_safe_host(host) {
        format!(
            "bare entries match `{default}` only — for `{host}`, qualify them (`{host}/<owner>`) \
             or set `CADENCE_EXTRA_HOSTS={host}`"
        )
    } else {
        let shown = sanitize_field(host, MAX_PATH_DISPLAY);
        format!(
            "bare entries match `{default}` only — `{shown}` is not a plain host name, so no \
             setting is offered for it"
        )
    }
}

/// A push URL or repo value as `guard_push_remote` and `guard_gh_write` print
/// it: any `scheme://userinfo@` masked to `***@` ([`mask_url_userinfo`]),
/// then every control and invisible character a space and the text cut at
/// 200 characters ([`sanitize_field`]).
///
/// The URL is often read from `.git/config`, and a `GH_REPO` value can be
/// inherited from the environment, so neither is text the model has seen. A
/// token in either reached the block or nudge text before
/// (cameronsjo/cadence-hooks#1541).
pub fn shown_url(url: &str) -> String {
    sanitize_field(&mask_url_userinfo(url), MAX_PATH_DISPLAY)
}

/// Emitted when `guard_gh_write` fires with no `CADENCE_ALLOWED_OWNERS`
/// allowlist configured at all. `guard_push_remote` is a nudge and allows
/// silently then (cadence-ecosystem ADR-0046 phase 2), so this has one
/// caller now.
pub const NOT_CONFIGURED_MSG: &str = "🚫 git-guardrails: Not configured — run /cadence:setup-cadence set-owners to set up\n   \
     CADENCE_ALLOWED_OWNERS is not set.";

/// The `gh repo delete is blocked` message, parameterized by the matched
/// command text. `guard_gh_dangerous` has three call sites (direct
/// invocation, exec-wrapper, and the REST API form) that all render this.
pub fn repo_delete_blocked_message(found: &str) -> String {
    format!(
        "🚫 git-guardrails: gh repo delete is blocked\n   \
         Found: `{found}`\n   \
         Fix: delete manually via github.com — this is irreversible\n   \
         {}",
        cadence_hooks_core::confirm::OPERATOR_HANDOFF
    )
}
