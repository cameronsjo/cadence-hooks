//! Multi-session coordination hooks for Claude Code.
//!
//! Concurrent Claude Code sessions sharing one repo checkout cannot see each
//! other — branch position and working-tree state silently expire the moment
//! another session acts. This crate gives sessions *identity* within a repo:
//!
//! - Each session registers a file in `<repo>/.claude/sessions/` at start.
//!   The filename is the identity claim (`<name>.<short-id>.json`); the
//!   contents are the lane declaration (branch, intent, touched paths).
//! - File mtime is the liveness heartbeat. Stale files are presumed dead and
//!   swept — no deregistration ceremony required.
//! - New sessions receive a disclosure (`additionalContext`) describing live
//!   peers and the coordination protocol.
//! - A PreToolUse guard warns — never blocks (ADR-0001) — when an action
//!   intersects a live peer's lane.
//!
//! Consumed by the `cadence` plugin (same voice entering at offset
//! times, harmonious by construction). Hook surface: issue #54.
//!
//! | Subcommand          | Event        | Module          |
//! |---------------------|--------------|-----------------|
//! | `start`             | SessionStart | [`start`]       |
//! | `heartbeat`         | PostToolUse  | [`heartbeat`]   |
//! | `guard`             | PreToolUse   | [`guard`]       |
//! | `warn-branch-drift` | PreToolUse   | [`branch_drift`]|
//! | `warn-branch-intent`| PreToolUse   | [`branch_intent`]|
//! | `warn-commit-provenance` | PreToolUse | [`warn_commit_provenance`] |
//! | `declare`           | CLI action   | [`cli`]         |
//! | `status`            | CLI action   | [`cli`]         |
//! | `end`               | SessionEnd   | [`end`]         |
//! | `backstop-record`   | SessionEnd   | [`backstop`]    |
//! | `backstop-warn`     | SessionStart | [`backstop`]    |
//! | `persist-plan-approval` | PostToolUse | [`persist_plan`] |
//! | `nudge-afk-gap`     | UserPromptSubmit (opt-in) | [`afk_gap`] |
//! | `nudge-context`     | UserPromptSubmit          | [`context_nudge`] |
//! | `nudge-desk-watch`  | UserPromptSubmit          | [`desk_watch`] |
//! | `stop-check`        | Stop         | [`stop_check`]  |
//! | `timer`             | CLI action   | [`timer`]       |

/// Opt-in UserPromptSubmit marker for a long idle gap ("6 hours later…", #480).
pub mod afk_gap;
/// Outro "no loose ends" backstop: SessionEnd records loose ends, SessionStart warns (#123).
pub mod backstop;
/// PreToolUse commit-time branch-drift warning — never blocks.
pub mod branch_drift;
/// PreToolUse stale-branch nudge: new work on an old, unrelated branch (#155).
pub mod branch_intent;
/// CLI actions: `declare` (lane declaration) and `status` (registry listing).
pub mod cli;
pub mod context_nudge;
/// UserPromptSubmit reminder to start `forgectl desk watch` after a desk add (CAM-2555).
pub mod desk_watch;
/// SessionEnd logger: deregister this session's registry file (#97).
pub mod end;
/// PreToolUse lane warnings — never blocks.
pub mod guard;
/// PostToolUse heartbeat — touches the session's own registry file.
pub mod heartbeat;
/// Pure domain logic: deterministic naming, record schema, relative ages.
pub mod identity;
/// UserPromptSubmit + PostToolUse hooks: persist an approved plan whose
/// approving turn leaves no durable trace — the approve-and-clear wipe
/// (cadence#505) and same-session approval (cadence-hooks#396) respectively.
pub mod persist_plan;
/// PreModelSwitch confirm when a switch leaves the in-flight plan's Driver
/// family (cadence-hooks#989).
pub mod plan_driver;
pub mod plan_guards;
/// `docs/plans/*.md` frontmatter scan consumed by [`start`]'s SessionStart
/// disclosure — surfaces in-flight/blocked plans without a GitHub call
/// (cadence-hooks#429). Not `pub`: its one consumer, [`start`], lives in this
/// same crate.
pub mod plan_scan;
/// Salted machine digest for committed provenance blocks (cadence#248). It
/// lives in core so the metrics ledgers' `machineId` uses the same value.
pub use cadence_hooks_core::provenance;
/// Registry I/O: the `.claude/sessions/` directory and peer discovery.
pub mod registry;
/// SessionStart hook: register self, sweep stale, disclose live peers.
pub mod start;
/// Stop: run the repo's `scripts/check.sh` when an unattended worker tries to
/// stop, and send it back while the check fails.
pub mod stop_check;
/// CLI action: `session timer start|lap|stop` wall-clock stopwatch (#480).
pub mod timer;
/// Per-worktree unpushed-commit counts, feeding the outro backstop.
pub mod unpushed_worktrees;
/// PreToolUse commit-time provenance nudge: warn when a Claude-composed
/// commit message lacks a `Session-Id:` trailer (cadence#473).
pub mod warn_commit_provenance;
