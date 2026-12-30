//! Fire-and-forget metrics loggers for the
//! [cadence-metrics](https://github.com/cameronsjo/cadence-metrics) plugin.
//!
//! Unlike the enforcement crates, these implement [`cadence_hooks_core::Logger`]:
//! they append JSONL event records (cost-per-commit, subagent lifecycle) and
//! never block a tool call. Pure helpers ([`scan_tokens`], [`compute_cost`]) are
//! unit-tested in isolation; the loggers wire filesystem and git I/O around them.

/// Shared logger helpers: git-commit detection, metrics-dir resolution,
/// timestamps, and the `display_safe` family — the sanitizers every
/// file-sourced string passes through before it reaches a terminal line or an
/// agent-facing nudge. Public so `doctor` shares one implementation rather than
/// growing a second that can drift.
pub mod common;

/// `metrics cat`: one ledger's archives, segments and live file as JSONL.
/// Per-hook, per-day allow counters as the denominator for deny/nudge rates.
pub mod allow_counts;
/// Batched per-group telemetry amortizing directory checks, clocks, and writes.
pub mod batch;
/// Infer whether a guard's block was a real catch or a false alarm.
pub mod block_verdict;
/// USD cost from token totals and a model name.
pub mod compute_cost;
/// Disclose at SessionStart when the guard suite has recently been failing open.
pub mod failopen_disclose;
/// What the session did right after a guard fired (`guard-outcomes.jsonl`).
pub mod guard_outcome;
/// Version/schema skew detection and daily `health.jsonl` snapshot.
pub mod health;
/// Per-session rollup of every hook's wall-clock time.
pub mod hook_time;
/// Ledger-health canary for `doctor` (silent splits, zero-row ledgers).
pub mod ledger_canary;
pub mod ledger_cat;
/// Append AskUserQuestion stance/shape records to `askuserquestion.jsonl`.
pub mod log_askuserquestion;
/// Append guard-bypass audit records (armed/used) to `bypasses.jsonl`.
pub mod log_bypass;
/// Append cost-per-commit records to `commits.jsonl`.
pub mod log_commit;
/// Append guard-denial audit records to `denials.jsonl`.
pub mod log_denial;
/// Append fail-open telemetry (panic / parse / version-skew) to `failopen.jsonl`.
pub mod log_failopen;
/// `session guard` nudge-fire counter (`guard_nudges.jsonl`, cadence-hooks#272).
pub mod log_guard_nudge;
/// Append polish-nudge (`gh pr create`) records to `polish_nudges.jsonl`.
pub mod log_polish_nudge;
/// Append per-session cost records to `sessions.jsonl` at `SessionEnd`.
pub mod log_session;
/// Stamp this session's start timestamp at `SessionStart`.
pub mod log_session_start;
/// Append Skill tool invocation records to `skills.jsonl`.
pub mod log_skill;
/// Append subagent lifecycle records to `subagents.jsonl`.
pub mod log_subagent;
/// Append sweep-reap records to `sweeps.jsonl`.
pub mod log_sweep;
/// Append threshold-gated hook self-timing records to `hooks.jsonl`.
pub mod log_timing;
/// Shared per-model breakdown builders for `byModel[]` / `unpricedModels[]`.
pub mod model_breakdown;
/// `metrics price` — price one finished transcript (CLI action).
pub mod price_transcript;
/// Embedded + overridable model price table.
pub mod prices;
/// `metrics rotate`: age-based archive, `denials` rollups, the stale
/// session-state sweep, and the test-row quarantine.
pub mod rotate;
/// Sum transcript token usage over a range.
pub mod scan_tokens;
/// Per-session commit count and last message id, kept out of the commits ledger.
pub mod session_commits;
/// Deterministic session grading: gaps, cold-restart dollars, peak context.
pub mod session_grade;
/// What a session produced (pushes, PRs, issues, files written), from its transcript.
pub mod session_outcomes;
/// Snapshot HEAD before a `git commit`.
pub mod snapshot;
/// Route rows with a non-UUID session id to a ledger's test-row side file.
mod test_rows;
/// Versioned Claude transcript usage scanner.
pub mod transcript;
/// Warn at SessionStart when metrics telemetry has gone stale.
pub mod warn_stale;

/// The metrics root directory (`CADENCE_METRICS_DIR`, else
/// `<config_dir>/metrics`) — the single source of truth every stream's
/// writer resolves against. Re-exported so a JSONL append living outside
/// this crate (e.g. `session persist-plan-approval`'s `plan-links.jsonl`) reuses the
/// resolution instead of re-deriving it.
pub use common::{
    DEFAULT_LEDGER_MAX_BYTES, LEDGER_MAX_BYTES_ENV, append_row, is_ledger_segment,
    ledger_max_bytes, ledger_segment_path, ledger_segments, metrics_dir, open_ledger, read_ledger,
    read_ledger_recent, read_ledger_since, read_ledger_since_tail,
};

pub use batch::BatchTelemetry;
pub use log_askuserquestion::LogAskUserQuestion;
pub use log_bypass::{
    BypassEvent, log_bypass, summarize as summarize_bypasses, summary_line as bypass_summary_line,
};
pub use log_commit::LogCommit;
pub use log_denial::log_denial;
pub use log_failopen::{claim_version_mismatch_notice, log_failopen, log_failopen_with};
pub use log_guard_nudge::log_guard_nudge;
pub use log_polish_nudge::LogPolishNudge;
pub use log_session::LogSession;
pub use log_session_start::LogSessionStart;
pub use log_skill::LogSkill;
pub use log_subagent::LogSubagent;
pub use log_sweep::{log_registry_parse_skip, log_sweep};
pub use log_timing::log_timing;
pub use snapshot::Snapshot;
pub use warn_stale::WarnStale;
