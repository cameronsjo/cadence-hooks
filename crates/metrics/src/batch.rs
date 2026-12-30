//! Batched telemetry for `cadence-hooks group` invocations.
//!
//! Running 30–40 checks in one `group` process previously repeated per-member:
//! - `metrics_dir()` + `utc_today()` resolution,
//! - `guard_outcome::settle` (`read_dir` on `<state>/outcomes/<sid>`),
//! - `block_verdict::observe` (`open` on `<state>/blocks/<sid>/<hook>`),
//! - `allow_counts::record` (`DirBuilder::create` + `open` + 1-byte `write`),
//! - `hook_time::record` (`DirBuilder::create` + `open` + 1-line `write`).
//!
//! [`BatchTelemetry`] resolves shared paths and timestamps once at group start,
//! settles pending `guard-outcomes` fires once on `PreToolUse`, buffers
//! `hook_time` lines and `allow_counts` increments in memory across inline and
//! threaded members, and flushes them in a single `write_all` per file before
//! the group exits. Every step remains fail-open (ADR-0001).

use crate::{allow_counts, block_verdict, common, guard_outcome, hook_time, log_timing};
use cadence_hooks_core::{HookEvent, HookInput, Outcome};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Default)]
struct Buffers {
    hook_times: String,
    allows: BTreeMap<String, usize>,
}

/// Shared telemetry context for one `cadence-hooks group` run.
pub struct BatchTelemetry {
    metrics_dir: PathBuf,
    state_dir: PathBuf,
    utc_today: String,
    now_ms: u64,
    timing_threshold_ms: u128,
    timing_rollup_enabled: bool,
    has_pending_blocks: AtomicBool,
    settled_pre_tool_use: AtomicBool,
    buffers: Mutex<Buffers>,
}

impl BatchTelemetry {
    /// Initialize batched telemetry for a group run against `input`.
    pub fn new(input: &HookInput) -> Self {
        let metrics_dir = common::metrics_dir();
        Self::with_metrics_dir(metrics_dir, input)
    }

    /// Testable constructor with an explicit `metrics_dir`.
    pub fn with_metrics_dir(metrics_dir: PathBuf, input: &HookInput) -> Self {
        let state_dir = metrics_dir.join("state");
        let has_pending_blocks = input
            .session_id()
            .filter(|sid| common::is_safe_session_id(sid))
            .is_some_and(|sid| state_dir.join(block_verdict::KIND).join(sid).is_dir());
        Self {
            metrics_dir,
            state_dir,
            utc_today: allow_counts::utc_today(),
            now_ms: block_verdict::now_ms(),
            timing_threshold_ms: log_timing::threshold_ms(),
            timing_rollup_enabled: hook_time::enabled(),
            has_pending_blocks: AtomicBool::new(has_pending_blocks),
            settled_pre_tool_use: AtomicBool::new(false),
            buffers: Mutex::new(Buffers::default()),
        }
    }

    /// Settle pending `guard_outcome` fires once per `PreToolUse` group call,
    /// then record this member's own fire marker if it denied, asked, or nudged.
    pub fn observe_guard_outcome(
        &self,
        hook: &str,
        event: HookEvent,
        input: &HookInput,
        fire: Option<&guard_outcome::Fire>,
    ) {
        if event == HookEvent::PreToolUse && !self.settled_pre_tool_use.swap(true, Ordering::AcqRel)
        {
            guard_outcome::settle_for_input(&self.metrics_dir, &self.state_dir, input, self.now_ms);
        }
        if let Some(fire) = fire {
            guard_outcome::record_fire(&self.state_dir, hook, event, input, fire, self.now_ms);
        }
    }

    /// Buffer one `allow_counts` increment for `hook`.
    pub fn record_allow(&self, hook: &str) {
        let mut guard = self.buffers.lock().unwrap_or_else(|p| p.into_inner());
        *guard.allows.entry(hook.to_string()).or_insert(0) += 1;
    }

    /// Observe `block_verdict` for `hook`, skipping the disk open on
    /// `Allow`/`Nudge` when this session has no pending blocks directory.
    pub fn observe_block_verdict(
        &self,
        hook: &str,
        input: &HookInput,
        winner: Outcome,
        bypassed: bool,
    ) {
        if matches!(winner, Outcome::Block | Outcome::Ask) {
            self.has_pending_blocks.store(true, Ordering::Release);
        } else if !self.has_pending_blocks.load(Ordering::Acquire) {
            return;
        }
        let Some(session) = input.session_id() else {
            return;
        };
        block_verdict::observe_in(
            (&self.metrics_dir, &self.state_dir),
            hook,
            session,
            input,
            winner,
            bypassed,
            self.now_ms,
        );
    }

    /// Buffer `hook_time` for `hook` and immediately emit a `hooks.jsonl` row
    /// if `elapsed_ms` exceeded the slow-hook threshold.
    pub fn record_timing(
        &self,
        hook: &str,
        namespace: Option<&str>,
        event: &str,
        elapsed_ms: u128,
        session_id: Option<&str>,
    ) {
        if self.timing_rollup_enabled
            && session_id.is_some()
            && let Some(line) = hook_time::format_line(hook, event, elapsed_ms)
        {
            let mut guard = self.buffers.lock().unwrap_or_else(|p| p.into_inner());
            guard.hook_times.push_str(&line);
        }
        if log_timing::over_threshold(elapsed_ms, self.timing_threshold_ms) {
            log_timing::record_slow_to(
                &self.metrics_dir,
                hook,
                namespace,
                event,
                elapsed_ms,
                session_id,
            );
        }
    }

    /// Flush buffered `hook_time` lines and `allow_counts` increments to disk.
    pub fn flush(&self, session_id: Option<&str>) {
        let (hook_times, allows) = {
            let mut guard = self.buffers.lock().unwrap_or_else(|p| p.into_inner());
            (
                std::mem::take(&mut guard.hook_times),
                std::mem::take(&mut guard.allows),
            )
        };
        if let Some(sid) = session_id
            && !hook_times.is_empty()
        {
            hook_time::append_lines(&self.state_dir, sid, &hook_times);
        }
        if !allows.is_empty() {
            let pairs: Vec<(&str, usize)> = allows.iter().map(|(k, &v)| (k.as_str(), v)).collect();
            allow_counts::record_many_in(&self.state_dir, &self.utc_today, &pairs);
        }
    }

    /// Access the cached metrics directory.
    pub fn metrics_dir(&self) -> &Path {
        &self.metrics_dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cadence_hooks_core::ToolInput;

    const SID: &str = "00000000-0000-4000-8000-000000000099";

    fn bash_input(call_id: &str, cmd: &str) -> HookInput {
        HookInput {
            tool_name: Some("Bash".into()),
            tool_use_id: Some(call_id.into()),
            session_id: Some(SID.into()),
            tool_input: Some(ToolInput {
                command: Some(cmd.into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn flushes_hook_times_and_allow_counts_with_parity() {
        let tmp = tempfile::tempdir().unwrap();
        let _guard = common::ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // SAFETY: serialized by ENV_LOCK.
        unsafe { std::env::remove_var("CADENCE_HOOK_TIMING_ROLLUP") };

        let input = bash_input("t1", "git status");
        let batch = BatchTelemetry::with_metrics_dir(tmp.path().to_path_buf(), &input);

        batch.record_allow("git-safety");
        batch.record_allow("git-safety");
        batch.record_allow("terminology");
        batch.record_timing("git-safety", Some("cadence"), "PreToolUse", 3, Some(SID));
        batch.record_timing("terminology", Some("cadence"), "PreToolUse", 1, Some(SID));
        batch.flush(Some(SID));

        let state = tmp.path().join("state");
        let allows = allow_counts::read_day(&state, &batch.utc_today);
        assert_eq!(allows.get("git-safety"), Some(&2));
        assert_eq!(allows.get("terminology"), Some(&1));

        let rolled = hook_time::rollup(&state, SID).expect("hook_time rolled up");
        assert_eq!(rolled["calls"], 2);
        assert_eq!(rolled["totalMs"], 4);
        assert_eq!(rolled["byHook"]["git-safety"]["totalMs"], 3);
        assert_eq!(rolled["byHook"]["terminology"]["totalMs"], 1);
    }

    #[test]
    fn settles_pending_guard_outcome_once_across_group_members() {
        let tmp = tempfile::tempdir().unwrap();
        let first = bash_input("t1", "git commit --amend");
        let batch1 = BatchTelemetry::with_metrics_dir(tmp.path().to_path_buf(), &first);
        let fire = guard_outcome::Fire {
            ts: "2026-12-27T00:00:00Z".into(),
            decision: "nudge",
            rule: Some("amend"),
        };
        batch1.observe_guard_outcome("git-safety", HookEvent::PreToolUse, &first, Some(&fire));

        let second = bash_input("t2", "git commit -m fix");
        let batch2 = BatchTelemetry::with_metrics_dir(tmp.path().to_path_buf(), &second);
        for hook in ["git-safety", "terminology", "prevent-secret-leaks"] {
            batch2.observe_guard_outcome(hook, HookEvent::PreToolUse, &second, None);
        }

        let rows_text =
            std::fs::read_to_string(tmp.path().join("guard-outcomes.jsonl")).unwrap_or_default();
        let rows: Vec<serde_json::Value> = rows_text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["outcome"], "changed");
    }
}
