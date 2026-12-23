//! Scan recent Claude Code session logs for slow / cancelled cadence hook
//! runs (cadence-hooks#271, prevention P2).
//!
//! When a guard's git probes stall on a slow host, Claude Code's external
//! hooks.json timeout kills the process and the binary can't self-report — the
//! guard silently fails open. The binary-side `failopen.jsonl` `deadline`
//! telemetry (PR-A) closes that for *git-backed* guards, but a pure-CPU guard
//! (`prevent-secret-writes`) that's merely starved by fork/exec contention
//! never touches the deadline, so its degradation is invisible there too.
//!
//! The one place that degradation IS recorded is Claude Code's own session
//! logs: every hook execution is a JSON record carrying the `command`, its
//! `durationMs`, and a `type`. There is no explicit "killed at the timeout
//! budget" field (a slow-but-completed hook logs `hook_success` with a high
//! `durationMs`; `hook_cancelled` is rare and ambiguous), so this scan reports
//! the signal that IS present and per-guard clean: **latency**. A cadence hook
//! that ran ≥ [`SLOW_MS`] — on a healthy host they finish in well under 250ms
//! — is degraded whether or not it was ultimately killed; a `hook_cancelled`
//! is surfaced separately as a probable kill.
//!
//! Every recorded run is counted, fast ones included, so each hook's slow share
//! can be ranked (see `rank`). A raw slow count ranks whichever hook runs most
//! often. Claude Code records the runs that produced output, so the
//! denominator is recorded runs, not every invocation.
//!
//! Read-only, bounded to the most-recent [`MAX_FILES`] logs by mtime. Output
//! carries only subcommand names, counts, and durations — never command
//! contents, cwd, or transcript text.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A cadence hook run at or above this wall time is counted as degraded.
/// Healthy runs on this machine are 19–242ms; the #271 affected host reports
/// ~5000ms, so 1000ms cleanly separates the two without flagging a normal
/// slow-ish run.
const SLOW_MS: u64 = 1000;

/// Cap the scan to the N most-recently-modified session logs — matches the
/// #271 reporter's own "50 most-recent" methodology and bounds the read on a
/// machine with a deep project history.
const MAX_FILES: usize = 50;

/// Skip a session log larger than this rather than read it whole into memory.
/// Well above a normal log; a runaway file is not worth an unbounded read.
const MAX_LOG_BYTES: u64 = 256 * 1024 * 1024;

/// Per-subcommand latency tally over the scanned window.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HookLatency {
    pub subcommand: String,
    /// Every recorded run, fast, slow, or cancelled — the denominator that
    /// turns `slow` into a rate.
    pub runs: u64,
    /// Runs with `durationMs >= SLOW_MS`.
    pub slow: u64,
    /// `hook_cancelled` records — a probable external kill.
    pub cancelled: u64,
    /// Largest `durationMs` observed for this subcommand.
    pub max_ms: u64,
}

/// Hook namespaces, the first token of a standalone dispatch.
const NAMESPACES: [&str; 6] = [
    "cadence",
    "guardrails",
    "rules",
    "obsidian",
    "metrics",
    "session",
];

/// The `run-cadence-hooks.sh <namespace> <subcommand>` marker and how to pull
/// the `<namespace> <subcommand>` label out of a command string. Returns the
/// two trailing tokens (e.g. `cadence prevent-secret-leaks`) or `None` when the
/// command isn't a cadence hook dispatch.
///
/// A `group` dispatch (`run-cadence-hooks.sh group cadence/a cadence/b=OPT`)
/// is one process running every member, so it is tallied as one hook labelled
/// `group cadence/a cadence/b` (cameronsjo/cadence-hooks#1935). A member's
/// `=OPT` suffix is dropped, so a path option never reaches doctor output.
fn cadence_subcommand(command: &str) -> Option<String> {
    let idx = command.find("run-cadence-hooks.sh")?;
    let tail = command[idx + "run-cadence-hooks.sh".len()..].trim();
    // Strip a trailing quote left by `…run-cadence-hooks.sh" cadence x`.
    let tail = tail.strip_prefix('"').unwrap_or(tail).trim_start();
    let mut tokens = tail.split_whitespace();
    let ns = tokens.next()?;
    if ns == "group" {
        return group_label(tokens);
    }
    let sub = tokens.next()?;
    // Both tokens must be a real namespace/subcommand id (kebab-case), so a
    // non-hook `command` that merely contains the marker string can't surface
    // an arbitrary path fragment or option into doctor output. The namespace
    // is checked against the known set; the subcommand against its charset.
    if !NAMESPACES.contains(&ns) || !is_kebab_id(sub) {
        return None;
    }
    Some(format!("{ns} {sub}"))
}

/// `group <member> <member>…` from the tokens after `group`: each token up to
/// the first shell separator or redirect (a token starting with `;`, `&`, `|`,
/// `<`, `>` or a digit then `>`) must be a `<namespace>/<hook>[=OPT]` member,
/// with `=OPT` dropped. One that is not makes the whole label `None`, so a
/// group with an unknown member is never tallied under only its leading
/// members, where it would merge with another group sharing that prefix.
/// `None` with no member.
fn group_label<'a>(tokens: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut members: Vec<&str> = Vec::new();
    for token in tokens {
        if is_shell_separator(token) {
            break;
        }
        let member = token
            .split_once('=')
            .map_or(token, |(path, _)| path)
            .trim_end_matches('"');
        let valid = member
            .split_once('/')
            .is_some_and(|(ns, hook)| NAMESPACES.contains(&ns) && is_kebab_id(hook));
        if !valid {
            return None;
        }
        members.push(member);
    }
    if members.is_empty() {
        return None;
    }
    Some(format!("group {}", members.join(" ")))
}

/// A token that ends the dispatch's own arguments: a control operator or a
/// redirect such as `;`, `&&`, `||`, `|`, `>`, `<`, `2>`.
fn is_shell_separator(token: &str) -> bool {
    let mut bytes = token.bytes();
    match bytes.next() {
        Some(b';' | b'&' | b'|' | b'<' | b'>') => true,
        Some(b'0'..=b'9') => bytes.next() == Some(b'>'),
        _ => false,
    }
}

/// A hook subcommand id: lowercase letters/digits with internal dashes, no
/// path/option characters.
fn is_kebab_id(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Fold one hook-execution record into the tally. Ignores non-cadence hooks and
/// records with no usable `command`.
fn record_hook(tallies: &mut Vec<HookLatency>, obj: &serde_json::Map<String, Value>) {
    let Some(command) = obj.get("command").and_then(Value::as_str) else {
        return;
    };
    let Some(sub) = cadence_subcommand(command) else {
        return;
    };
    let dur = obj.get("durationMs").and_then(Value::as_u64);
    let cancelled = obj.get("type").and_then(Value::as_str) == Some("hook_cancelled");
    // Disjoint from `cancelled`: a killed run often logs a long duration too,
    // and counting it twice would push a hook's rate past its run count.
    let is_slow = !cancelled && dur.is_some_and(|d| d >= SLOW_MS);
    if dur.is_none() && !cancelled {
        return;
    }
    let entry = match tallies.iter_mut().find(|t| t.subcommand == sub) {
        Some(e) => e,
        None => {
            tallies.push(HookLatency {
                subcommand: sub,
                ..Default::default()
            });
            tallies.last_mut().expect("just pushed")
        }
    };
    entry.runs += 1;
    if cancelled {
        entry.cancelled += 1;
    }
    if is_slow {
        entry.slow += 1;
    }
    if let Some(d) = dur {
        entry.max_ms = entry.max_ms.max(d);
    }
}

/// Depth cap for [`walk`]. serde_json already rejects lines nested deeper than
/// its own 128-limit at parse time, so a value reaching `walk` can't exceed
/// that — this makes the "never recurses without bound" property explicit and
/// local rather than relying on the parser's cap.
const MAX_WALK_DEPTH: u32 = 128;

/// Walk a parsed session-log line for hook-execution objects (they appear both
/// at the top level and nested inside `stop_hook_summary.hookInfos`).
fn walk(value: &Value, tallies: &mut Vec<HookLatency>, depth: u32) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    match value {
        Value::Object(obj) => {
            // A hook-execution record has a `command`; the stop-summary form
            // nests bare `{command,durationMs}` entries under `hookInfos`.
            if obj.contains_key("command") {
                record_hook(tallies, obj);
            }
            for v in obj.values() {
                walk(v, tallies, depth + 1);
            }
        }
        Value::Array(items) => {
            for v in items {
                walk(v, tallies, depth + 1);
            }
        }
        _ => {}
    }
}

/// A hook needs this many runs before its slow rate is trusted for ranking.
const MIN_RUNS_FOR_RATE: u64 = 20;

/// Order tallies worst-first by the share of runs that were slow or
/// cancelled, not the raw count. A count ranks whichever hook runs most
/// often: a week of logs put a hook that ran on every Bash call (2% of 39,000 runs) above a hook that
/// was slow on 61% of its 250. Hooks with too few runs for a rate follow,
/// by count.
fn rank(tallies: &mut [HookLatency]) {
    let bad = |t: &HookLatency| t.slow + t.cancelled;
    tallies.sort_by(|a, b| {
        let a_rated = a.runs >= MIN_RUNS_FOR_RATE;
        let b_rated = b.runs >= MIN_RUNS_FOR_RATE;
        b_rated
            .cmp(&a_rated)
            .then_with(|| {
                if a_rated && b_rated {
                    // bad(b)/runs(b) vs bad(a)/runs(a), without floats.
                    (u128::from(bad(b)) * u128::from(a.runs))
                        .cmp(&(u128::from(bad(a)) * u128::from(b.runs)))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then(bad(b).cmp(&bad(a)))
            .then(b.max_ms.cmp(&a.max_ms))
    });
}

/// Pure core: fold session-log JSONL lines into a per-subcommand latency
/// tally, ranked by [`rank`]. Unparsable lines are skipped.
pub fn scan_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<HookLatency> {
    let mut tallies: Vec<HookLatency> = Vec::new();
    for line in lines {
        if !line.contains("run-cadence-hooks.sh") {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        walk(&value, &mut tallies, 0);
    }
    rank(&mut tallies);
    tallies
}

/// The `<config>/projects` directory holding Claude Code session logs.
pub fn projects_dir() -> PathBuf {
    cadence_hooks_core::paths::claude_config_dir().join("projects")
}

/// The `MAX_FILES` most-recently-modified `*.jsonl` logs under `projects_dir`,
/// filtered to files touched within `window` of `now` (an untouched-in-window
/// log can hold no relevant recent run). Best-effort: an unreadable dir yields
/// an empty list.
fn recent_logs(projects: &Path, window: Duration, now: SystemTime) -> Vec<PathBuf> {
    let cutoff = now.checked_sub(window);
    let mut files: Vec<(SystemTime, PathBuf)> = Vec::new();
    let Ok(sessions) = std::fs::read_dir(projects) else {
        return Vec::new();
    };
    for project in sessions.flatten() {
        let Ok(inner) = std::fs::read_dir(project.path()) else {
            continue;
        };
        for entry in inner.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            let Ok(modified) = entry.metadata().and_then(|m| m.modified()) else {
                continue;
            };
            if cutoff.is_some_and(|c| modified < c) {
                continue;
            }
            files.push((modified, path));
        }
    }
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    files.truncate(MAX_FILES);
    files.into_iter().map(|(_, p)| p).collect()
}

/// Scan the recent session logs and return the per-subcommand latency tally.
/// Read-only and fully best-effort — any read failure contributes nothing.
pub fn scan_recent(projects: &Path, window: Duration, now: SystemTime) -> Vec<HookLatency> {
    let mut tallies: Vec<HookLatency> = Vec::new();
    for log in recent_logs(projects, window, now) {
        // Skip a pathologically large log rather than read it whole into memory
        // (doctor-only and the user's own logs, so this is hardening, not a
        // security boundary).
        if std::fs::metadata(&log).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
            continue;
        }
        let Ok(contents) = std::fs::read_to_string(&log) else {
            continue;
        };
        // Merge each file's tally into the running one.
        for found in scan_lines(contents.lines()) {
            match tallies
                .iter_mut()
                .find(|t| t.subcommand == found.subcommand)
            {
                Some(e) => {
                    e.runs += found.runs;
                    e.slow += found.slow;
                    e.cancelled += found.cancelled;
                    e.max_ms = e.max_ms.max(found.max_ms);
                }
                None => tallies.push(found),
            }
        }
    }
    rank(&mut tallies);
    tallies
}

/// One-line human summary of a tally for the doctor finding, or `None` when
/// nothing crossed the bar. Names subcommands + counts + max duration only.
pub fn summary(tallies: &[HookLatency], days: u64) -> Option<String> {
    let total_slow: u64 = tallies.iter().map(|t| t.slow).sum();
    let total_cancelled: u64 = tallies.iter().map(|t| t.cancelled).sum();
    if total_slow == 0 && total_cancelled == 0 {
        return None;
    }
    // Offenders in the order `rank` already applied; a hook with no slow or
    // cancelled run is counted for its rate but never listed. Hooks too new
    // or too rare to rate get their own clause: under one shared cap, four
    // rated hooks would push them out of the summary entirely, and a hook
    // cancelled on every one of its few runs is exactly what the operator
    // needs to see (cameronsjo/cadence-hooks#1027).
    let describe = |t: &&HookLatency| {
        format!(
            "{} ({} of {} recorded runs slow{}, max {}ms)",
            t.subcommand,
            t.slow,
            t.runs,
            if t.cancelled > 0 {
                format!(", {} cancelled", t.cancelled)
            } else {
                String::new()
            },
            t.max_ms
        )
    };
    let (rated, unrated): (Vec<&HookLatency>, Vec<&HookLatency>) = tallies
        .iter()
        .filter(|t| t.slow + t.cancelled > 0)
        .partition(|t| t.runs >= MIN_RUNS_FOR_RATE);
    let mut clauses = Vec::new();
    if !rated.is_empty() {
        let listed: Vec<String> = rated.iter().take(4).map(describe).collect();
        clauses.push(format!(
            "Slowest by share of recorded runs: {}",
            listed.join("; ")
        ));
    }
    if !unrated.is_empty() {
        let listed: Vec<String> = unrated.iter().take(3).map(describe).collect();
        clauses.push(format!("Too few runs to rate: {}", listed.join("; ")));
    }
    let detail = clauses.join(". ");
    Some(format!(
        "{total_slow} cadence hook run(s) ≥{SLOW_MS}ms{} in the last {days} days \
         (Claude Code session logs) — hooks are degrading under slow subprocess \
         I/O and may be exceeding their hooks.json timeout. {detail}",
        if total_cancelled > 0 {
            format!(" and {total_cancelled} cancelled")
        } else {
            String::new()
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cadence_subcommand_extracts_ns_and_sub() {
        assert_eq!(
            cadence_subcommand(
                "\"${CLAUDE_PLUGIN_ROOT}/hooks/run-cadence-hooks.sh\" cadence prevent-secret-leaks"
            ),
            Some("cadence prevent-secret-leaks".to_string())
        );
        assert_eq!(
            cadence_subcommand("bash /x/run-cadence-hooks.sh guardrails enforce-worktree"),
            Some("guardrails enforce-worktree".to_string())
        );
    }

    #[test]
    fn cadence_subcommand_ignores_non_cadence() {
        assert_eq!(cadence_subcommand("cmux hooks claude stop"), None);
        assert_eq!(cadence_subcommand("run-cadence-hooks.sh cadence"), None); // no sub
    }

    #[test]
    fn cadence_subcommand_rejects_unknown_ns_and_non_id_tokens() {
        // A non-hook command that merely contains the marker string must not
        // surface arbitrary trailing tokens (path fragments, options) as a
        // "subcommand" in doctor output.
        assert_eq!(
            cadence_subcommand("echo run-cadence-hooks.sh /etc/passwd --foo"),
            None,
            "unknown namespace token rejected"
        );
        assert_eq!(
            cadence_subcommand("x/run-cadence-hooks.sh cadence ../../secret"),
            None,
            "non-kebab subcommand rejected"
        );
        assert_eq!(
            cadence_subcommand("x/run-cadence-hooks.sh cadence prevent-secret-writes"),
            Some("cadence prevent-secret-writes".to_string())
        );
    }

    #[test]
    fn scan_counts_slow_and_cancelled_by_subcommand() {
        let lines = vec![
            // fast — ignored
            r#"{"type":"hook_success","hookName":"PreToolUse:Edit","command":"x/run-cadence-hooks.sh cadence prevent-secret-writes","durationMs":42}"#,
            // slow
            r#"{"type":"hook_success","hookName":"PreToolUse:Edit","command":"x/run-cadence-hooks.sh cadence prevent-secret-writes","durationMs":5300}"#,
            // slow again, higher
            r#"{"type":"hook_success","hookName":"PreToolUse:Bash","command":"x/run-cadence-hooks.sh cadence prevent-secret-writes","durationMs":6100}"#,
            // cancelled (probable kill) on a different sub
            r#"{"type":"hook_cancelled","hookName":"PreToolUse:Edit","command":"x/run-cadence-hooks.sh guardrails enforce-worktree","durationMs":null}"#,
            // a non-cadence hook — ignored
            r#"{"type":"hook_success","hookName":"Stop","command":"cmux hooks claude stop","durationMs":9000}"#,
        ];
        let got = scan_lines(lines.into_iter());
        assert_eq!(got.len(), 2);
        // Sorted worst-first: prevent-secret-writes has 2 slow.
        assert_eq!(got[0].subcommand, "cadence prevent-secret-writes");
        assert_eq!(got[0].slow, 2);
        assert_eq!(got[0].runs, 3, "the fast run counts toward the rate");
        assert_eq!(got[0].cancelled, 0);
        assert_eq!(got[0].max_ms, 6100);
        assert_eq!(got[1].subcommand, "guardrails enforce-worktree");
        assert_eq!(got[1].cancelled, 1);
        assert_eq!(got[1].slow, 0);
    }

    /// A `group` dispatch is tallied as one hook named by its members, with
    /// member options dropped (cameronsjo/cadence-hooks#1935).
    #[test]
    fn group_dispatch_is_tallied_by_its_members() {
        let command = r#"exec cadence-hooks group cadence/terminology cadence/platform-drift=/x/b.json || exec "/x/hooks/run-cadence-hooks.sh" group cadence/terminology cadence/platform-drift=/x/b.json"#;
        assert_eq!(
            cadence_subcommand(command).as_deref(),
            Some("group cadence/terminology cadence/platform-drift")
        );
        let line = serde_json::json!({
            "type": "hook_cancelled",
            "command": command,
            "durationMs": 10000,
        })
        .to_string();
        let got = scan_lines(std::iter::once(line.as_str()));
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].cancelled, 1);
        assert_eq!(got[0].max_ms, 10000);
    }

    #[test]
    fn group_dispatch_rejects_non_member_tokens() {
        assert_eq!(cadence_subcommand("x/run-cadence-hooks.sh group"), None);
        assert_eq!(
            cadence_subcommand("x/run-cadence-hooks.sh group ../../secret"),
            None
        );
        assert_eq!(
            cadence_subcommand("x/run-cadence-hooks.sh group nope/x cadence/a"),
            None
        );
        assert_eq!(
            cadence_subcommand("x/run-cadence-hooks.sh group cadence/a || echo cadence/b")
                .as_deref(),
            Some("group cadence/a")
        );
        // An unknown member anywhere before a separator drops the label, so
        // it never merges with the group named by its leading members.
        assert_eq!(
            cadence_subcommand("x/run-cadence-hooks.sh group cadence/a nope/x"),
            None
        );
        assert_eq!(
            cadence_subcommand("x/run-cadence-hooks.sh group cadence/a cadence/b 2>/dev/null")
                .as_deref(),
            Some("group cadence/a cadence/b")
        );
    }

    #[test]
    fn scan_skips_unparsable_lines() {
        let lines = vec![
            "not json at all but mentions run-cadence-hooks.sh",
            r#"{"type":"hook_success","command":"x/run-cadence-hooks.sh cadence git-safety","durationMs":2000}"#,
        ];
        let got = scan_lines(lines.into_iter());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].slow, 1);
    }

    fn runs(sub: &str, total: usize, slow: usize) -> Vec<String> {
        (0..total)
            .map(|i| {
                let ms = if i < slow { 2000 } else { 50 };
                format!(
                    r#"{{"type":"hook_success","command":"x/run-cadence-hooks.sh {sub}","durationMs":{ms}}}"#
                )
            })
            .collect()
    }

    #[test]
    fn the_hook_slow_most_often_ranks_first_not_the_one_run_most_often() {
        // The shape of a real week: a hook that runs on every Bash call
        // had the most slow runs at the lowest slow rate, while the hook that
        // is slow on every run was listed below it.
        let mut lines = runs("cadence warn-overshare", 100, 10);
        lines.extend(runs("guardrails warn-unreviewed-ready-flip", 20, 12));
        let got = scan_lines(lines.iter().map(String::as_str));
        assert_eq!(got[0].subcommand, "guardrails warn-unreviewed-ready-flip");

        let s = summary(&got, 7).unwrap();
        let flip = s.find("warn-unreviewed-ready-flip").unwrap();
        let rm = s.find("warn-overshare").unwrap();
        assert!(flip < rm, "{s}");
        assert!(s.contains("12 of 20 recorded runs"), "{s}");
        assert!(s.contains("10 of 100 recorded runs"), "{s}");
        assert!(s.contains("Slowest by share of recorded runs"), "{s}");
    }

    #[test]
    fn a_cancelled_run_with_a_long_duration_counts_once() {
        let line = r#"{"type":"hook_cancelled","command":"x/run-cadence-hooks.sh cadence warn-overshare","durationMs":5941}"#;
        let got = scan_lines(std::iter::once(line));
        assert_eq!(got[0].runs, 1);
        assert_eq!(got[0].cancelled, 1);
        assert_eq!(got[0].slow, 0, "a cancelled run is not also slow");
    }

    #[test]
    fn a_hook_with_too_few_runs_for_a_rate_ranks_after_the_rest() {
        // 2 of 2 is 100%, but two runs say nothing about the hook.
        let mut lines = runs("cadence warn-overshare", 100, 10);
        lines.extend(runs("cadence git-safety", 2, 2));
        let got = scan_lines(lines.iter().map(String::as_str));
        assert_eq!(got[0].subcommand, "cadence warn-overshare");
        assert_eq!(got[1].subcommand, "cadence git-safety");
    }

    #[test]
    fn a_small_sample_hook_is_not_crowded_out_of_the_summary() {
        // Four rated slow hooks used to fill the one shared cap of four, so a
        // hook cancelled on every one of its five runs never reached the
        // summary (cameronsjo/cadence-hooks#1027).
        let mut lines = runs("cadence warn-overshare", 100, 10);
        lines.extend(runs("guardrails enforce-worktree", 50, 5));
        lines.extend(runs("cadence prevent-secret-writes", 40, 4));
        lines.extend(runs("cadence prevent-secret-leaks", 30, 3));
        lines.extend((0..5).map(|_| {
            r#"{"type":"hook_cancelled","command":"x/run-cadence-hooks.sh cadence git-safety","durationMs":5000}"#
                .to_string()
        }));
        let got = scan_lines(lines.iter().map(String::as_str));
        let s = summary(&got, 7).unwrap();
        assert!(s.contains("git-safety"), "{s}");
        assert!(s.contains("Too few runs to rate"), "{s}");
        assert!(s.contains("5 cancelled"), "{s}");
        for rated in [
            "warn-overshare",
            "enforce-worktree",
            "prevent-secret-writes",
            "prevent-secret-leaks",
        ] {
            assert!(s.contains(rated), "rated hook {rated} still listed: {s}");
        }
    }

    #[test]
    fn summary_none_when_all_fast() {
        assert!(summary(&[], 7).is_none());
        let fast = vec![HookLatency {
            subcommand: "cadence git-safety".into(),
            runs: 40,
            slow: 0,
            cancelled: 0,
            max_ms: 240,
        }];
        assert!(summary(&fast, 7).is_none());
    }

    #[test]
    fn summary_names_offenders_and_counts() {
        let t = vec![HookLatency {
            subcommand: "cadence prevent-secret-writes".into(),
            runs: 400,
            slow: 21,
            cancelled: 0,
            max_ms: 5500,
        }];
        let s = summary(&t, 7).unwrap();
        assert!(s.contains("21 cadence hook run"));
        assert!(s.contains("cadence prevent-secret-writes"));
        assert!(s.contains("5500ms"));
    }
}
