//! Append-only telemetry for the binary's fail-open paths (panic, stdin-parse
//! failure, clap version-skew) to `<metrics_dir>/failopen.jsonl` — this JSONL
//! stream keeps these previously-silent degradations consistent with the
//! existing denial/timing/bypass rail on `<metrics_dir>/`; wiring these
//! streams into a fuller OTLP-based observability stack is a named follow-up,
//! not this change.

use crate::common;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// Schema version stamped on every `failopen.jsonl` row. A new stream
/// (cadence#238 convention) — does not share `common`'s existing version
/// constants.
///
/// **v2** (cameronsjo/cadence-hooks#398) added the `error` field; #1755 adds
/// `sessionId` (nullable string, sanitized like `error`) as an additive v2
/// column so fail-open counts can separate real sessions from hand pipe-probes.
/// Older rows stay readable: every reader reaches optional fields through
/// `Value::get`, so an absent field yields `None` exactly as `null` does.
const FAILOPEN_SCHEMA_VERSION: u32 = 2;

/// Ceiling, in characters, on a recorded `error` string. Long enough for a
/// parse message (kind, line, column, byte length) or a panic row (a literal
/// message, or "panic message withheld (formatted, N chars)", plus the source
/// location), short enough that a runaway message can't bloat the append-only
/// ledger.
const MAX_ERROR_CHARS: usize = 200;

/// Sanitize a session id for the durable `failopen.jsonl` ledger: strip
/// control/ANSI/bidi bytes, cap length like `error`, and collapse blank values
/// to `None` (`null` in JSON).
fn sanitize_session_id(session_id: Option<&str>) -> Option<String> {
    let clean = sanitize_error(session_id?);
    let trimmed = clean.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Build the `failopen.jsonl` record. Pure — no I/O.
///
/// `error` is the diagnostic the degradation site already holds — the parse
/// failure's kind and position, or a literal panic message or "panic message
/// withheld (formatted, N chars)" with its location — sanitized on the way in
/// so the stored ledger is clean at rest rather than only at display time.
fn build_failopen_record(
    reason: &str,
    namespace: Option<&str>,
    subcommand: Option<&str>,
    binary_version: &str,
    error: Option<&str>,
    session_id: Option<&str>,
) -> Value {
    build_failopen_record_with(
        reason,
        namespace,
        subcommand,
        binary_version,
        error,
        session_id,
        &[],
    )
}

/// [`build_failopen_record`] plus reason-specific `fields`, each sanitized like
/// `error` (a `None` value is written as `null`). Additive keys on a v2 row:
/// readers reach every field through `Value::get`, so no version bump. Pure.
fn build_failopen_record_with(
    reason: &str,
    namespace: Option<&str>,
    subcommand: Option<&str>,
    binary_version: &str,
    error: Option<&str>,
    session_id: Option<&str>,
    fields: &[(&'static str, Option<&str>)],
) -> Value {
    let mut record = json!({
        "schemaVersion": FAILOPEN_SCHEMA_VERSION,
        "reason": reason,
        "namespace": namespace,
        "subcommand": subcommand,
        "binaryVersion": binary_version,
        "sessionId": sanitize_session_id(session_id),
        "error": error.map(sanitize_error),
        "harness": common::harness(),
        "machineId": common::machine_id(),
        "ts": common::utc_timestamp(),
    });
    if let Some(obj) = record.as_object_mut() {
        for (key, value) in fields {
            // A reason-specific field never replaces a core column.
            debug_assert!(!obj.contains_key(*key), "{key} is a core failopen column");
            if !obj.contains_key(*key) {
                obj.insert((*key).to_string(), json!(value.map(sanitize_error)));
            }
        }
    }
    record
}

/// The `reason` of the clap version-skew row, the one reason rate-limited at the
/// writer.
const VERSION_MISMATCH_REASON: &str = "version_mismatch";

/// Prefix of every version-pair marker under `state/`. `metrics rotate`
/// removes stale markers by this prefix (see
/// [`crate::rotate::prune_version_mismatch_markers`]).
pub(crate) const VERSION_MISMATCH_MARKER_PREFIX: &str = "failopen-version-mismatch-";

/// Marker file name for one version pair: `failopen-version-mismatch-<16 hex>`,
/// the digest of (binary version, namespace, subcommand). Hashed because the
/// namespace and subcommand are argv text, which is not safe as a file name.
/// Pure.
pub(crate) fn version_mismatch_marker(
    binary_version: &str,
    namespace: Option<&str>,
    subcommand: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    for part in [
        binary_version,
        namespace.unwrap_or(""),
        subcommand.unwrap_or(""),
    ] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    let digest = hasher.finalize();
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{VERSION_MISMATCH_MARKER_PREFIX}{hex}")
}

/// True when this is the first `version_mismatch` for the version pair
/// (binary version, namespace, subcommand) today in UTC, so the caller should
/// write its row. A pair keeps one row per day: an unknown subcommand wired into
/// a plugin fires on every hook call, and 11,028 of ~14.6k `failopen.jsonl`
/// rows were this one reason. A different pair, or the same pair on a later
/// day, still gets its row, so `doctor` still sees every pair.
///
/// Check, append, then claim (see [`write_version_mismatch_once`]): this
/// claims the slot at once, so it is for tests and callers that need no append
/// ordering.
///
/// Fail-open (ADR-0001): an unwritable marker answers `true`, so the row is
/// written rather than lost.
#[cfg(test)]
fn claim_version_mismatch(
    dir: &Path,
    binary_version: &str,
    namespace: Option<&str>,
    subcommand: Option<&str>,
) -> bool {
    let marker = version_mismatch_marker(binary_version, namespace, subcommand);
    common::claim_daily_alarm(dir, &marker, "seen")
}

/// Run `append` for a `version_mismatch` row unless the pair already has one
/// today, and claim the day's slot only when `append` reports success. A failed
/// append (disk full, unwritable ledger) leaves the pair unclaimed, so the next
/// call retries instead of staying silent until the next UTC day. Two
/// concurrent first calls can both pass the check and write two rows; that is
/// accepted, since the limit is a best-effort rate limit and a duplicate row
/// beats a lost one. A marker write failure is swallowed (ADR-0001): the row is
/// already written.
fn write_version_mismatch_once(
    dir: &Path,
    binary_version: &str,
    namespace: Option<&str>,
    subcommand: Option<&str>,
    append: impl FnOnce() -> bool,
) {
    let marker = version_mismatch_marker(binary_version, namespace, subcommand);
    if common::daily_alarm_seen(dir, &marker, "seen") {
        return;
    }
    if append() {
        common::record_daily_alarm(dir, &marker, "seen");
    }
}

/// True the first time today (UTC) a caller asks to show the notice for this
/// (binary version, namespace, subcommand) mismatch, and false on every later
/// call that day (cameronsjo/cadence-hooks#1848). A plugin wired to a hook
/// this binary lacks fires on every matching tool call; Claude Code shows each
/// exit-1 notice as "hook failed", so the notice shows once a day and the
/// later calls pass silently.
///
/// The marker is named like the row's own marker, from a digest that also
/// names it a notice, so `metrics rotate` prunes it with them. Fail-open
/// (ADR-0001) toward showing: a marker that cannot be read or written shows
/// the notice again.
pub fn claim_version_mismatch_notice(
    binary_version: &str,
    namespace: Option<&str>,
    subcommand: Option<&str>,
) -> bool {
    claim_version_mismatch_notice_in(
        &common::metrics_dir(),
        binary_version,
        namespace,
        subcommand,
    )
}

fn claim_version_mismatch_notice_in(
    dir: &Path,
    binary_version: &str,
    namespace: Option<&str>,
    subcommand: Option<&str>,
) -> bool {
    let marker =
        version_mismatch_marker(&format!("notice:{binary_version}"), namespace, subcommand);
    common::claim_daily_alarm(dir, &marker, "shown")
}

/// Append one fail-open event to `<metrics_dir>/failopen.jsonl`.
///
/// `reason` names the degradation (`"panic"` | `"parse"` | `"version_mismatch"`),
/// `namespace` / `subcommand` are the CLI position that triggered it when known
/// (`None` when the call site can't determine one — e.g. the global panic
/// hook has no `Check`/`Logger` in scope), and `binary_version` is this
/// process's own `CARGO_PKG_VERSION` — plain log metadata distinguishing this
/// row from any session-level version stamp.
///
/// `error` is the diagnostic the call site already holds and used to discard —
/// the parse failure's shape, the panic message and its location, the clap
/// error kind. It is what makes `doctor`'s "inspect failopen.jsonl" guidance
/// answerable (cameronsjo/cadence-hooks#398). Pass `None` where no error text
/// exists (the deadline rows describe a timeout, not a failure with a message).
/// Call sites pass only their own generated text, never payload-derived text,
/// and two functions are why that holds (cameronsjo/cadence-hooks#959):
/// `json_parse_failure` in `cadence-hooks-core` describes a parse failure by
/// category, line, column, and byte length without formatting serde's error
/// (which quotes the offending value), and `panic_row_error` in the binary
/// keeps only compile-time `&str` panic messages and withholds formatted
/// `String` ones.
///
/// A `version_mismatch` row is written once per (binary version, namespace,
/// subcommand) per UTC day; repeats the same day are dropped. The day's slot is
/// claimed only after the row is appended, so a failed append is retried by the
/// next call. Concurrent first calls may both write a row.
///
/// Fully fail-open (ADR-0001): a missing dir it can't create, or a failed open
/// / write, degrades to a no-op — the caller's exit path is untouched.
pub fn log_failopen(
    reason: &str,
    namespace: Option<&str>,
    subcommand: Option<&str>,
    binary_version: &str,
    error: Option<&str>,
    session_id: Option<&str>,
) {
    log_failopen_with(
        reason,
        namespace,
        subcommand,
        binary_version,
        error,
        session_id,
        &[],
    );
}

/// [`log_failopen`] with reason-specific extra `fields` on the row, such as
/// the `schema_drift` row's `toolName` and `field`
/// (cameronsjo/cadence-hooks#364). The same rule holds for each value as for
/// `error`: call sites pass static names or charset-checked text, never
/// payload content. Fail-open like [`log_failopen`].
pub fn log_failopen_with(
    reason: &str,
    namespace: Option<&str>,
    subcommand: Option<&str>,
    binary_version: &str,
    error: Option<&str>,
    session_id: Option<&str>,
    fields: &[(&'static str, Option<&str>)],
) {
    let record = build_failopen_record_with(
        reason,
        namespace,
        subcommand,
        binary_version,
        error,
        session_id,
        fields,
    );

    let dir = common::metrics_dir();
    let append = || {
        if std::fs::create_dir_all(&dir).is_err() {
            return false;
        }
        let path = dir.join("failopen.jsonl");
        match common::open_ledger(&path) {
            Ok(mut file) => {
                // One `write_all` of the record + newline, so a concurrent append
                // from another session can't interleave a record with its
                // trailing newline.
                let mut line = record.to_string();
                line.push('\n');
                file.write_all(line.as_bytes()).is_ok()
            }
            Err(_) => false,
        }
    };
    // `version_mismatch` repeats on every call of an unknown subcommand, so it
    // keeps one row per version pair per UTC day, claimed only after the row
    // lands (see [`write_version_mismatch_once`]).
    if reason == VERSION_MISMATCH_REASON {
        write_version_mismatch_once(&dir, binary_version, namespace, subcommand, append);
    } else {
        append();
    }
}

/// [`log_failopen`] into an explicit metrics directory `dir` rather than the
/// resolved one: `metrics rotate` works on the directory it was handed, so its
/// failure rows land beside the ledgers it failed on. Fail-open like the rest.
pub(crate) fn log_failopen_at(dir: &Path, reason: &str, subcommand: &str, error: &str) {
    let record = build_failopen_record(
        reason,
        Some("metrics"),
        Some(subcommand),
        env!("CARGO_PKG_VERSION"),
        Some(error),
        None,
    );
    if let Ok(mut file) = common::open_ledger(dir.join("failopen.jsonl")) {
        let mut line = record.to_string();
        line.push('\n');
        let _ = file.write_all(line.as_bytes());
    }
}

/// Record a failed ledger rotation (`reason` `ledger_rotate_failed`, the ledger
/// name in `subcommand`) next to `ledger`, in the same directory.
///
/// A failure on `failopen.jsonl` itself is not recorded: the row would land in
/// the ledger that just failed to rotate, and this early return is also what
/// stops the call from recursing. Every other failing ledger adds one row per
/// write, so `failopen.jsonl` goes through the same cap and cannot grow without
/// bound while a rotation keeps failing.
#[cfg(unix)]
pub(crate) fn log_rotation_failure(ledger: &Path, error: &std::io::Error) {
    let (Some(dir), Some(name)) = (ledger.parent(), ledger.file_name().and_then(|n| n.to_str()))
    else {
        return;
    };
    if name == "failopen.jsonl" {
        return;
    }
    let record = build_failopen_record(
        "ledger_rotate_failed",
        Some("metrics"),
        Some(name),
        env!("CARGO_PKG_VERSION"),
        Some(&format!("rotate {name} to a dated segment: {error}")),
        None,
    );
    if let Ok(mut file) = common::open_ledger(dir.join("failopen.jsonl")) {
        let mut line = record.to_string();
        line.push('\n');
        let _ = file.write_all(line.as_bytes());
    }
}

/// The `reason` of the row a lost ledger append leaves.
pub const LEDGER_WRITE_FAILED_REASON: &str = "ledger_write_failed";

/// Record that a row could not be appended to the ledger `file` in `dir`
/// (`reason` `ledger_write_failed`, the ledger name in `subcommand`), once per
/// ledger per UTC day: a broken ledger fails on every hook call. Two first
/// failures at the same moment can both write a row.
///
/// The day is claimed only after the row lands, in one marker per ledger under
/// `state/`, so the markers do not pile up. When `failopen.jsonl` cannot be
/// written either, nothing is recorded here; `doctor` checks for that directly
/// ([`crate::ledger_canary::write_blocker`]). A hook must keep its stderr
/// unchanged, so nothing is printed.
pub(crate) fn log_ledger_write_failure(
    dir: &Path,
    file: &str,
    error: &std::io::Error,
    session_id: Option<&str>,
) {
    let marker = format!("ledger-write-failed-{file}");
    if common::daily_alarm_seen(dir, &marker, "seen") {
        return;
    }
    let record = build_failopen_record(
        LEDGER_WRITE_FAILED_REASON,
        Some("metrics"),
        Some(file),
        env!("CARGO_PKG_VERSION"),
        Some(&format!("append to {file}: {error}")),
        session_id,
    );
    let mut line = record.to_string();
    line.push('\n');
    let landed = common::open_ledger(dir.join("failopen.jsonl"))
        .and_then(|mut ledger| ledger.write_all(line.as_bytes()))
        .is_ok();
    if landed {
        common::record_daily_alarm(dir, &marker, "seen");
    }
}

/// Fail-open row counts within a time window, grouped by `reason`.
///
/// `version_mismatch` is pre-filtered (by [`counts_from`]) to rows whose
/// `binaryVersion` equals the caller's `current_version` — see that function's
/// doc for why.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct FailopenCounts {
    pub panic: u64,
    pub parse: u64,
    pub version_mismatch: u64,
    /// Git probes hit the #271 in-process deadline; guards degraded to their
    /// ordinary fail-open arms. Load-correlated, like `parse`.
    pub deadline: u64,
    /// A fail-closed guard arm downgraded its block to allow because its probe
    /// timed out — enforcement was actually bypassed, the sharpest row here.
    pub deadline_block_suppressed: u64,
    /// Host payload schema drift (`tool_input` / `tool_response` failed typed
    /// deserialization and degraded to `None`, cameronsjo/cadence-hooks#1740).
    pub schema_drift: u64,
    /// Ledgers that could not be appended to, one row per ledger per UTC day
    /// (cameronsjo/cadence-hooks#1697): rows were lost.
    pub ledger_write_failed: u64,
}

/// How many distinct `namespace subcommand` pairs a recency clause names before
/// it stops. A skew is nearly always one or two invocations repeated; past a
/// handful the line stops being a diagnosis and starts being a dump, and the
/// operator has enough to grep with either way.
pub const MAX_SUBCOMMANDS: usize = 4;

/// Ceiling, in characters, on each half of a `namespace subcommand` pair.
/// Unlike `error`, these fields are written to the ledger uncapped, and a
/// plugin can invoke this binary with argv-sized tokens — so the read side
/// bounds them before they reach a printed line or a paste-me command.
const MAX_PAIR_HALF_CHARS: usize = 48;

/// Recency + version context for one `reason`'s windowed rows — the fields
/// doctor needs to tell a *fixed* fail-open burst from a *live* one. Counting
/// stays window-wide (a wiring problem is not version-specific, so filtering
/// the count the way `version_mismatch` does would under-report a live issue);
/// this rides alongside the count instead. It names when the reason last fired,
/// on which binary version, and how many of the windowed rows carry the CURRENT
/// binary's version. Zero on the current version is the tell that the feed was
/// already fixed in a shipped release and the burst is just aging out of the
/// 7-day window.
#[derive(Debug, PartialEq, Eq)]
pub struct FailopenRecency {
    /// The most recent windowed row's `ts` for this reason.
    pub last_ts: String,
    /// The `binaryVersion` on that most recent row (`"unknown"` if it was
    /// absent — every row written by this binary stamps one).
    pub last_version: String,
    /// How many of this reason's windowed rows carry `current_version`.
    pub on_current_version: u64,
    /// How many DISTINCT calendar days this reason fired on, within the window.
    /// The shape signal a total cannot carry: at the same count, `1` is a burst
    /// to correlate with a release or config change, and a number approaching
    /// the window length is a sustained feed problem (#404).
    pub distinct_days: u64,
    /// The `error` string on that most recent row, when it has one. `None` for
    /// a v1 row (written before the field existed), for a reason that records
    /// no error text (the deadline pair), and for a row whose `error` is an
    /// explicit JSON null — all three are the same "no diagnostic here" to a
    /// reader, so they collapse deliberately.
    pub last_error: Option<String>,
    /// The `error` on the most recent windowed row that carries the CURRENT
    /// binary's version, under the same `None` rules as [`Self::last_error`].
    /// It differs from `last_error` when an older binary wrote after the
    /// current one: a reader asking "is this binary's panic already filed?"
    /// needs this binary's error, not the older one's.
    pub last_current_error: Option<String>,
    /// Distinct `"<namespace> <subcommand>"` pairs among the windowed rows
    /// **on the current version**, sorted, capped at `MAX_SUBCOMMANDS` (a
    /// private constant, so it is named rather than intra-doc linked — the
    /// link would not resolve in published docs).
    ///
    /// This is what turns a `version_mismatch` count into an actionable
    /// finding (#183): the count says a plugin expects something this binary
    /// lacks, and this says *which invocation*, so the operator greps one
    /// hooks.json instead of auditing every installed plugin by hand. The
    /// current-version filter matches [`Self::on_current_version`] — a pair
    /// that only ever failed on an older binary is the sanctioned
    /// release-transition case, not a live wiring problem.
    ///
    /// Empty when no windowed row on the current version records a pair (a
    /// bare `cadence-hooks` invocation logs neither).
    pub subcommands: Vec<String>,
    /// The [`Self::subcommands`] this binary does have: every current-version
    /// row for the pair is a direct call whose arguments it refused
    /// ([`is_argument_error`]). The subcommand is not missing, so a reader
    /// must not call it unrecognized (cameronsjo/cadence-hooks#2063).
    pub bad_arguments: Vec<String>,
    /// Some windowed row on the current version carries no usable
    /// `namespace subcommand` pair, so [`Self::subcommands`] does not account
    /// for every row. A reader classifying the named pairs must not treat
    /// them as the whole story when this is set.
    pub unpaired_on_current: bool,
}

/// True for the `error` of a direct call that named a hook this binary has and
/// passed arguments it refused: a clap kind raised after the subcommand
/// resolved. `InvalidSubcommand` and a group's `group member` mean the hook
/// itself is unknown, and a row with no `error` says neither.
fn is_argument_error(error: &str) -> bool {
    matches!(
        error,
        "UnknownArgument"
            | "InvalidValue"
            | "ValueValidation"
            | "NoEquals"
            | "TooManyValues"
            | "TooFewValues"
            | "WrongNumberOfValues"
            | "ArgumentConflict"
            | "MissingRequiredArgument"
            | "InvalidUtf8"
    )
}

/// The windowed `failopen.jsonl` rows (from [`parse_windowed`]) matching
/// `reason` — the single filter both counting and recency read, so their row
/// sets are structurally the same rather than two prose-aligned
/// re-implementations. Pure, no I/O. Rows missing `reason` are skipped.
fn windowed_rows<'a>(rows: &'a [Value], reason: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
    rows.iter()
        .filter(move |v| v.get("reason").and_then(Value::as_str) == Some(reason))
}

/// Parse `failopen.jsonl` contents ONCE into the rows inside the window, for
/// every [`windowed_rows`] reader to share. Each reason used to re-parse the
/// whole file: one full JSON pass per counted reason plus one per recency
/// reason, the largest cost of `doctor --quiet` at SessionStart. Pure —
/// operates on file contents, no I/O.
///
/// `ts` is compared lexicographically against `cutoff` — valid because both
/// are the same fixed-width ISO 8601 (`%Y-%m-%dT%H:%M:%SZ`) shape, which sorts
/// identically to chronological order. Unparsable rows and rows missing `ts`
/// are skipped.
///
/// `only_reason` keeps just that reason's rows. A line that holds neither
/// the reason's literal text nor a `\` escape cannot decode to that reason,
/// so it is skipped without being parsed.
fn parse_windowed(jsonl: &str, cutoff: &str, only_reason: Option<&str>) -> Vec<Value> {
    jsonl
        .lines()
        .filter(|line| may_be_windowed(line, cutoff))
        .filter(|line| only_reason.is_none_or(|r| line.contains(r) || line.contains('\\')))
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| {
            v.get("ts")
                .and_then(Value::as_str)
                .is_some_and(|ts| ts >= cutoff)
        })
        .filter(|v| only_reason.is_none_or(|r| v.get("reason").and_then(Value::as_str) == Some(r)))
        .collect()
}

/// Whether `line` can parse to a row whose top-level `ts` is a string at or
/// after `cutoff`: the cheap test that lets [`parse_windowed`] skip the
/// out-of-window majority of a ledger without parsing it. Exact for the rows it
/// rejects. In a line with no `\` there are no escapes, so a string's bytes
/// are its decoded value and a `"` always delimits a string; `"ts"` followed
/// by `:` is then always a key. Rejected only when every `"ts"` key (nested
/// ones included) holds a string before `cutoff` or no string at all, which
/// the parsed filter would drop too. A line with a `\` is always kept.
fn may_be_windowed(line: &str, cutoff: &str) -> bool {
    if line.contains('\\') {
        return true;
    }
    let ws = |c: char| matches!(c, ' ' | '\t' | '\n' | '\r');
    line.match_indices("\"ts\"").any(|(i, key)| {
        let rest = line[i + key.len()..].trim_start_matches(ws);
        let Some(rest) = rest.strip_prefix(':') else {
            return false;
        };
        let Some(value) = rest.trim_start_matches(ws).strip_prefix('"') else {
            return false;
        };
        value.split_once('"').is_some_and(|(ts, _)| ts >= cutoff)
    })
}

/// Count [`windowed_rows`] for `reason`, optionally narrowing to an exact
/// `binaryVersion` match (`version_filter`). Pure — no I/O.
fn count_recent(rows: &[Value], reason: &str, version_filter: Option<&str>) -> u64 {
    windowed_rows(rows, reason)
        .filter(|v| match version_filter {
            Some(want) => v.get("binaryVersion").and_then(Value::as_str) == Some(want),
            None => true,
        })
        .count() as u64
}

/// Lexicographically-comparable ISO 8601 (`%Y-%m-%dT%H:%M:%SZ`) lower bound for
/// `window` before `now` — the cutoff every row's `ts` is compared against, by
/// both counting and recency. Its fixed-width shape sorts identically to
/// chronological order, so a plain string compare is a valid time compare.
fn window_cutoff(now: SystemTime, window: Duration) -> String {
    let cutoff_ts =
        jiff::Timestamp::try_from(now.checked_sub(window).unwrap_or(SystemTime::UNIX_EPOCH))
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    cutoff_ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Counts grouped by `reason` over already-read `failopen.jsonl` `contents`.
/// Pure — no I/O.
///
/// `version_mismatch` counts ONLY rows whose `binaryVersion` equals
/// `current_version` (the caller's own running binary version) — this is the
/// deliberate reconciliation for a sanctioned new-hooks.json+old-binary release
/// transition: a `version_mismatch` row logged by an *older* binary hitting a
/// subcommand a newer hooks.json expects (or vice versa) is expected noise
/// during a rollout and must not alarm. A recurrence tagged with the CURRENT
/// binary's own version means the skew didn't resolve, which is what's worth
/// surfacing. `panic`/`parse` counts are NOT version-filtered — any occurrence
/// on any version is worth counting.
fn counts_from(rows: &[Value], current_version: &str) -> FailopenCounts {
    FailopenCounts {
        panic: count_recent(rows, "panic", None),
        parse: count_recent(rows, "parse", None),
        version_mismatch: count_recent(rows, "version_mismatch", Some(current_version)),
        // Deadline rows are environment-correlated (slow disk, load), not
        // version-correlated — count across versions, like panic/parse.
        deadline: count_recent(rows, "deadline", None),
        deadline_block_suppressed: count_recent(rows, "deadline_block_suppressed", None),
        schema_drift: count_recent(rows, "schema_drift", None),
        ledger_write_failed: count_recent(rows, LEDGER_WRITE_FAILED_REASON, None),
    }
}

/// Per-reason counts plus recency + version context for each of
/// `recency_reasons`, from a single read of `<dir>/failopen.jsonl`. Doctor's
/// `parse` and `panic` findings each need both the count and the recency
/// clause, so folding them into one reader parses the file once — the counts
/// and every recency derive from the same [`windowed_rows`] pass, not several
/// independent reads.
///
/// Returns a map keyed by reason rather than a positional `Vec`, so a caller
/// asking for two reasons cannot mis-attribute one's recency to the other. A
/// reason with no rows in the window is simply absent from the map.
///
/// `only_reason: Some(r)` reads only `r`'s rows: every other count is zero
/// and every other recency absent. `doctor --quiet` passes
/// `Some("version_mismatch")`, the only reason whose finding can block, so it
/// skips parsing the rest of the file.
///
/// Fail-open: a missing/unreadable file yields `(FailopenCounts::default(), an
/// empty map)` rather than erroring. Doctor visibility only — never gates
/// anything.
pub fn recent_failopen_report(
    dir: &Path,
    window: Duration,
    now: SystemTime,
    current_version: &str,
    recency_reasons: &[&str],
    only_reason: Option<&str>,
) -> (FailopenCounts, HashMap<String, FailopenRecency>) {
    let cutoff = window_cutoff(now, window);
    let Some(contents) = common::read_ledger_since_tail(&dir.join("failopen.jsonl"), &cutoff)
    else {
        return (FailopenCounts::default(), HashMap::new());
    };
    let rows = parse_windowed(&contents, &cutoff, only_reason);
    let counts = counts_from(&rows, current_version);
    let recency = recency_reasons
        .iter()
        .filter_map(|reason| {
            recency_from(&rows, reason, current_version).map(|r| ((*reason).to_string(), r))
        })
        .collect();
    (counts, recency)
}

/// The write-side sanitizer for the `error` field: [`common::display_safe`]
/// plus a length ceiling. Applied when the record is *built*, so an oversized
/// or escape-bearing message never reaches the ledger; the read side still
/// sanitizes, since a hand-edited file can hold anything.
fn sanitize_error(s: &str) -> String {
    common::display_safe_bounded(s, MAX_ERROR_CHARS)
}

/// Pure recency computation over `failopen.jsonl` contents. Reads the same
/// [`windowed_rows`] `count_recent` counts — so the recency row set *is* the
/// counted set, not a parallel re-derivation — then reports the max-`ts` row's
/// timestamp and version plus the current-version row count. `None` when no row
/// matches.
fn recency_from(rows: &[Value], reason: &str, current_version: &str) -> Option<FailopenRecency> {
    let rows: Vec<&Value> = windowed_rows(rows, reason).collect();
    let is_current =
        |v: &Value| v.get("binaryVersion").and_then(Value::as_str) == Some(current_version);

    // Comparator form, not `max_by_key`: the key borrows from the row, which a
    // `-> B` key closure can't outlive. On a `ts` tie (two rows in the same
    // second, plausible under a burst) `max_by` keeps the later row in file
    // order — an arbitrary but deterministic winner, which is all a recency
    // display needs.
    let by_ts = |a: &&Value, b: &&Value| {
        let ta = a.get("ts").and_then(Value::as_str).unwrap_or("");
        let tb = b.get("ts").and_then(Value::as_str).unwrap_or("");
        ta.cmp(tb)
    };
    let last = rows.iter().copied().max_by(by_ts)?;
    // display_safe: these land verbatim in a terminal-printed doctor diagnosis.
    // The values are this binary's own `ts`/`binaryVersion`, so only a
    // hand-tampered failopen.jsonl could smuggle ANSI/control bytes through —
    // strip them as defense-in-depth against escape-sequence injection.
    let last_ts = common::display_safe(last.get("ts").and_then(Value::as_str)?);
    let last_version = common::display_safe(
        last.get("binaryVersion")
            .and_then(Value::as_str)
            .unwrap_or("unknown"),
    );
    // Absent (v1 row), JSON null, or non-string all collapse to `None` — a
    // reader has no diagnostic in any of the three cases.
    let row_error = |row: &Value| {
        row.get("error")
            .and_then(Value::as_str)
            .map(common::display_safe)
            .filter(|e| !e.is_empty())
    };
    let last_error = row_error(last);
    let last_current_error = rows
        .iter()
        .copied()
        .filter(|v| is_current(v))
        .max_by(by_ts)
        .and_then(row_error);
    let on_current_version = rows.iter().filter(|v| is_current(v)).count() as u64;
    // The DATE prefix of the fixed-width `%Y-%m-%dT%H:%M:%SZ` stamp. A count of
    // distinct days is the shape signal a bare total cannot carry: 120 rows on
    // one day is an episode to correlate with a release or a config change,
    // 120 across seven is the sustained wiring problem the remediation text
    // used to assert unconditionally (#404). Rows whose `ts` is missing or too
    // short are skipped rather than folded into a bogus day.
    let distinct_days = rows
        .iter()
        .filter_map(|v| v.get("ts").and_then(Value::as_str))
        .filter_map(|ts| ts.get(..10))
        .collect::<std::collections::BTreeSet<_>>()
        .len() as u64;
    // A `BTreeSet` both dedups and sorts: a skew that fires 96 times names the
    // two or three invocations behind it, not 96 lines.
    //
    // BOUNDED DURING INSERTION, not after. Collecting every distinct pair and
    // then `take`-ing four lets a ledger with attacker-chosen cardinality (a
    // unique subcommand per invocation) size the set — and `failopen.jsonl` is
    // never rotated. Popping the largest once over capacity keeps the same
    // alphabetically-first four at O(MAX_SUBCOMMANDS) resident.
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // Pairs with a row that is not an argument error. Bounded like `seen`: both
    // keep their alphabetically first, and only a pair in `seen` is looked up.
    let mut unknown: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut unpaired_on_current = false;
    for row in rows.iter().filter(|v| is_current(v)) {
        // Both halves are validated INDEPENDENTLY. A combined-string emptiness
        // test passes `namespace: ""` with `subcommand: "hook"`, which renders
        // as a leading-space " hook" — a malformed row dressed up as an
        // actionable invocation.
        //
        // Bounded, not just filtered: `display_safe` constrains the character
        // SET but not the length, and these fields are written uncapped (unlike
        // `error`), so an argv-sized token would otherwise flood the printed
        // line and the paste-me command built from it.
        let Some(ns) = row.get("namespace").and_then(Value::as_str) else {
            unpaired_on_current = true;
            continue;
        };
        let Some(sub) = row.get("subcommand").and_then(Value::as_str) else {
            unpaired_on_current = true;
            continue;
        };
        let ns = common::display_safe_bounded(ns, MAX_PAIR_HALF_CHARS);
        let sub = common::display_safe_bounded(sub, MAX_PAIR_HALF_CHARS);
        let (ns, sub) = (ns.trim(), sub.trim());
        if ns.is_empty() || sub.is_empty() {
            unpaired_on_current = true;
            continue;
        }
        let pair = format!("{ns} {sub}");
        // `cadence --typo` names a flag where the hook goes, so it has no hook.
        let refused =
            !sub.starts_with('-') && row_error(row).is_some_and(|e| is_argument_error(&e));
        if !refused {
            unknown.insert(pair.clone());
            if unknown.len() > MAX_SUBCOMMANDS {
                unknown.pop_last();
            }
        }
        seen.insert(pair);
        if seen.len() > MAX_SUBCOMMANDS {
            seen.pop_last();
        }
    }
    let subcommands: Vec<String> = seen.into_iter().collect();
    let bad_arguments = subcommands
        .iter()
        .filter(|pair| !unknown.contains(*pair))
        .cloned()
        .collect();

    Some(FailopenRecency {
        last_ts,
        last_version,
        on_current_version,
        distinct_days,
        last_error,
        last_current_error,
        subcommands,
        bad_arguments,
        unpaired_on_current,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_fields_are_sanitized_and_none_is_null() {
        let rec = build_failopen_record_with(
            "schema_drift",
            Some("session"),
            Some("persist-plan-approval"),
            "0.0.0",
            Some("tool_input: value did not match its typed shape"),
            Some("sess-123"),
            &[("toolName", Some("Bash\u{1b}[31m")), ("field", None)],
        );
        assert_eq!(rec["reason"], "schema_drift");
        assert_eq!(rec["sessionId"], "sess-123");
        assert!(rec["field"].is_null());
        let tool = rec["toolName"].as_str().unwrap();
        assert!(!tool.contains('\u{1b}'), "{tool:?}");
        assert!(tool.starts_with("Bash"), "{tool:?}");
    }
    use crate::common::ENV_LOCK;

    #[test]
    fn version_mismatch_keeps_one_row_per_pair_per_day() {
        let dir = tempfile::tempdir().unwrap();
        let claim = |v, ns, sub| claim_version_mismatch(dir.path(), v, Some(ns), Some(sub));
        assert!(claim("1.0.0", "lab", "nosuch"), "first sighting writes");
        assert!(
            !claim("1.0.0", "lab", "nosuch"),
            "same pair, same day, dropped"
        );
        assert!(claim("1.0.0", "lab", "other"), "another subcommand writes");
        assert!(
            claim("1.0.0", "other", "nosuch"),
            "another namespace writes"
        );
        assert!(
            claim("1.1.0", "lab", "nosuch"),
            "another binary version writes"
        );
        assert!(
            !claim("1.0.0", "lab", "nosuch"),
            "the first pair is still held"
        );
    }

    #[test]
    fn version_mismatch_failed_append_leaves_the_pair_unclaimed() {
        let dir = tempfile::tempdir().unwrap();
        let attempts = std::cell::Cell::new(0);
        let run = |ok: bool| {
            write_version_mismatch_once(dir.path(), "1.0.0", Some("lab"), Some("nosuch"), || {
                attempts.set(attempts.get() + 1);
                ok
            });
        };
        run(false);
        run(true);
        assert_eq!(attempts.get(), 2, "a failed append is retried");
        run(true);
        assert_eq!(attempts.get(), 2, "a landed row holds the pair for the day");
    }

    #[test]
    fn version_mismatch_pair_with_no_names_is_one_pair() {
        let dir = tempfile::tempdir().unwrap();
        assert!(claim_version_mismatch(dir.path(), "1.0.0", None, None));
        assert!(!claim_version_mismatch(dir.path(), "1.0.0", None, None));
    }

    #[test]
    fn version_mismatch_speaks_again_on_a_later_day() {
        let dir = tempfile::tempdir().unwrap();
        let name = version_mismatch_marker("1.0.0", Some("lab"), Some("nosuch"));
        std::fs::create_dir_all(dir.path().join("state")).unwrap();
        std::fs::write(dir.path().join("state").join(&name), "2000-01-01 seen").unwrap();
        assert!(claim_version_mismatch(
            dir.path(),
            "1.0.0",
            Some("lab"),
            Some("nosuch")
        ));
        assert!(!claim_version_mismatch(
            dir.path(),
            "1.0.0",
            Some("lab"),
            Some("nosuch")
        ));
    }

    #[test]
    fn version_mismatch_notice_shows_once_a_day_per_pair() {
        let dir = tempfile::tempdir().unwrap();
        let claim = |sub: &str| {
            claim_version_mismatch_notice_in(dir.path(), "1.0.0", Some("ns"), Some(sub))
        };
        assert!(claim("a"), "first call today shows the notice");
        assert!(!claim("a"), "a repeat the same day is silent");
        assert!(claim("b"), "another hook gets its own notice");
        // The notice marker is not the row's marker, so claiming one never
        // drops the other.
        let row = version_mismatch_marker("1.0.0", Some("ns"), Some("a"));
        assert!(!common::daily_alarm_seen(dir.path(), &row, "seen"));
        for entry in std::fs::read_dir(dir.path().join("state")).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(crate::rotate::is_version_mismatch_marker(&name), "{name}");
        }
    }

    #[test]
    fn version_mismatch_notice_shows_when_no_marker_can_be_kept() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("state"), "").unwrap();
        for _ in 0..2 {
            assert!(claim_version_mismatch_notice_in(
                dir.path(),
                "1.0.0",
                Some("ns"),
                Some("a")
            ));
        }
    }

    #[test]
    fn version_mismatch_marker_is_a_safe_file_name() {
        let name = version_mismatch_marker("1.0.0", Some("../../etc"), Some("a/b\0"));
        assert!(
            name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "{name}"
        );
        assert_ne!(
            name,
            version_mismatch_marker("1.0.0", Some("../../etc"), Some("a/b"))
        );
    }

    #[test]
    fn version_mismatch_writes_when_the_marker_cannot_be_kept() {
        let dir = tempfile::tempdir().unwrap();
        // `state` is a file, so no marker can be created: the row must still go out.
        std::fs::write(dir.path().join("state"), "").unwrap();
        assert!(claim_version_mismatch(
            dir.path(),
            "1.0.0",
            Some("a"),
            Some("b")
        ));
        assert!(claim_version_mismatch(
            dir.path(),
            "1.0.0",
            Some("a"),
            Some("b")
        ));
    }

    // --- record shape ---

    #[test]
    fn record_has_expected_fields_for_panic() {
        let rec = build_failopen_record(
            "panic",
            Some("cadence"),
            Some("terminology"),
            "1.2.3",
            Some("boom (at src/lib.rs:42)"),
            Some("550e8400-e29b-41d4-a716-446655440000"),
        );
        assert_eq!(rec["schemaVersion"], 2);
        assert_eq!(rec["reason"], "panic");
        assert_eq!(rec["namespace"], "cadence");
        assert_eq!(rec["subcommand"], "terminology");
        assert_eq!(rec["binaryVersion"], "1.2.3");
        assert_eq!(rec["sessionId"], "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(rec["error"], "boom (at src/lib.rs:42)");
        assert!(rec["ts"].is_string());
    }

    #[test]
    fn record_has_expected_fields_for_parse() {
        let rec = build_failopen_record(
            "parse",
            Some("metrics"),
            Some("log-subagent"),
            "0.50.0",
            Some("Failed to parse hook JSON: expected value at line 1 column 1"),
            None,
        );
        assert_eq!(rec["reason"], "parse");
        assert_eq!(rec["namespace"], "metrics");
        assert_eq!(rec["subcommand"], "log-subagent");
        assert_eq!(rec["binaryVersion"], "0.50.0");
        assert!(rec["sessionId"].is_null());
        assert_eq!(
            rec["error"],
            "Failed to parse hook JSON: expected value at line 1 column 1"
        );
    }

    #[test]
    fn record_has_expected_fields_for_version_mismatch() {
        let rec = build_failopen_record(
            "version_mismatch",
            Some("future-plugin"),
            Some("some-hook"),
            "0.50.0",
            Some("InvalidSubcommand"),
            None,
        );
        assert_eq!(rec["reason"], "version_mismatch");
        assert_eq!(rec["namespace"], "future-plugin");
        assert_eq!(rec["subcommand"], "some-hook");
        assert_eq!(rec["error"], "InvalidSubcommand");
    }

    #[test]
    fn record_nulls_namespace_and_subcommand_when_unknown() {
        let rec = build_failopen_record("panic", None, None, "0.50.0", None, None);
        assert_eq!(rec["reason"], "panic");
        assert!(rec["namespace"].is_null());
        assert!(rec["subcommand"].is_null());
        assert!(rec["sessionId"].is_null());
        assert_eq!(rec["binaryVersion"], "0.50.0");
    }

    #[test]
    fn record_nulls_error_when_the_site_has_none() {
        // The deadline rows: a timeout, not a failure with a message. The key
        // is present and explicitly null rather than absent, so a reader never
        // has to distinguish "v1 row" from "v2 row with nothing to say".
        let rec = build_failopen_record(
            "deadline",
            Some("cadence"),
            Some("terminology"),
            "1.2.3",
            None,
            Some("probe-session"),
        );
        assert!(rec["error"].is_null());
        assert_eq!(rec["sessionId"], "probe-session");
        assert!(
            rec.as_object()
                .expect("record is an object")
                .contains_key("error"),
            "the key is emitted even when null: {rec}"
        );
    }

    #[test]
    fn record_sanitizes_session_id_and_nulls_blank() {
        let rec = build_failopen_record(
            "deadline",
            Some("guardrails"),
            Some("guard-gh-write"),
            "1.2.3",
            None,
            Some("probe\n\u{1b}[31m-1"),
        );
        assert_eq!(rec["sessionId"], "probe[31m-1");

        let blank = build_failopen_record(
            "deadline",
            Some("guardrails"),
            Some("guard-gh-write"),
            "1.2.3",
            None,
            Some("   \n\t  "),
        );
        assert!(blank["sessionId"].is_null());
    }

    // --- sanitize_error (pure) ---

    #[test]
    fn sanitize_error_strips_control_bytes() {
        let dirty = "Failed to parse\n\thook JSON:\u{1b}[31m expected value";
        assert_eq!(
            sanitize_error(dirty),
            "Failed to parsehook JSON:[31m expected value"
        );
    }

    #[test]
    fn sanitize_error_truncates_on_a_char_boundary() {
        // Every char is 3 bytes, so a naive `&s[..MAX_ERROR_CHARS]` byte slice
        // would land mid-codepoint and panic — inside the writer that records
        // panics, of all places.
        let multibyte = "☃".repeat(MAX_ERROR_CHARS + 50);
        let out = sanitize_error(&multibyte);
        assert_eq!(
            out.chars().count(),
            MAX_ERROR_CHARS + 1,
            "truncated to the ceiling plus the ellipsis marker"
        );
        assert!(out.ends_with('…'), "truncation is marked: {out}");
        assert!(out.starts_with('☃'));
    }

    #[test]
    fn sanitize_error_leaves_a_short_message_intact() {
        assert_eq!(sanitize_error("InvalidSubcommand"), "InvalidSubcommand");
    }

    #[test]
    fn sanitize_error_strips_bidi_overrides_and_isolates() {
        // Trojan Source: U+202E reorders everything after it when rendered, so
        // a stored error could scramble the doctor finding line it lands in.
        // These are Cf, not Cc, so `is_control` alone passes them through.
        let spoof = "panic at \u{202E}gnp.eliforp\u{202C} end";
        assert_eq!(sanitize_error(spoof), "panic at gnp.eliforp end");

        let isolated = "a\u{2066}b\u{2067}c\u{2068}d\u{2069}e";
        assert_eq!(sanitize_error(isolated), "abcde");
    }

    #[test]
    fn sanitize_error_strips_zero_width_and_separators() {
        assert_eq!(
            sanitize_error("a\u{200B}b\u{FEFF}c\u{2028}d\u{2029}e\u{00AD}f"),
            "abcdef"
        );
    }

    #[test]
    fn display_safe_strips_the_same_families_on_read() {
        // The read side shares the filter, so a hand-edited ledger written
        // before this landed is neutralized at render time too.
        assert_eq!(
            common::display_safe("0.61.0\u{202E}X\u{1b}[31m"),
            "0.61.0X[31m"
        );
    }

    #[test]
    fn display_safe_strips_the_tags_block() {
        // The Unicode Tags block is the primitive that matters for the
        // agent-context sink specifically: U+E0001 plus U+E0020–U+E007F encode
        // arbitrary ASCII that renders as NOTHING yet survives into
        // additionalContext and through most tokenizers. It is Cf, so
        // `is_control` passes it and no bidi-shaped range catches it — a filter
        // that stops at the famous bidi overrides protects a terminal and
        // leaves the agent wide open.
        //
        // "hi" smuggled as tag characters, wrapped in a visible carrier.
        let smuggled = "ok\u{E0001}\u{E0068}\u{E0069}\u{E007F}!";
        assert_eq!(common::display_safe(smuggled), "ok!");
    }

    #[test]
    fn display_safe_strips_the_remaining_cf_blocks() {
        // The enumeration is maintained against the whole Cf category, not just
        // the blocks that happen to be notorious.
        for c in [
            '\u{0890}',  // Arabic pound mark
            '\u{206A}',  // deprecated: inhibit symmetric swapping
            '\u{110BD}', // Kaithi number sign
            '\u{13430}', // Egyptian hieroglyph vertical joiner
            '\u{1BCA0}', // shorthand format letter overlap
            '\u{1D173}', // musical symbol begin beam
        ] {
            assert_eq!(
                common::display_safe(&format!("a{c}b")),
                "ab",
                "U+{:04X} must be stripped",
                c as u32
            );
        }
    }

    #[test]
    fn display_safe_keeps_ordinary_text_intact() {
        // The filter must not become so broad it mangles a real diagnostic.
        assert_eq!(
            common::display_safe("cadence log-commit — naïve 日本語 ✓"),
            "cadence log-commit — naïve 日本語 ✓"
        );
    }

    #[test]
    fn sanitize_error_keeps_ordinary_non_ascii() {
        // The filter targets display-affecting characters, not non-ASCII —
        // an accented or CJK panic message must survive intact.
        assert_eq!(
            sanitize_error("échec du café 日本語"),
            "échec du café 日本語"
        );
    }

    // --- log_failopen end-to-end (tempdir) ---

    fn with_metrics_dir<F: FnOnce()>(dir: &std::path::Path, f: F) {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // SAFETY: serialized against every other env-mutating test via ENV_LOCK.
        unsafe {
            std::env::set_var("CADENCE_METRICS_DIR", dir);
        }
        f();
        // SAFETY: serialized against every other env-mutating test via ENV_LOCK.
        unsafe {
            std::env::remove_var("CADENCE_METRICS_DIR");
        }
    }

    fn read_lines(dir: &std::path::Path) -> Vec<Value> {
        let path = dir.join("failopen.jsonl");
        match std::fs::read_to_string(&path) {
            Ok(contents) => contents
                .lines()
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_str(l).expect("each line is valid JSON"))
                .collect(),
            Err(_) => vec![],
        }
    }

    #[test]
    fn log_failopen_writes_one_line() {
        let tmp = tempfile::tempdir().unwrap();
        with_metrics_dir(tmp.path(), || {
            log_failopen(
                "parse",
                Some("cadence"),
                Some("terminology"),
                "1.2.3",
                Some("Failed to parse hook JSON: expected value at line 1 column 1"),
                Some("sess-abc"),
            );
        });
        let rows = read_lines(tmp.path());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["reason"], "parse");
        assert_eq!(rows[0]["namespace"], "cadence");
        assert_eq!(rows[0]["subcommand"], "terminology");
        assert_eq!(rows[0]["binaryVersion"], "1.2.3");
        assert_eq!(rows[0]["sessionId"], "sess-abc");
        assert_eq!(
            rows[0]["error"],
            "Failed to parse hook JSON: expected value at line 1 column 1"
        );
    }

    #[test]
    fn log_failopen_writes_null_fields_when_none() {
        let tmp = tempfile::tempdir().unwrap();
        with_metrics_dir(tmp.path(), || {
            log_failopen("panic", None, None, "0.50.0", None, None);
        });
        let rows = read_lines(tmp.path());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["reason"], "panic");
        assert!(rows[0]["namespace"].is_null());
        assert!(rows[0]["subcommand"].is_null());
        assert!(rows[0]["sessionId"].is_null());
        assert!(rows[0]["error"].is_null());
    }

    #[test]
    fn log_failopen_sanitizes_the_error_on_write() {
        // The ledger is clean at rest, not merely at display time — a control
        // byte never reaches the file.
        let tmp = tempfile::tempdir().unwrap();
        with_metrics_dir(tmp.path(), || {
            log_failopen(
                "panic",
                None,
                None,
                "0.50.0",
                Some("boom\n\u{1b}[31mred"),
                None,
            );
        });
        let rows = read_lines(tmp.path());
        assert_eq!(rows[0]["error"], "boom[31mred");
    }

    // --- count_recent (pure) ---

    fn sample_jsonl() -> String {
        [
            r#"{"reason":"panic","binaryVersion":"1.0.0","ts":"2026-07-08T00:00:00Z"}"#,
            r#"{"reason":"parse","binaryVersion":"1.0.0","ts":"2026-07-08T00:00:00Z"}"#,
            r#"{"reason":"parse","binaryVersion":"1.0.0","ts":"2026-07-08T00:00:00Z"}"#,
            r#"{"reason":"version_mismatch","binaryVersion":"0.9.0","ts":"2026-07-08T00:00:00Z"}"#,
            r#"{"reason":"version_mismatch","binaryVersion":"1.0.0","ts":"2026-07-08T00:00:00Z"}"#,
            r#"{"reason":"panic","binaryVersion":"1.0.0","ts":"2000-01-01T00:00:00Z"}"#,
            "not json at all",
        ]
        .join("\n")
    }

    /// `only_reason` skips lines before parsing them, so it must keep every row
    /// that decodes to the reason, an escaped spelling included, and give the
    /// same count and recency as the full parse.
    #[test]
    fn only_reason_keeps_every_row_of_that_reason() {
        let cutoff = "2026-07-01T00:00:00Z";
        let jsonl = [
            r#"{"reason":"version_mismatch","namespace":"a","subcommand":"b","binaryVersion":"1.0.0","ts":"2026-07-02T00:00:00Z"}"#,
            r#"{"reason":"version_\u006dismatch","namespace":"c","subcommand":"d","binaryVersion":"1.0.0","ts":"2026-07-03T00:00:00Z"}"#,
            r#"{"reason":"version_mismatch","binaryVersion":"1.0.0","ts":"2026-06-01T00:00:00Z"}"#,
            r#"{"reason":"panic","binaryVersion":"1.0.0","ts":"2026-07-02T00:00:00Z"}"#,
            r#"{"reason":"parse","error":"say \"version_mismatch\"","ts":"2026-07-02T00:00:00Z"}"#,
        ]
        .join("\n");
        let all = parse_windowed(&jsonl, cutoff, None);
        let only = parse_windowed(&jsonl, cutoff, Some("version_mismatch"));
        assert_eq!(
            only.len(),
            2,
            "both windowed version_mismatch rows, escaped one included"
        );
        assert_eq!(
            count_recent(&only, "version_mismatch", Some("1.0.0")),
            count_recent(&all, "version_mismatch", Some("1.0.0"))
        );
        assert_eq!(
            recency_from(&only, "version_mismatch", "1.0.0"),
            recency_from(&all, "version_mismatch", "1.0.0")
        );
        assert_eq!(count_recent(&only, "panic", None), 0);
        assert_eq!(count_recent(&only, "parse", None), 0);
    }

    /// The pre-parse window test may only reject lines the parsed filter would
    /// drop: a top-level string `ts` before the cutoff, or no string `ts`.
    #[test]
    fn may_be_windowed_rejects_only_rows_the_parse_would_drop() {
        let cutoff = "2026-07-01T00:00:00Z";
        for (line, keep) in [
            (r#"{"ts":"2026-07-02T00:00:00Z"}"#, true),
            (r#"{"ts":"2026-06-02T00:00:00Z"}"#, false),
            (r#"{"ts" : "2026-07-02T00:00:00Z"}"#, true),
            (r#"{"ts":5}"#, false),
            (r#"{"reason":"panic"}"#, false),
            // A nested newer ts keeps the line; the parse then judges it.
            (
                r#"{"ts":"2026-06-02T00:00:00Z","m":{"ts":"2026-07-02T00:00:00Z"}}"#,
                true,
            ),
            // A backslash means escapes: always parsed.
            (r#"{"\u0074s":"2026-07-02T00:00:00Z"}"#, true),
            (r#"{"e":"a\"b","ts":"2026-06-02T00:00:00Z"}"#, true),
            ("not json", false),
        ] {
            assert_eq!(may_be_windowed(line, cutoff), keep, "{line}");
            let parsed_keeps = !parse_windowed(line, cutoff, None).is_empty();
            assert!(
                keep || !parsed_keeps,
                "rejected a row the parse keeps: {line}"
            );
        }
    }

    #[test]
    fn count_recent_filters_by_reason_and_window() {
        let jsonl = sample_jsonl();
        let cutoff = "2026-07-01T00:00:00Z";
        assert_eq!(
            count_recent(&parse_windowed(&jsonl, cutoff, None), "panic", None),
            1
        );
        assert_eq!(
            count_recent(&parse_windowed(&jsonl, cutoff, None), "parse", None),
            2
        );
        assert_eq!(
            count_recent(&parse_windowed("", cutoff, None), "panic", None),
            0
        );
    }

    #[test]
    fn count_recent_version_filter_scopes_version_mismatch() {
        let jsonl = sample_jsonl();
        let cutoff = "2026-07-01T00:00:00Z";
        assert_eq!(
            count_recent(
                &parse_windowed(&jsonl, cutoff, None),
                "version_mismatch",
                Some("1.0.0")
            ),
            1
        );
        assert_eq!(
            count_recent(
                &parse_windowed(&jsonl, cutoff, None),
                "version_mismatch",
                Some("0.9.0")
            ),
            1
        );
        assert_eq!(
            count_recent(
                &parse_windowed(&jsonl, cutoff, None),
                "version_mismatch",
                Some("2.0.0")
            ),
            0
        );
        assert_eq!(
            count_recent(
                &parse_windowed(&jsonl, cutoff, None),
                "version_mismatch",
                None
            ),
            2
        );
    }

    #[test]
    fn count_recent_garbage_lines_skipped_not_panicking() {
        assert_eq!(
            count_recent(
                &parse_windowed("not json\n{}\n", "2026-01-01T00:00:00Z", None),
                "panic",
                None
            ),
            0
        );
    }

    // --- recent_failopen_report end-to-end (tempdir) ---

    #[test]
    fn recent_failopen_report_missing_file_is_default() {
        let tmp = tempfile::tempdir().unwrap();
        let (counts, recency) = recent_failopen_report(
            tmp.path(),
            Duration::from_secs(7 * 86_400),
            SystemTime::now(),
            "1.0.0",
            &["parse"],
            None,
        );
        assert_eq!(counts, FailopenCounts::default());
        assert!(recency.is_empty());
    }

    #[test]
    fn recent_failopen_report_counts_rows_the_rotation_moved_to_a_segment() {
        let tmp = tempfile::tempdir().unwrap();
        let live = tmp.path().join("failopen.jsonl");
        let row = |reason: &str| {
            format!(
                "{{\"reason\":\"{reason}\",\"binaryVersion\":\"1.0.0\",\"ts\":\"{}\"}}\n",
                common::utc_timestamp()
            )
        };
        std::fs::write(
            common::ledger_segment_path(&live, &common::segment_stamp_now(), 0),
            row("panic"),
        )
        .unwrap();
        std::fs::write(&live, row("parse")).unwrap();

        let (counts, _) = recent_failopen_report(
            tmp.path(),
            Duration::from_secs(86_400),
            SystemTime::now(),
            "1.0.0",
            &[],
            None,
        );
        assert_eq!((counts.panic, counts.parse), (1, 1));
    }

    #[test]
    fn recent_failopen_report_groups_by_reason_and_current_version() {
        let tmp = tempfile::tempdir().unwrap();
        with_metrics_dir(tmp.path(), || {
            log_failopen(
                "panic",
                Some("cadence"),
                Some("terminology"),
                "1.0.0",
                None,
                None,
            );
            log_failopen(
                "parse",
                Some("cadence"),
                Some("terminology"),
                "1.0.0",
                None,
                None,
            );
            // Old-version mismatch: the sanctioned rollout transition — excluded.
            log_failopen(
                "version_mismatch",
                Some("future"),
                Some("hook"),
                "0.9.0",
                None,
                None,
            );
            // Current-version mismatch: didn't resolve — counted.
            log_failopen(
                "version_mismatch",
                Some("future"),
                Some("hook"),
                "1.0.0",
                None,
                None,
            );
        });
        let (counts, _) = recent_failopen_report(
            tmp.path(),
            Duration::from_secs(7 * 86_400),
            SystemTime::now(),
            "1.0.0",
            &["parse"],
            None,
        );
        assert_eq!(
            counts,
            FailopenCounts {
                panic: 1,
                parse: 1,
                version_mismatch: 1,
                deadline: 0,
                deadline_block_suppressed: 0,
                schema_drift: 0,
                ledger_write_failed: 0,
            }
        );
    }

    // --- recency (pure + end-to-end) ---

    #[test]
    fn recency_subcommands_dedup_sort_and_cap() {
        // Six distinct pairs, each repeated — the shape a live skew produces.
        // The clause must dedup, sort, and stop at MAX_SUBCOMMANDS rather than
        // dumping every pair into a terminal line.
        let rows: String = (0..6)
            .flat_map(|i| {
                (0..3).map(move |_| {
                    format!(
                        r#"{{"reason":"version_mismatch","namespace":"ns","subcommand":"sub{i}","binaryVersion":"1.0.0","ts":"2026-07-25T00:00:0{i}Z"}}"#
                    )
                })
            })
            .map(|r| r + "\n")
            .collect();

        let r = recency_from(
            &parse_windowed(&rows, "2026-07-01T00:00:00Z", None),
            "version_mismatch",
            "1.0.0",
        )
        .expect("rows are in window");
        assert_eq!(
            r.subcommands,
            vec!["ns sub0", "ns sub1", "ns sub2", "ns sub3"],
            "deduped, sorted, capped at {MAX_SUBCOMMANDS}"
        );
    }

    #[test]
    fn recency_subcommands_exclude_other_versions() {
        // The current-version filter matches `on_current_version`: a pair that
        // only ever failed on an older binary is the sanctioned
        // release-transition case, not a live wiring problem.
        let rows = concat!(
            r#"{"reason":"version_mismatch","namespace":"ns","subcommand":"old","binaryVersion":"0.9.0","ts":"2026-07-25T00:00:00Z"}"#,
            "\n",
            r#"{"reason":"version_mismatch","namespace":"ns","subcommand":"live","binaryVersion":"1.0.0","ts":"2026-07-25T00:00:01Z"}"#,
            "\n",
        );

        let r = recency_from(
            &parse_windowed(rows, "2026-07-01T00:00:00Z", None),
            "version_mismatch",
            "1.0.0",
        )
        .expect("rows are in window");
        assert_eq!(r.subcommands, vec!["ns live"]);
    }

    #[test]
    fn recency_subcommands_reject_half_empty_pairs() {
        // An empty namespace with a real subcommand renders as " hook" — a
        // malformed row dressed up as an actionable invocation. Each half is
        // validated on its own, so neither shape survives.
        let rows = concat!(
            r#"{"reason":"version_mismatch","namespace":"","subcommand":"hook","binaryVersion":"1.0.0","ts":"2026-07-25T00:00:00Z"}"#,
            "\n",
            r#"{"reason":"version_mismatch","namespace":"ns","subcommand":"   ","binaryVersion":"1.0.0","ts":"2026-07-25T00:00:01Z"}"#,
            "\n",
            r#"{"reason":"version_mismatch","namespace":"ns","subcommand":"real","binaryVersion":"1.0.0","ts":"2026-07-25T00:00:02Z"}"#,
            "\n",
        );

        let r = recency_from(
            &parse_windowed(rows, "2026-07-01T00:00:00Z", None),
            "version_mismatch",
            "1.0.0",
        )
        .expect("rows are in window");
        assert_eq!(r.subcommands, vec!["ns real"]);
    }

    #[test]
    fn recency_subcommands_empty_without_pairs() {
        // A bare `cadence-hooks` invocation logs neither field — the clause
        // must degrade to empty, not to a half-rendered pair.
        let rows = concat!(
            r#"{"reason":"parse","namespace":null,"subcommand":null,"binaryVersion":"1.0.0","ts":"2026-07-25T00:00:00Z"}"#,
            "\n",
        );

        let r = recency_from(
            &parse_windowed(rows, "2026-07-01T00:00:00Z", None),
            "parse",
            "1.0.0",
        )
        .expect("row is in window");
        assert!(r.subcommands.is_empty());
        assert!(r.unpaired_on_current, "the pairless row is flagged");
    }

    #[test]
    fn recency_unpaired_flag_is_clear_when_every_row_has_a_pair() {
        let rows = concat!(
            r#"{"reason":"version_mismatch","namespace":"ns","subcommand":"a","binaryVersion":"1.0.0","ts":"2026-07-25T00:00:00Z"}"#,
            "\n",
            r#"{"reason":"version_mismatch","namespace":"ns","subcommand":null,"binaryVersion":"0.9.0","ts":"2026-07-25T00:00:00Z"}"#,
            "\n",
        );
        let r = recency_from(
            &parse_windowed(rows, "2026-07-01T00:00:00Z", None),
            "version_mismatch",
            "1.0.0",
        )
        .expect("rows are in window");
        assert!(
            !r.unpaired_on_current,
            "an older version's pairless row does not count"
        );
    }

    #[test]
    fn recency_from_counts_distinct_days_not_rows() {
        // The whole point of #404: an identical TOTAL must read differently
        // depending on how it is distributed. Same count, same last_ts — only
        // the day spread separates a burst from a drip.
        let burst: Vec<String> = (0..12)
            .map(|i| {
                format!(
                    r#"{{"reason":"parse","binaryVersion":"0.67.0","ts":"2026-07-19T{i:02}:00:00Z"}}"#
                )
            })
            .collect();
        let drip: Vec<String> = (0..12)
            .map(|i| {
                format!(
                    r#"{{"reason":"parse","binaryVersion":"0.67.0","ts":"2026-07-{:02}T00:00:00Z"}}"#,
                    14 + i % 6
                )
            })
            .collect();

        let b = recency_from(
            &parse_windowed(&burst.join("\n"), "2026-07-01T00:00:00Z", None),
            "parse",
            "0.67.0",
        )
        .unwrap();
        let d = recency_from(
            &parse_windowed(&drip.join("\n"), "2026-07-01T00:00:00Z", None),
            "parse",
            "0.67.0",
        )
        .unwrap();

        assert_eq!(b.on_current_version, 12, "same total");
        assert_eq!(d.on_current_version, 12, "same total");
        assert_eq!(b.distinct_days, 1, "twelve rows, all on 2026-07-19");
        assert_eq!(d.distinct_days, 6, "twelve rows across six dates");
    }

    #[test]
    fn recency_from_skips_rows_whose_ts_cannot_carry_a_date() {
        // A malformed `ts` must not fold into a bogus day and inflate the
        // spread — that would read as a drip and send the operator chasing
        // live wiring.
        let jsonl = [
            r#"{"reason":"parse","binaryVersion":"0.67.0","ts":"2026-07-19T00:00:00Z"}"#,
            r#"{"reason":"parse","binaryVersion":"0.67.0","ts":"2026-07-19T01:00:00Z"}"#,
        ]
        .join("\n");
        let r = recency_from(
            &parse_windowed(&jsonl, "2026-07-01T00:00:00Z", None),
            "parse",
            "0.67.0",
        )
        .unwrap();
        assert_eq!(r.distinct_days, 1);
    }

    #[test]
    fn recency_from_reports_last_row_and_current_version_count() {
        let jsonl = [
            r#"{"reason":"parse","binaryVersion":"0.61.0","ts":"2026-07-18T00:00:00Z"}"#,
            r#"{"reason":"parse","binaryVersion":"0.61.0","ts":"2026-07-20T20:51:00Z"}"#,
            r#"{"reason":"parse","binaryVersion":"0.66.0","ts":"2026-07-19T00:00:00Z"}"#,
        ]
        .join("\n");
        let recency = recency_from(
            &parse_windowed(&jsonl, "2026-07-01T00:00:00Z", None),
            "parse",
            "0.66.0",
        )
        .unwrap();
        // Max-ts row is the 0.61.0 one at 20:51, even though it is not last in
        // file order — recency picks by timestamp, not position.
        assert_eq!(recency.last_ts, "2026-07-20T20:51:00Z");
        assert_eq!(recency.last_version, "0.61.0");
        assert_eq!(recency.on_current_version, 1);
    }

    #[test]
    fn recency_from_none_on_current_version_is_the_fixed_burst_signal() {
        let jsonl = [
            r#"{"reason":"parse","binaryVersion":"0.61.0","ts":"2026-07-18T00:00:00Z"}"#,
            r#"{"reason":"parse","binaryVersion":"0.61.0","ts":"2026-07-20T20:51:00Z"}"#,
        ]
        .join("\n");
        let recency = recency_from(
            &parse_windowed(&jsonl, "2026-07-01T00:00:00Z", None),
            "parse",
            "0.66.0",
        )
        .unwrap();
        assert_eq!(recency.on_current_version, 0);
        assert_eq!(recency.last_version, "0.61.0");
    }

    #[test]
    fn recency_from_ts_tie_keeps_later_file_order_row() {
        // Two rows in the same second — the documented `max_by` tie rule keeps
        // the later one in file order.
        let jsonl = [
            r#"{"reason":"parse","binaryVersion":"0.61.0","ts":"2026-07-20T20:51:00Z"}"#,
            r#"{"reason":"parse","binaryVersion":"0.62.0","ts":"2026-07-20T20:51:00Z"}"#,
        ]
        .join("\n");
        let recency = recency_from(
            &parse_windowed(&jsonl, "2026-07-01T00:00:00Z", None),
            "parse",
            "0.66.0",
        )
        .unwrap();
        assert_eq!(recency.last_version, "0.62.0");
    }

    #[test]
    fn recency_from_no_matching_rows_is_none() {
        let jsonl = r#"{"reason":"panic","binaryVersion":"1.0.0","ts":"2026-07-20T00:00:00Z"}"#;
        assert!(
            recency_from(
                &parse_windowed(jsonl, "2026-07-01T00:00:00Z", None),
                "parse",
                "1.0.0"
            )
            .is_none()
        );
    }

    #[test]
    fn recency_from_excludes_rows_outside_window() {
        let jsonl = r#"{"reason":"parse","binaryVersion":"1.0.0","ts":"2000-01-01T00:00:00Z"}"#;
        assert!(
            recency_from(
                &parse_windowed(jsonl, "2026-07-01T00:00:00Z", None),
                "parse",
                "1.0.0"
            )
            .is_none()
        );
    }

    #[test]
    fn recency_from_missing_binary_version_reports_unknown() {
        let jsonl = r#"{"reason":"parse","ts":"2026-07-20T20:51:00Z"}"#;
        let recency = recency_from(
            &parse_windowed(jsonl, "2026-07-01T00:00:00Z", None),
            "parse",
            "0.66.0",
        )
        .unwrap();
        assert_eq!(recency.last_version, "unknown");
        assert_eq!(recency.on_current_version, 0);
    }

    #[test]
    fn recency_from_reads_the_error_off_a_v2_row() {
        let jsonl = [
            r#"{"schemaVersion":2,"reason":"parse","binaryVersion":"0.68.0","error":"stale","ts":"2026-07-18T00:00:00Z"}"#,
            r#"{"schemaVersion":2,"reason":"parse","binaryVersion":"0.68.0","error":"Failed to parse hook JSON: expected value at line 1 column 1","ts":"2026-07-20T20:51:00Z"}"#,
        ]
        .join("\n");
        let recency = recency_from(
            &parse_windowed(&jsonl, "2026-07-01T00:00:00Z", None),
            "parse",
            "0.68.0",
        )
        .unwrap();
        // The error comes off the max-ts row, not the first or last in file order.
        assert_eq!(
            recency.last_error.as_deref(),
            Some("Failed to parse hook JSON: expected value at line 1 column 1")
        );
    }

    #[test]
    fn recency_from_last_current_error_ignores_a_newer_other_version_row() {
        // An older binary still running (a stale install, a workload machine)
        // can write a row AFTER the current binary's panic. `last_error` follows
        // the newest row; `last_current_error` must stay on the current one.
        let jsonl = [
            r#"{"schemaVersion":2,"reason":"panic","binaryVersion":"1.0.0","error":"older current panic","ts":"2026-07-18T00:00:00Z"}"#,
            r#"{"schemaVersion":2,"reason":"panic","binaryVersion":"1.0.0","error":"current panic","ts":"2026-07-19T00:00:00Z"}"#,
            r#"{"schemaVersion":2,"reason":"panic","binaryVersion":"0.9.0","error":"fixed panic","ts":"2026-07-20T00:00:00Z"}"#,
        ]
        .join("\n");
        let recency = recency_from(
            &parse_windowed(&jsonl, "2026-07-01T00:00:00Z", None),
            "panic",
            "1.0.0",
        )
        .unwrap();
        assert_eq!(recency.last_error.as_deref(), Some("fixed panic"));
        assert_eq!(recency.last_current_error.as_deref(), Some("current panic"));
    }

    #[test]
    fn recency_from_last_current_error_is_none_without_a_current_row() {
        let jsonl = r#"{"schemaVersion":2,"reason":"panic","binaryVersion":"0.9.0","error":"fixed panic","ts":"2026-07-20T00:00:00Z"}"#;
        let recency = recency_from(
            &parse_windowed(jsonl, "2026-07-01T00:00:00Z", None),
            "panic",
            "1.0.0",
        )
        .unwrap();
        assert_eq!(recency.last_current_error, None);
    }

    #[test]
    fn recency_from_v1_row_without_error_is_none_not_a_panic() {
        // BACKWARD COMPAT: every row in an operator's existing ledger predates
        // the `error` field. Reading one must yield `None` and keep every other
        // field working — a v1 ledger is not a migration event.
        let v1 = r#"{"schemaVersion":1,"reason":"parse","namespace":"cadence","subcommand":"heartbeat","binaryVersion":"0.61.0","ts":"2026-07-20T20:51:00Z"}"#;
        let recency = recency_from(
            &parse_windowed(v1, "2026-07-01T00:00:00Z", None),
            "parse",
            "0.66.0",
        )
        .unwrap();
        assert_eq!(recency.last_error, None);
        assert_eq!(recency.last_ts, "2026-07-20T20:51:00Z");
        assert_eq!(recency.last_version, "0.61.0");
    }

    #[test]
    fn recency_from_explicit_null_error_is_none() {
        // A v2 row from a site with nothing to report (the deadline pair) reads
        // the same as a v1 row — both mean "no diagnostic here".
        let jsonl = r#"{"schemaVersion":2,"reason":"deadline","binaryVersion":"0.68.0","error":null,"ts":"2026-07-20T20:51:00Z"}"#;
        let recency = recency_from(
            &parse_windowed(jsonl, "2026-07-01T00:00:00Z", None),
            "deadline",
            "0.68.0",
        )
        .unwrap();
        assert_eq!(recency.last_error, None);
    }

    #[test]
    fn recency_from_strips_control_bytes_from_the_error() {
        // Sanitizing on write covers rows this binary produced; a hand-edited
        // ledger can still hold anything, so the read side strips too.
        let jsonl = r#"{"reason":"panic","binaryVersion":"0.68.0","error":"boom\u001b[31mX","ts":"2026-07-20T20:51:00Z"}"#;
        let recency = recency_from(
            &parse_windowed(jsonl, "2026-07-01T00:00:00Z", None),
            "panic",
            "0.68.0",
        )
        .unwrap();
        assert_eq!(recency.last_error.as_deref(), Some("boom[31mX"));
    }

    #[test]
    fn recency_from_strips_control_bytes_from_display_fields() {
        // A hand-tampered row smuggling an ANSI escape (JSON \u001b) into
        // binaryVersion — the ESC byte is stripped, leaving the sequence's inert
        // tail as plain text rather than a terminal color command.
        let jsonl =
            r#"{"reason":"parse","binaryVersion":"0.61.0\u001b[31mX","ts":"2026-07-20T20:51:00Z"}"#;
        let recency = recency_from(
            &parse_windowed(jsonl, "2026-07-01T00:00:00Z", None),
            "parse",
            "0.66.0",
        )
        .unwrap();
        assert_eq!(recency.last_version, "0.61.0[31mX");
    }

    #[test]
    fn recent_failopen_report_recency_reads_written_rows() {
        let tmp = tempfile::tempdir().unwrap();
        with_metrics_dir(tmp.path(), || {
            log_failopen(
                "parse",
                Some("cadence"),
                Some("heartbeat"),
                "0.61.0",
                Some("Failed to parse hook JSON: EOF while parsing a value"),
                None,
            );
        });
        let (_, recency) = recent_failopen_report(
            tmp.path(),
            Duration::from_secs(7 * 86_400),
            SystemTime::now(),
            "0.66.0",
            &["parse"],
            None,
        );
        let recency = recency.get("parse").expect("parse recency present");
        assert_eq!(recency.last_version, "0.61.0");
        assert_eq!(recency.on_current_version, 0);
        assert_eq!(
            recency.last_error.as_deref(),
            Some("Failed to parse hook JSON: EOF while parsing a value")
        );
    }

    #[test]
    fn recent_failopen_report_keys_recency_by_reason() {
        // Two reasons in one read: each recency must attach to its own reason,
        // which a keyed map guarantees and a positional list would not.
        let tmp = tempfile::tempdir().unwrap();
        with_metrics_dir(tmp.path(), || {
            log_failopen(
                "parse",
                Some("cadence"),
                Some("heartbeat"),
                "1.0.0",
                Some("bad stdin"),
                None,
            );
            log_failopen(
                "panic",
                Some("cadence"),
                Some("terminology"),
                "1.0.0",
                Some("boom"),
                None,
            );
        });
        let (_, recency) = recent_failopen_report(
            tmp.path(),
            Duration::from_secs(7 * 86_400),
            SystemTime::now(),
            "1.0.0",
            &["parse", "panic"],
            None,
        );
        assert_eq!(recency.len(), 2);
        assert_eq!(recency["parse"].last_error.as_deref(), Some("bad stdin"));
        assert_eq!(recency["panic"].last_error.as_deref(), Some("boom"));
    }

    #[test]
    fn recent_failopen_report_omits_a_reason_with_no_rows() {
        let tmp = tempfile::tempdir().unwrap();
        with_metrics_dir(tmp.path(), || {
            log_failopen(
                "parse",
                Some("cadence"),
                Some("heartbeat"),
                "1.0.0",
                None,
                None,
            );
        });
        let (_, recency) = recent_failopen_report(
            tmp.path(),
            Duration::from_secs(7 * 86_400),
            SystemTime::now(),
            "1.0.0",
            &["parse", "panic"],
            None,
        );
        assert!(recency.contains_key("parse"));
        assert!(!recency.contains_key("panic"));
    }

    #[test]
    fn recent_failopen_report_excludes_outside_window() {
        let tmp = tempfile::tempdir().unwrap();
        let old_row = r#"{"schemaVersion":1,"reason":"panic","namespace":null,"subcommand":null,"binaryVersion":"1.0.0","ts":"2000-01-01T00:00:00Z"}"#;
        std::fs::write(tmp.path().join("failopen.jsonl"), format!("{old_row}\n")).unwrap();
        let (counts, recency) = recent_failopen_report(
            tmp.path(),
            Duration::from_secs(7 * 86_400),
            SystemTime::now(),
            "1.0.0",
            &["parse"],
            None,
        );
        assert_eq!(counts, FailopenCounts::default());
        assert!(recency.is_empty());
    }
}
