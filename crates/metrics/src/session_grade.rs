//! Deterministic session grading — pure functions of a transcript's
//! `timestamp` and `usage` fields, emitted as named flags plus dollars.
//!
//! The contract this implements is
//! `docs/research/2026-09-05-session-grading-metric-spec.md` in
//! `cameronsjo/cadence-ecosystem` (issue #523), and the fixture under
//! `testdata/grading/` is a byte-identical copy of the one reviewed there.
//! Nothing here makes a judgment: it reports wall clock, idle gaps and what a
//! cold restart cost, peak context, compactions, and turn economy. Weighting
//! those into a verdict is a consumer's job.
//!
//! **Why a whole-transcript pass rather than an extension of
//! [`crate::scan_tokens`].** That scanner runs a byte pre-filter and sums a
//! range; grading needs every timestamped record of *any* type sorted into
//! order, including records carrying no `usage` at all. The two have different
//! shapes, so they stay separate modules over the same file.
//!
//! **Prompt text is never deserialized.** [`content_is_string`] is a
//! shape-only visitor: it answers whether `message.content` was a JSON string
//! and discards the value without binding it. That is the same invariant
//! `prompt_content_is_not_deserialized_or_emitted` asserts for
//! [`crate::transcript`].

use crate::scan_tokens::SYNTHETIC_MODEL;
use serde::Deserialize;
use serde_json::{Value, json};
use std::fmt;
use std::io::BufRead;

use crate::prices::Prices;
use crate::scan_tokens::{CacheCreation, TokenScanner, lenient_cache_creation};
use crate::transcript::{self, TranscriptScan};

/// A span longer than this between consecutive records is a gap (strictly
/// greater — a span of exactly this length is not one).
pub const GAP_MIN_MS: i64 = 45 * 60 * 1000;

/// The estate's prompt-cache TTL — **one hour**, not Anthropic's 5-minute
/// default. A gap longer than this may have cost a cache rebuild; a gap under
/// it never did.
pub const CACHE_TTL_MS: i64 = 60 * 60 * 1000;

/// Lower bound of the `over500k` context tier.
pub const CONTEXT_TIER_500K: u64 = 500_000;

/// Lower bound of the `over750k` context tier.
pub const CONTEXT_TIER_750K: u64 = 750_000;

/// Default assistant-turns-per-user-prompt above which `flags.grind` is set.
///
/// A parameter rather than a hard constant, and the grading emits the value it
/// ran under as `config.grindTurnsPerPrompt`. A corpus calibration can move the
/// default without silently invalidating an expected file, and a threshold
/// change is visible in every graded record rather than implied by a release
/// number.
pub const DEFAULT_GRIND_TURNS_PER_PROMPT: f64 = 30.0;

/// Wall clock above which `flags.longSession` is set.
///
/// Numerically equal to [`CACHE_TTL_MS`] and unrelated to it — one is "this
/// session ran long", the other is "the prompt cache had expired". Named
/// separately so a change to Anthropic's TTL cannot silently move a
/// session-length flag, and so nobody folds two independent thresholds into
/// one constant on the strength of them sharing a value today.
pub const LONG_SESSION_MS: i64 = 60 * 60 * 1000;

/// Decimal places every dollar figure is rounded to.
pub const USD_PLACES: u32 = 6;

/// Decimal places `turnsPerPrompt` is rounded to.
const TURNS_PER_PROMPT_PLACES: u32 = 1;

/// Tokens per unit of every rate in the price table.
const TOKENS_PER_RATE_UNIT: f64 = 1_000_000.0;

/// The charge basis of a gap that cost a **measured** nothing.
///
/// One spelling, because two arms produce it — an under-TTL gap and a
/// duplicate the dedup zeroed — and the [`Gap::cold_restart_basis`] doc already
/// warns what happens when one arm is edited and the other is not.
const NO_CHARGE: (u64, f64) = (0, 0.0);

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// One transcript line, narrowed to the fields the contract names.
///
/// The contract's field list is an **allowlist** — a maximum, not a minimum.
/// The `cache_creation.ephemeral_*` sub-buckets are in that list and are
/// deliberately *not* parsed here: grading prices a cold restart off the
/// authoritative `cache_creation_input_tokens` scalar and takes context from
/// the three whole-record counts, so neither sub-bucket is reachable from any
/// emitted field. Parsing fewer fields can only reduce what reaches memory.
#[derive(Deserialize)]
struct Record {
    /// Unknown values are accepted — the platform adds record types, and one
    /// it adds next month must not fail a line.
    #[serde(default, deserialize_with = "lenient_string")]
    r#type: Option<String>,
    #[serde(default, deserialize_with = "lenient_string")]
    timestamp: Option<String>,
    #[serde(default, rename = "isSidechain")]
    is_sidechain: Option<bool>,
    #[serde(default, rename = "isMeta")]
    is_meta: Option<bool>,
    #[serde(default, deserialize_with = "lenient_string")]
    subtype: Option<String>,
    #[serde(default, rename = "compactMetadata")]
    compact_metadata: Option<CompactMetadata>,
    #[serde(default)]
    message: Option<Message>,
}

#[derive(Deserialize)]
struct CompactMetadata {
    #[serde(default, deserialize_with = "lenient_string")]
    trigger: Option<String>,
    #[serde(default, rename = "preTokens", deserialize_with = "lenient_u64")]
    pre_tokens: Option<u64>,
}

#[derive(Deserialize)]
struct Message {
    #[serde(default, deserialize_with = "lenient_string")]
    model: Option<String>,
    #[serde(default)]
    usage: Option<Usage>,
    /// Whether `message.content` was a JSON string. Shape only — see
    /// [`content_is_string`]; the value is never bound.
    #[serde(default, deserialize_with = "content_is_string")]
    content: bool,
    /// The same fact as [`Message::content`], pre-derived. A transcript
    /// projected through the contract's `grading-fixture.jq` carries this
    /// boolean instead of the prose it replaced, so a grader that reads only
    /// `content` scores every projected file at zero user prompts.
    #[serde(default, rename = "contentIsString")]
    content_is_string: Option<bool>,
}

/// Token counts, every field `Option` and read through [`lenient_u64`].
///
/// `#[serde(default)]` covers a *missing* key; `Option` adds `null`; the
/// lenient reader adds every other wrong shape. All three are needed, because
/// serde answers any of them by failing the whole `Record` — and that costs
/// far more than the field: the record's **timestamp** vanishes from the event
/// stream too, so `wallClockMs` shrinks and a gap that record bounded is
/// merged with its neighbour or lost outright. A malformed field must cost one
/// field, never one record.
#[derive(Deserialize)]
struct Usage {
    #[serde(default, deserialize_with = "lenient_u64")]
    input_tokens: Option<u64>,
    #[serde(default, deserialize_with = "lenient_u64")]
    cache_read_input_tokens: Option<u64>,
    #[serde(default, deserialize_with = "lenient_u64")]
    cache_creation_input_tokens: Option<u64>,
}

/// Read a number, or nothing — never fail the record.
///
/// `Option<u64>` alone covers a `null`, but not a *wrong type*:
/// `"input_tokens": "10"` yields `invalid type: string, expected u64`, which
/// fails the whole [`Record`] and drops the line. That costs the record's
/// **timestamp** too, so `wallClockMs` shrinks and whatever gap the record
/// bounded is merged with its neighbour or lost — a session can be made to
/// look shorter, or a cold restart made to disappear, by one malformed field.
/// Every unexpected shape is drained through [`serde::de::IgnoredAny`] and
/// answered `None`.
fn lenient_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};

    struct NumberOrNothing;

    impl<'de> Visitor<'de> for NumberOrNothing {
        type Value = Option<u64>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a token count, or any other JSON value (read as absent)")
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v))
        }
        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(u64::try_from(v).ok())
        }
        fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
            // A count arriving as `1.0` is still a count; `1.5` and NaN are not.
            Ok((v.is_finite() && v >= 0.0 && v.fract() == 0.0).then_some(v as u64))
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_any(NumberOrNothing)
        }
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(None)
        }
        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(None)
        }
    }

    deserializer.deserialize_any(NumberOrNothing)
}

/// Read a string, or nothing — never fail the record.
///
/// The sibling of [`lenient_u64`], for the same reason: a non-string `type`,
/// `subtype`, `model`, or `trigger` must cost that field, not the line and its
/// timestamp. `timestamp` itself is covered too — an unparseable one already
/// drops the record by design, and this only changes *which* rule does it.
fn lenient_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};

    struct StringOrNothing;

    impl<'de> Visitor<'de> for StringOrNothing {
        type Value = Option<String>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a string, or any other JSON value (read as absent)")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }
        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(v))
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_any(StringOrNothing)
        }
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(None)
        }
        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(None)
        }
    }

    deserializer.deserialize_any(StringOrNothing)
}

/// Answer "was this a JSON string?" without binding the value.
///
/// Every arm either returns a bool outright or drains the value through
/// [`serde::de::IgnoredAny`], so no prompt text is ever owned by this process.
/// A plain `Option<Value>` field would have been shorter and would have put the
/// whole prompt in memory.
fn content_is_string<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};

    struct ShapeOnly;

    impl<'de> Visitor<'de> for ShapeOnly {
        type Value = bool;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("any JSON value (only its shape is read)")
        }

        fn visit_str<E>(self, _: &str) -> Result<bool, E> {
            Ok(true)
        }
        fn visit_borrowed_str<E>(self, _: &'de str) -> Result<bool, E> {
            Ok(true)
        }
        fn visit_string<E>(self, _: String) -> Result<bool, E> {
            Ok(true)
        }

        fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_unit<E>(self) -> Result<bool, E> {
            Ok(false)
        }
        fn visit_none<E>(self) -> Result<bool, E> {
            Ok(false)
        }

        fn visit_some<D2>(self, d: D2) -> Result<bool, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_any(ShapeOnly)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<bool, A::Error>
        where
            A: SeqAccess<'de>,
        {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(false)
        }

        fn visit_map<A>(self, mut map: A) -> Result<bool, A::Error>
        where
            A: MapAccess<'de>,
        {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(false)
        }
    }

    deserializer.deserialize_any(ShapeOnly)
}

// ---------------------------------------------------------------------------
// Derived shapes
// ---------------------------------------------------------------------------

/// An assistant turn: `type == "assistant"`, `usage` present, model not
/// `<synthetic>`.
struct Turn {
    ts_ms: i64,
    context: u64,
    input: u64,
    cache_creation: u64,
    cache_read: u64,
    model: String,
}

/// One surviving record, reduced to what grading reads.
struct Event {
    ts_ms: i64,
    turn: Option<Turn>,
    is_user_prompt: bool,
    compaction: Option<Compaction>,
    is_model_refusal_fallback: bool,
}

struct Compaction {
    trigger: Option<String>,
    pre_tokens: u64,
}

/// One idle span longer than [`GAP_MIN_MS`].
pub struct Gap {
    /// Start of the span, in milliseconds since the Unix epoch.
    pub start_ms: i64,
    /// End of the span, in milliseconds since the Unix epoch.
    pub end_ms: i64,
    /// Span length. Always greater than [`GAP_MIN_MS`].
    pub gap_ms: i64,
    /// Context of the nearest assistant turn at or before the start; `None`
    /// when no turn has run yet.
    pub context_tokens_at_gap: Option<u64>,
    /// What resuming after this gap is charged on: `(tokens, rate spread)`.
    ///
    /// One field rather than a rounded figure and an exact one side by side.
    /// Those two must always be `Some`/`None` together and always derive from
    /// the same pair, and nothing would enforce either: an edit touching one
    /// arm and not the other yields a gap whose emitted `coldRestartUsd` is
    /// non-null while it contributes nothing to the session total — a silent
    /// discrepancy no test shape would catch.
    ///
    /// `None` is unmeasurable: no turn followed the gap, or its model is
    /// absent from the price table. `Some((0, _))` is a *measured* zero, with
    /// three causes a consumer cannot tell apart from the emitted value alone:
    /// the gap never exceeded the TTL, the cache survived it, or its rebuild
    /// was already billed to a later gap by [`charge_each_rebuild_once`]. All
    /// three mean the same thing for a total — this gap added nothing — which
    /// is why they are not separated.
    pub cold_restart_basis: Option<(u64, f64)>,
    /// Which assistant turn's rebuild this gap was charged for, if any.
    ///
    /// **Private on purpose.** It exists so [`charge_each_rebuild_once`] can
    /// spot two gaps reading the same turn, and it is useless to anyone else:
    /// after that pass no two gaps can share a `Some(index)`, the index points
    /// into a `turns` vec that is never exposed, and `Gap::to_json` does not
    /// emit it. An earlier version made it `pub` and claimed a consumer could
    /// use it to see that two gaps were not double-counted — which the dedup
    /// itself makes unobservable.
    ///
    /// `None` carries **three** distinct meanings and distinguishes none of
    /// them: a zeroed duplicate, an under-TTL gap that involves no turn, and a
    /// gap whose charge was unmeasurable. Read
    /// [`Gap::cold_restart_basis`] for that — `Some((0, _))` is a measured
    /// zero and `None` is unmeasurable.
    charged_turn: Option<usize>,
}

impl Gap {
    /// What resuming cost, rounded to six places — the emitted figure.
    pub fn cold_restart_usd(&self) -> Option<f64> {
        self.cold_restart_basis
            .map(|(tokens, rate)| usd_per_mtok(tokens, rate))
    }

    /// The same quantity unrounded, for totalling the session.
    ///
    /// Summing the *rounded* per-gap figures compounds up to half a
    /// micro-dollar of error per gap; summing the exact ones and rounding once
    /// does not. On a four-gap session that is the difference between
    /// `12.936212` and `12.936211`, and the contract's own recorded value for
    /// that session is the latter — see [`SessionGrade::cold_restart_usd_total`].
    pub fn cold_restart_usd_exact(&self) -> Option<f64> {
        self.cold_restart_basis
            .map(|(tokens, rate)| tokens as f64 * rate / TOKENS_PER_RATE_UNIT)
    }
}

/// A graded session. Every field is a pure function of the transcript.
pub struct SessionGrade {
    /// Last timestamped record minus the first.
    pub wall_clock_ms: i64,
    /// Every idle span over [`GAP_MIN_MS`], ordered by start.
    pub gaps: Vec<Gap>,
    /// What every cold restart in this session cost, together.
    ///
    /// Summed from the **unrounded** per-gap values and rounded once, not
    /// summed from the rounded ones. The contract's field table reads "sum of
    /// non-null `coldRestartUsd`, rounded to 6 places", which taken literally
    /// is the other reading — but the real session it records in section 8
    /// totals `12.936211`, which only the sum-then-round produces (the
    /// per-gap-rounded sum is `12.936212`). Its own fixture cannot tell the two
    /// apart, since a single nonzero gap rounds identically either way, which
    /// is how two independent implementations agreed and still left the
    /// ambiguity in the prose. The recorded value wins; the prose is filed for
    /// correction so the `sweep.py` backfill does not implement the other one.
    pub cold_restart_usd_total: f64,
    /// Wall clock minus all gap time.
    pub active_ms: i64,
    /// Largest context observed on any assistant turn.
    pub peak_context_tokens: u64,
    /// `under500k`, `over500k`, or `over750k`.
    pub context_tier: &'static str,
    /// Compaction boundaries bucketed by trigger.
    pub compactions: Compactions,
    /// Count of `model_refusal_fallback` system records.
    pub model_refusal_fallbacks: u64,
    /// Longest prompt-to-prompt span with gap time removed.
    pub longest_turn_ms: i64,
    /// Assistant turns per the definition above.
    pub assistant_turns: u64,
    /// User prompts per the definition above.
    pub user_prompts: u64,
    /// Turns per prompt to one decimal place; `None` with zero prompts.
    pub turns_per_prompt: Option<f64>,
    /// The boolean summary a consumer reads first.
    pub flags: Flags,
    /// The grind threshold this grading ran under.
    pub grind_turns_per_prompt: f64,
    /// Time from each prompt to the last record of its turn, summed. Kept
    /// out of [`SessionGrade::to_json`]: `log-session` writes it beside
    /// `grading`, so the grading contract's shape does not change.
    pub assistant_exec_ms: i64,
    /// Time from each turn's last record to the next prompt, each span capped
    /// at [`STEERING_CAP_MS`], summed. Also kept out of `to_json`.
    pub human_steering_ms: i64,
    /// The first main-thread assistant turn's usage: the fixed context every
    /// session pays before any work. `None` with no assistant turn. Kept out
    /// of `to_json`, like the time split (cadence-hooks#1743).
    pub startup_tokens: Option<StartupTokens>,
}

/// Turn-1 usage. `total` is the context that turn carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupTokens {
    pub input: u64,
    pub cache_create: u64,
    pub cache_read: u64,
    pub total: u64,
}

impl StartupTokens {
    pub fn to_json(self) -> Value {
        json!({
            "input": self.input,
            "cacheCreate": self.cache_create,
            "cacheRead": self.cache_read,
            "total": self.total,
        })
    }
}

/// The longest wait for the next prompt that counts as steering. A longer
/// wait is the operator away, not reading and deciding (cadence-hooks#1738).
pub const STEERING_CAP_MS: i64 = 30 * 60_000;

/// `(assistantExecMs, humanSteeringMs)` from time-sorted events: each prompt
/// opens a turn that runs to the record before the next prompt; the wait from
/// there to that next prompt is steering, capped at [`STEERING_CAP_MS`].
/// Records before the first prompt count toward neither.
fn time_split(events: &[Event]) -> (i64, i64) {
    let (mut exec, mut steer) = (0i64, 0i64);
    let mut open: Option<(i64, i64)> = None; // (prompt, last record)
    for event in events {
        if event.is_user_prompt {
            if let Some((prompt, last)) = open {
                exec += (last - prompt).max(0);
                steer += (event.ts_ms - last).clamp(0, STEERING_CAP_MS);
            }
            open = Some((event.ts_ms, event.ts_ms));
        } else if let Some((_, last)) = open.as_mut() {
            *last = event.ts_ms;
        }
    }
    if let Some((prompt, last)) = open {
        exec += (last - prompt).max(0);
    }
    (exec, steer)
}

/// Compaction boundaries bucketed by `compactMetadata.trigger`.
pub struct Compactions {
    /// `trigger == "manual"`.
    pub manual: u64,
    /// `trigger == "auto"`.
    pub auto: u64,
    /// Any other or absent trigger — the bucket a new platform trigger lands
    /// in rather than being dropped.
    pub other: u64,
    /// Largest `preTokens` across all boundaries; `0` when there are none.
    pub max_pre_tokens: u64,
}

/// Boolean summary. Each flag is independent; a session can trip several.
pub struct Flags {
    /// Wall clock over one hour.
    pub long_session: bool,
    /// Any gap at all.
    pub afk_gap: bool,
    /// Any gap longer than the cache TTL — true even when that gap's measured
    /// cost was zero.
    pub cold_restart: bool,
    /// Peak context at or above [`CONTEXT_TIER_500K`].
    pub context_500k: bool,
    /// Peak context at or above [`CONTEXT_TIER_750K`]; implies `context_500k`.
    pub context_750k: bool,
    /// At least one `auto`-triggered compaction.
    pub auto_compacted: bool,
    /// At least one model refusal fallback.
    pub model_fallback: bool,
    /// Turns per prompt above the configured threshold.
    pub grind: bool,
}

// ---------------------------------------------------------------------------
// Grading
// ---------------------------------------------------------------------------

/// Grade one transcript at the default grind threshold.
pub fn grade_transcript(transcript: &str, prices: &Prices) -> SessionGrade {
    grade_transcript_with(transcript, prices, DEFAULT_GRIND_TURNS_PER_PROMPT)
}

/// Grade one transcript, naming the grind threshold.
///
/// A line that does not parse is skipped rather than failing the grading — a
/// live transcript is being appended to while this runs, so its final line is
/// routinely half-written.
pub fn grade_transcript_with(
    transcript: &str,
    prices: &Prices,
    grind_turns_per_prompt: f64,
) -> SessionGrade {
    let events: Vec<Event> = transcript
        .lines()
        .filter_map(|line| serde_json::from_str::<Record>(line).ok())
        .filter(|r| r.is_sidechain != Some(true))
        .filter_map(to_event)
        .collect();

    grade_events(events, prices, grind_turns_per_prompt)
}

/// Turn-1 usage of a whole transcript, sidechain rows included: the earliest
/// timestamped assistant turn. For an agent's own transcript, where every row
/// is a sidechain row, so [`SessionGrade::startup_tokens`] would find none.
/// `None` with no such turn. A line that does not parse is skipped.
pub fn startup_tokens(transcript: &str) -> Option<StartupTokens> {
    transcript
        .lines()
        .filter_map(|line| serde_json::from_str::<Record>(line).ok())
        .filter_map(to_event)
        .filter_map(|e| e.turn)
        .min_by_key(|t| t.ts_ms)
        .map(|t| StartupTokens {
            input: t.input,
            cache_create: t.cache_creation,
            cache_read: t.cache_read,
            total: t.context,
        })
}

/// String field that preserves both lenient semantics (for grading: wrong type
/// degrades to `None` so the record's timestamp survives) and strict semantics
/// (for token scanning: wrong type rejects the line).
#[derive(Default)]
enum StrictString {
    #[default]
    Missing,
    Null,
    Valid(String),
    Invalid,
}

impl StrictString {
    fn as_lenient(&self) -> Option<&str> {
        match self {
            Self::Valid(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_strict_opt(&self) -> Result<Option<&str>, ()> {
        match self {
            Self::Missing | Self::Null => Ok(None),
            Self::Valid(s) => Ok(Some(s.as_str())),
            Self::Invalid => Err(()),
        }
    }
}

fn deserialize_strict_string<'de, D>(deserializer: D) -> Result<StrictString, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};

    struct StrictStringVisitor;

    impl<'de> Visitor<'de> for StrictStringVisitor {
        type Value = StrictString;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a string, null, or any other JSON value")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(StrictString::Valid(v.to_string()))
        }
        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(StrictString::Valid(v))
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(StrictString::Null)
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(StrictString::Null)
        }
        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_any(StrictStringVisitor)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(StrictString::Invalid)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(StrictString::Invalid)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(StrictString::Invalid)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(StrictString::Invalid)
        }
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(StrictString::Invalid)
        }
        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(StrictString::Invalid)
        }
    }

    deserializer.deserialize_any(StrictStringVisitor)
}

/// Unsigned integer field preserving both lenient semantics (for grading) and
/// strict `#[serde(default)] u64` semantics (for token scanning).
#[derive(Default)]
enum StrictU64 {
    #[default]
    Missing,
    Valid(u64),
    FloatInt(u64),
    NullOrInvalid,
}

impl StrictU64 {
    fn as_lenient(&self) -> Option<u64> {
        match self {
            Self::Valid(v) | Self::FloatInt(v) => Some(*v),
            _ => None,
        }
    }

    fn as_strict_default(&self) -> Result<u64, ()> {
        match self {
            Self::Missing => Ok(0),
            Self::Valid(v) => Ok(*v),
            Self::FloatInt(_) | Self::NullOrInvalid => Err(()),
        }
    }
}

fn deserialize_strict_u64<'de, D>(deserializer: D) -> Result<StrictU64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};

    struct StrictU64Visitor;

    impl<'de> Visitor<'de> for StrictU64Visitor {
        type Value = StrictU64;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an unsigned integer or any other JSON value")
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(StrictU64::Valid(v))
        }
        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(u64::try_from(v).map_or(StrictU64::NullOrInvalid, StrictU64::Valid))
        }
        fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
            if v.is_finite() && v >= 0.0 && v.fract() == 0.0 {
                Ok(StrictU64::FloatInt(v as u64))
            } else {
                Ok(StrictU64::NullOrInvalid)
            }
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok(StrictU64::NullOrInvalid)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(StrictU64::NullOrInvalid)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(StrictU64::NullOrInvalid)
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(StrictU64::NullOrInvalid)
        }
        fn visit_some<D2>(self, d: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            d.deserialize_any(StrictU64Visitor)
        }
        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(StrictU64::NullOrInvalid)
        }
        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(StrictU64::NullOrInvalid)
        }
    }

    deserializer.deserialize_any(StrictU64Visitor)
}

#[derive(Deserialize)]
struct CombinedRecord {
    #[serde(default, deserialize_with = "lenient_string")]
    r#type: Option<String>,
    #[serde(default, deserialize_with = "lenient_string")]
    timestamp: Option<String>,
    #[serde(default, rename = "isSidechain")]
    is_sidechain: Option<bool>,
    #[serde(default, rename = "isMeta")]
    is_meta: Option<bool>,
    #[serde(default, deserialize_with = "lenient_string")]
    subtype: Option<String>,
    #[serde(default, rename = "compactMetadata")]
    compact_metadata: Option<CompactMetadata>,
    #[serde(default)]
    message: Option<CombinedMessage>,
}

#[derive(Deserialize)]
struct CombinedMessage {
    #[serde(default, deserialize_with = "deserialize_strict_string")]
    id: StrictString,
    #[serde(default, deserialize_with = "deserialize_strict_string")]
    role: StrictString,
    #[serde(default, deserialize_with = "deserialize_strict_string")]
    model: StrictString,
    #[serde(default)]
    usage: Option<CombinedUsage>,
    #[serde(default, deserialize_with = "content_is_string")]
    content: bool,
    #[serde(default, rename = "contentIsString")]
    content_is_string: Option<bool>,
}

#[derive(Deserialize)]
struct CombinedUsage {
    #[serde(default, deserialize_with = "deserialize_strict_u64")]
    input_tokens: StrictU64,
    #[serde(default, deserialize_with = "deserialize_strict_u64")]
    cache_creation_input_tokens: StrictU64,
    #[serde(default, deserialize_with = "lenient_cache_creation")]
    cache_creation: Option<CacheCreation>,
    #[serde(default, deserialize_with = "deserialize_strict_u64")]
    cache_read_input_tokens: StrictU64,
    #[serde(default, deserialize_with = "deserialize_strict_u64")]
    output_tokens: StrictU64,
}

impl CombinedMessage {
    fn feed_token_scanner(&self, scanner: &mut TokenScanner<'_>) {
        let Ok(Some(id)) = self.id.as_strict_opt() else {
            return;
        };
        let Ok(Some("assistant")) = self.role.as_strict_opt() else {
            return;
        };
        let Ok(model) = self.model.as_strict_opt() else {
            return;
        };
        let Some(u) = &self.usage else {
            return;
        };
        let (Ok(input), Ok(cache_create), Ok(cache_read), Ok(output)) = (
            u.input_tokens.as_strict_default(),
            u.cache_creation_input_tokens.as_strict_default(),
            u.cache_read_input_tokens.as_strict_default(),
            u.output_tokens.as_strict_default(),
        ) else {
            return;
        };
        let create_1h = u
            .cache_creation
            .as_ref()
            .map_or(0, |c| c.ephemeral_1h_input_tokens);
        scanner.record_assistant_usage(
            id.to_string(),
            model.map(str::to_string),
            input,
            cache_create,
            create_1h,
            cache_read,
            output,
            0,
        );
    }
}

impl CombinedRecord {
    fn into_event(self) -> Option<Event> {
        let ts_ms = self
            .timestamp
            .as_deref()?
            .parse::<jiff::Timestamp>()
            .ok()?
            .as_millisecond();

        let kind = self.r#type.as_deref().unwrap_or("");
        let subtype = self.subtype.as_deref().unwrap_or("");

        let turn = (kind == "assistant")
            .then(|| {
                let msg = self.message.as_ref()?;
                let usage = msg.usage.as_ref()?;
                let model = msg.model.as_lenient()?;
                if model == SYNTHETIC_MODEL {
                    return None;
                }
                let cache_creation = usage.cache_creation_input_tokens.as_lenient().unwrap_or(0);
                let input = usage.input_tokens.as_lenient().unwrap_or(0);
                let cache_read = usage.cache_read_input_tokens.as_lenient().unwrap_or(0);
                Some(Turn {
                    ts_ms,
                    context: input
                        .saturating_add(cache_read)
                        .saturating_add(cache_creation),
                    input,
                    cache_creation,
                    cache_read,
                    model: model.to_string(),
                })
            })
            .flatten();

        let is_user_prompt = kind == "user"
            && self.is_meta != Some(true)
            && self
                .message
                .as_ref()
                .is_some_and(|m| m.content || m.content_is_string == Some(true));

        let compaction = (kind == "system" && subtype == "compact_boundary").then(|| {
            let meta = self.compact_metadata.as_ref();
            Compaction {
                trigger: meta.and_then(|m| m.trigger.clone()),
                pre_tokens: meta.and_then(|m| m.pre_tokens).unwrap_or(0),
            }
        });

        Some(Event {
            ts_ms,
            turn,
            is_user_prompt,
            compaction,
            is_model_refusal_fallback: kind == "system" && subtype == "model_refusal_fallback",
        })
    }
}

/// Stream a JSONL transcript in a single pass, computing both the token usage
/// scan ([`TranscriptScan`]) and the session grading ([`SessionGrade`]) without
/// reading the whole file into memory or deserializing each line twice.
///
/// Prompt text is never bound: `message.content` uses the shape-only
/// [`content_is_string`] visitor, preserving the privacy invariant.
pub fn scan_and_grade_reader<R: BufRead>(
    reader: R,
    prices: &Prices,
) -> std::io::Result<(TranscriptScan, SessionGrade)> {
    scan_and_grade_reader_with_line_hook(reader, prices, |_| {})
}

/// Like [`scan_and_grade_reader`], invoking `on_line` for every raw trimmed
/// transcript line during the same streaming pass. A line that is not UTF-8
/// is skipped before `on_line`, so the hook can see fewer lines than the
/// file holds; its one caller (`log_session`'s scanners) reads each line on
/// its own and keeps no line count.
pub fn scan_and_grade_reader_with_line_hook<R: BufRead>(
    mut reader: R,
    prices: &Prices,
    mut on_line: impl FnMut(&str),
) -> std::io::Result<(TranscriptScan, SessionGrade)> {
    let mut token_scanner = TokenScanner::new(None);
    let mut events = Vec::new();
    let mut buf = Vec::new();

    loop {
        buf.clear();
        if reader.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        // A line that is not valid UTF-8 is skipped, not a failed grade
        // (cameronsjo/cadence-hooks#1758).
        let Ok(text) = std::str::from_utf8(&buf) else {
            continue;
        };
        let line = text.trim_end_matches(['\r', '\n']);
        on_line(line);
        match serde_json::from_str::<CombinedRecord>(line) {
            Ok(record) => {
                if let Some(msg) = &record.message {
                    msg.feed_token_scanner(&mut token_scanner);
                }
                if record.is_sidechain != Some(true)
                    && let Some(event) = record.into_event()
                {
                    events.push(event);
                }
            }
            Err(_) => {
                // Rare fallback: a line with a non-bool `isSidechain` or other
                // grading-only schema error fails `CombinedRecord`, while
                // `scan_tokens` ignores those top-level fields.
                token_scanner.feed_line(line);
            }
        }
    }

    let scan = transcript::from_scan_result(token_scanner.finish());
    let grade = grade_events(events, prices, DEFAULT_GRIND_TURNS_PER_PROMPT);
    Ok((scan, grade))
}

fn grade_events(
    mut events: Vec<Event>,
    prices: &Prices,
    grind_turns_per_prompt: f64,
) -> SessionGrade {
    // Files are not stored in timestamp order.
    events.sort_by_key(|e| e.ts_ms);

    let turns: Vec<&Turn> = events.iter().filter_map(|e| e.turn.as_ref()).collect();
    let prompt_times: Vec<i64> = events
        .iter()
        .filter(|e| e.is_user_prompt)
        .map(|e| e.ts_ms)
        .collect();

    let (first_ms, last_ms) = match (events.first(), events.last()) {
        (Some(f), Some(l)) => (f.ts_ms, l.ts_ms),
        _ => (0, 0),
    };
    let wall_clock_ms = last_ms - first_ms;

    let gaps = find_gaps(&events, &turns, prices);
    let gap_total_ms: i64 = gaps.iter().map(|g| g.gap_ms).sum();
    // `+ 0.0` is load-bearing, not noise: Rust's `impl Sum for f64` seeds the
    // fold at NEGATIVE zero, so an empty or fully-filtered sum yields `-0.0`,
    // `round_to` preserves the sign, and serde_json writes the literal text
    // `-0.0`. Most sessions have no gap at all, so without this the majority
    // of rows would carry a negative dollar total — and `Value` equality uses
    // IEEE `==`, under which `-0.0 == 0.0`, so no JSON-comparing test sees it.
    let cold_restart_usd_total = round_to(
        gaps.iter()
            .filter_map(Gap::cold_restart_usd_exact)
            .sum::<f64>()
            + 0.0,
        USD_PLACES,
    );

    let peak_context_tokens = turns.iter().map(|t| t.context).max().unwrap_or(0);
    // Events are time-sorted, so the first turn is turn 1. Repeated content
    // blocks of one message carry the same usage, so no dedup is needed here.
    let startup_tokens = turns.first().map(|t| StartupTokens {
        input: t.input,
        cache_create: t.cache_creation,
        cache_read: t.cache_read,
        total: t.context,
    });
    let compactions = tally_compactions(&events);
    let model_refusal_fallbacks = events
        .iter()
        .filter(|e| e.is_model_refusal_fallback)
        .count() as u64;

    let assistant_turns = turns.len() as u64;
    let user_prompts = prompt_times.len() as u64;
    let turns_per_prompt = (user_prompts > 0).then(|| {
        round_to(
            assistant_turns as f64 / user_prompts as f64,
            TURNS_PER_PROMPT_PLACES,
        )
    });

    let (assistant_exec_ms, human_steering_ms) = time_split(&events);
    let gap_spans: Vec<(i64, i64)> = gaps.iter().map(|g| (g.start_ms, g.end_ms)).collect();
    let longest_turn_ms = longest_turn_ms(&prompt_times, last_ms, &gap_spans);

    let context_tier = if peak_context_tokens >= CONTEXT_TIER_750K {
        "over750k"
    } else if peak_context_tokens >= CONTEXT_TIER_500K {
        "over500k"
    } else {
        "under500k"
    };

    let flags = Flags {
        long_session: wall_clock_ms > LONG_SESSION_MS,
        afk_gap: !gaps.is_empty(),
        cold_restart: gaps.iter().any(|g| g.gap_ms > CACHE_TTL_MS),
        context_500k: peak_context_tokens >= CONTEXT_TIER_500K,
        context_750k: peak_context_tokens >= CONTEXT_TIER_750K,
        auto_compacted: compactions.auto > 0,
        model_fallback: model_refusal_fallbacks > 0,
        // Compared against the emitted, rounded value, so the flag and the
        // number a reader sees beside it can never disagree.
        grind: turns_per_prompt.is_some_and(|t| t > grind_turns_per_prompt),
    };

    SessionGrade {
        wall_clock_ms,
        active_ms: wall_clock_ms - gap_total_ms,
        gaps,
        cold_restart_usd_total,
        peak_context_tokens,
        context_tier,
        compactions,
        model_refusal_fallbacks,
        longest_turn_ms,
        assistant_turns,
        user_prompts,
        turns_per_prompt,
        flags,
        grind_turns_per_prompt,
        assistant_exec_ms,
        human_steering_ms,
        startup_tokens,
    }
}

/// Reduce a parsed record to an [`Event`], or drop it.
///
/// A record with no parseable `timestamp` is dropped — roughly a quarter of a
/// real transcript is bookkeeping (`last-prompt`, `mode`, `ai-title`,
/// `file-history-*`, `queue-operation`) that carries none.
fn to_event(r: Record) -> Option<Event> {
    let ts_ms = r
        .timestamp
        .as_deref()?
        .parse::<jiff::Timestamp>()
        .ok()?
        .as_millisecond();

    let kind = r.r#type.as_deref().unwrap_or("");
    let subtype = r.subtype.as_deref().unwrap_or("");

    let turn = (kind == "assistant")
        .then(|| {
            let msg = r.message.as_ref()?;
            let usage = msg.usage.as_ref()?;
            let model = msg.model.as_deref()?;
            if model == SYNTHETIC_MODEL {
                return None;
            }
            let cache_creation = usage.cache_creation_input_tokens.unwrap_or(0);
            let input = usage.input_tokens.unwrap_or(0);
            let cache_read = usage.cache_read_input_tokens.unwrap_or(0);
            Some(Turn {
                ts_ms,
                // Saturating: these three come straight from an untrusted
                // file, and a plain `+` panics in debug and wraps in release.
                // The release arm is the worse one — a wrapped sum reports a
                // confident wrong `contextTier` rather than crashing.
                context: input
                    .saturating_add(cache_read)
                    .saturating_add(cache_creation),
                input,
                cache_creation,
                cache_read,
                model: model.to_string(),
            })
        })
        .flatten();

    let is_user_prompt = kind == "user"
        && r.is_meta != Some(true)
        && r.message
            .as_ref()
            .is_some_and(|m| m.content || m.content_is_string == Some(true));

    let compaction = (kind == "system" && subtype == "compact_boundary").then(|| {
        let meta = r.compact_metadata.as_ref();
        Compaction {
            trigger: meta.and_then(|m| m.trigger.clone()),
            pre_tokens: meta.and_then(|m| m.pre_tokens).unwrap_or(0),
        }
    });

    Some(Event {
        ts_ms,
        turn,
        is_user_prompt,
        compaction,
        is_model_refusal_fallback: kind == "system" && subtype == "model_refusal_fallback",
    })
}

/// Every span over [`GAP_MIN_MS`] between consecutive records of **any** type.
///
/// Any-to-any is load-bearing. An earlier draft required the record before the
/// gap to be an assistant turn and missed 25 of 28 real gaps, because a
/// hook-summary record almost always follows a turn.
fn find_gaps(events: &[Event], turns: &[&Turn], prices: &Prices) -> Vec<Gap> {
    let mut gaps: Vec<Gap> = events
        .windows(2)
        .filter_map(|w| {
            let gap_ms = w[1].ts_ms - w[0].ts_ms;
            if gap_ms <= GAP_MIN_MS {
                return None;
            }
            let start_ms = w[0].ts_ms;
            let end_ms = w[1].ts_ms;
            let charge = cold_restart_charge(gap_ms, end_ms, turns, prices);
            Some(Gap {
                start_ms,
                end_ms,
                gap_ms,
                // `turns` derives from the sorted `events`, so it is sorted
                // too — binary search rather than a scan per gap, which is
                // quadratic on exactly the long AFK-heavy sessions grading
                // exists to measure.
                context_tokens_at_gap: turns
                    .partition_point(|t| t.ts_ms <= start_ms)
                    .checked_sub(1)
                    .map(|i| turns[i].context),
                cold_restart_basis: charge.map(|c| (c.tokens, c.rate)),
                charged_turn: charge.and_then(|c| c.turn),
            })
        })
        .collect();

    charge_each_rebuild_once(&mut gaps);
    gaps
}

/// A rebuild is billed once, to the gap nearest the turn that paid for it.
///
/// Several consecutive gaps resolve to the same turn whenever nothing `turns`
/// can see separates them. Usually that is bookkeeping — an `away_summary`, a
/// `mode` record, a hook summary — but `turns` is a filtered view, so a
/// sidechain (subagent) record, a `<synthetic>` model, or an assistant record
/// with no `usage` sits in that same blind spot. Each such gap then reads the
/// one visible turn's `cache_creation_input_tokens` and reports it as its own
/// cost, so a single rebuild is billed two or three times.
///
/// The bookkeeping case is the honest one: nothing ran, so nothing was billed.
/// A **sidechain** turn between two gaps genuinely did pay for a rebuild, and
/// this pass zeroes the earlier gap anyway — a pre-existing under-report driven
/// by turn *visibility*, not by this pass, and one this pass shrinks rather
/// than creates (the previous code charged that gap the wrong turn's tokens).
///
/// **Measured, not hypothetical:** one session in a 399-transcript scan does
/// exactly this — two gaps (74 min and 19 hours) separated only by bookkeeping,
/// both resolving to one turn whose `cache_read_input_tokens` is `0` and whose
/// `cache_creation_input_tokens` is 125,406. One cold rebuild, billed once by
/// Anthropic, reported twice by the grader.
///
/// The earlier gaps keep a **measured zero** rather than becoming unmeasurable:
/// no rebuild *this grader prices* was billed during them, and `0` says that
/// precisely while `null` would claim the question was unanswerable.
///
/// Read "no rebuild this grader prices" strictly. `turns` is a filtered view —
/// sidechain records and `<synthetic>` models are both dropped upstream — so a
/// subagent can run between two gaps, rebuild its own cache, and still leave
/// both gaps resolving to the same retained turn. That cost is out of this
/// metric's scope by the contract's own record rule, not absent from the
/// world; the zero is scoped to what is graded, and is not a claim that the
/// machine was idle.
///
/// Ruled by the operator 2026-09-06 (cadence-ecosystem#545). The one-hour gate
/// is unchanged and keeps deciding *whether* a gap is a restart at all — the
/// corpus backs it: all 44 gaps over an hour rebuilt at least 85% of their
/// context, while the only genuinely warm resumes were under an hour.
fn charge_each_rebuild_once(gaps: &mut [Gap]) {
    // Walk backwards so the FIRST gap seen for a turn is the last in time —
    // the one nearest the turn that actually paid.
    //
    // One variable, not a set of every turn seen: gap ends are strictly
    // ascending (they come from `windows(2)` over a sorted event list), and
    // the charged index is `partition_point(|t| t.ts_ms < end_ms)`, which is
    // monotonically non-decreasing in `end_ms`. So gaps sharing an index are
    // always a CONTIGUOUS RUN, and comparing against the immediately previous
    // charged index is sufficient. That makes the pass linear; a `contains`
    // over a growing vec measured ~6s on a crafted 400k-gap transcript, inside
    // a hook that must not block.
    //
    // A gap with no charged turn (under the TTL, or unmeasurable) is skipped
    // without clearing the previous index — deliberately. Such a gap can sit
    // between two that share a turn, and clearing would let the earlier one
    // keep a duplicate charge.
    let mut last_charged: Option<usize> = None;
    for gap in gaps.iter_mut().rev() {
        let Some(turn) = gap.charged_turn else {
            continue;
        };
        if last_charged == Some(turn) {
            gap.cold_restart_basis = Some(NO_CHARGE);
            gap.charged_turn = None;
        } else {
            last_charged = Some(turn);
        }
    }
}

/// What resuming after this gap is charged on: `(tokens, rate spread)`.
///
/// Returns the *basis* rather than a dollar figure because the two consumers
/// need different arithmetic over it — the emitted per-gap value rounds, the
/// session total does not (see [`SessionGrade::cold_restart_usd_total`]) — and
/// rounding first and un-rounding later is not possible.
///
/// `Some` and `None` are different answers and neither substitutes for the
/// other: a gap under the TTL cost a measured nothing, and a gap over the TTL
/// whose next turn reports zero cache creation *also* cost a measured nothing —
/// the cache survived. `None` means the question could not be answered at all:
/// no turn followed, or its model is not in the table.
///
/// `turn` names which turn was charged, so [`charge_each_rebuild_once`] can
/// tell two gaps reading the *same* rebuild from two gaps reading different
/// ones. It is `None` for the under-TTL case, where no turn is involved at all.
#[derive(Clone, Copy)]
struct ColdRestartCharge {
    turn: Option<usize>,
    tokens: u64,
    rate: f64,
}

fn cold_restart_charge(
    gap_ms: i64,
    end_ms: i64,
    turns: &[&Turn],
    prices: &Prices,
) -> Option<ColdRestartCharge> {
    if gap_ms <= CACHE_TTL_MS {
        return Some(ColdRestartCharge {
            turn: None,
            tokens: NO_CHARGE.0,
            rate: NO_CHARGE.1,
        });
    }
    // Sorted, as above — the first turn at or after the gap's end.
    let index = turns.partition_point(|t| t.ts_ms < end_ms);
    let next = turns.get(index)?;
    let price = prices.get(&next.model)?;
    Some(ColdRestartCharge {
        turn: Some(index),
        tokens: next.cache_creation,
        rate: price.cache_write_1h() - price.cache_read_per_mtok,
    })
}

/// `tokens x rate / 1e6`, rounded half-away-from-zero to six places.
///
/// The rounding happens on the numerator, before the division — `round(t * r)`
/// rather than `round(t * r / 1e6 * 1e6)`. Both are algebraically the six-place
/// rounding of the same quantity; the second additionally round-trips through a
/// division it then undoes, and that round-trip is not lossless.
///
/// **Measured, because the obvious story is wrong.** The contract's exact-half
/// case — `106,798 x 19.75`, exactly `2,109,260.5` — does *not* separate the two
/// forms: `2_109_260.5 / 1e6 * 1e6` returns exactly `2109260.5`, so both feed
/// [`f64::round`] the identical value and both yield `2.109261`. Mutating this
/// function to the divide-first form leaves the whole fixture green. What does
/// separate them is smaller inputs, where the quotient has no exact `f64`: at
/// this same rate, 102 tokens gives `0.002015` here and `0.002014` after the
/// round-trip. `a_rounding_round_trip_would_change_the_answer` pins that pair,
/// so the choice is guarded by a case that can actually fail.
fn usd_per_mtok(tokens: u64, rate_per_mtok: f64) -> f64 {
    (tokens as f64 * rate_per_mtok).round() / 1_000_000.0
}

/// Round half-away-from-zero to `places` decimals — Rust's native
/// [`f64::round`] behavior, and the contract's, but not Python's builtin.
fn round_to(value: f64, places: u32) -> f64 {
    let scale = 10_f64.powi(places as i32);
    (value * scale).round() / scale
}

fn tally_compactions(events: &[Event]) -> Compactions {
    let mut out = Compactions {
        manual: 0,
        auto: 0,
        other: 0,
        max_pre_tokens: 0,
    };
    for c in events.iter().filter_map(|e| e.compaction.as_ref()) {
        match c.trigger.as_deref() {
            Some("manual") => out.manual += 1,
            Some("auto") => out.auto += 1,
            _ => out.other += 1,
        }
        out.max_pre_tokens = out.max_pre_tokens.max(c.pre_tokens);
    }
    out
}

/// Longest prompt-to-prompt span, with any gap time inside it removed.
///
/// The final span closes at the last timestamped record, so a session with one
/// prompt still has one span. Subtracting gaps is what makes this "how long did
/// one instruction actually run" rather than "how long until the user came
/// back".
fn longest_turn_ms(prompt_times: &[i64], last_ms: i64, gaps: &[(i64, i64)]) -> i64 {
    prompt_times
        .iter()
        .enumerate()
        .map(|(i, &start)| {
            let end = prompt_times.get(i + 1).copied().unwrap_or(last_ms);
            let idle: i64 = gaps
                .iter()
                .map(|&(gs, ge)| (ge.min(end) - gs.max(start)).max(0))
                .sum();
            (end - start - idle).max(0)
        })
        .max()
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Emission
// ---------------------------------------------------------------------------

/// ISO-8601 UTC with **exactly** three fractional digits, always — including
/// when the milliseconds are zero.
///
/// Pinned because two implementations otherwise produce equal instants and
/// unequal strings: Python's `isoformat` emits six digits, or none at all when
/// the microseconds are zero.
fn iso_millis(ms: i64) -> String {
    // The fallback is unreachable from a graded transcript: every `ms` here
    // came from a `jiff::Timestamp` this module already parsed, so it is in
    // range by construction. It exists because the alternative is a panic in
    // a fire-and-forget SessionEnd logger, and because a 1970 timestamp
    // beside 2026 ones is a *visible* wrong answer rather than a silent one.
    jiff::Timestamp::from_millisecond(ms)
        .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
        .strftime("%Y-%m-%dT%H:%M:%S.%3fZ")
        .to_string()
}

impl SessionGrade {
    /// The grading as camelCase JSON — the shape the contract's expected file
    /// is compared against, and the shape `log-session` nests under `grading`.
    pub fn to_json(&self) -> Value {
        json!({
            "wallClockMs": self.wall_clock_ms,
            "gaps": self.gaps.iter().map(Gap::to_json).collect::<Vec<_>>(),
            "coldRestartUsdTotal": self.cold_restart_usd_total,
            "activeMs": self.active_ms,
            "peakContextTokens": self.peak_context_tokens,
            "contextTier": self.context_tier,
            "compactions": {
                "manual": self.compactions.manual,
                "auto": self.compactions.auto,
                "other": self.compactions.other,
                "maxPreTokens": self.compactions.max_pre_tokens,
            },
            "modelRefusalFallbacks": self.model_refusal_fallbacks,
            "longestTurnMs": self.longest_turn_ms,
            "assistantTurns": self.assistant_turns,
            "userPrompts": self.user_prompts,
            "turnsPerPrompt": self.turns_per_prompt,
            "flags": {
                "longSession": self.flags.long_session,
                "afkGap": self.flags.afk_gap,
                "coldRestart": self.flags.cold_restart,
                "context500k": self.flags.context_500k,
                "context750k": self.flags.context_750k,
                "autoCompacted": self.flags.auto_compacted,
                "modelFallback": self.flags.model_fallback,
                "grind": self.flags.grind,
            },
            "config": {
                "grindTurnsPerPrompt": self.grind_turns_per_prompt,
            },
        })
    }
}

impl Gap {
    fn to_json(&self) -> Value {
        json!({
            "startTs": iso_millis(self.start_ms),
            "endTs": iso_millis(self.end_ms),
            "gapMs": self.gap_ms,
            "contextTokensAtGap": self.context_tokens_at_gap,
            "coldRestartUsd": self.cold_restart_usd(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixture, byte-identical to the copy reviewed in the contract.
    const FIXTURE: &str = include_str!("../testdata/grading/contract-cases.jsonl");
    /// Its expected grading, likewise.
    const EXPECTED: &str = include_str!("../testdata/grading/contract-cases.expected.json");

    /// The rate table from the contract's section 6 — **not** the embedded
    /// `prices.json`.
    ///
    /// This distinction is load-bearing and easy to get wrong. The fixture's
    /// fourth gap restarts on `claude-haiku-4-5` and expects `null`, meaning
    /// *unpriced*; the shipped table prices that model, so grading the fixture
    /// against the embedded rates yields `0.018998` and fails on a line that
    /// looks like a rounding bug. The contract fixes a three-model table and
    /// the expected file was computed against it.
    fn contract_prices() -> Prices {
        serde_json::from_str(
            r#"{"models":{
                "claude-opus-5":   {"inputPerMTok":5.0, "outputPerMTok":25.0,"cacheWritePerMTok":6.25,"cacheWrite1hPerMTok":10.0,"cacheReadPerMTok":0.5},
                "claude-fable-5-1":{"inputPerMTok":10.0,"outputPerMTok":50.0,"cacheWritePerMTok":12.5,"cacheWrite1hPerMTok":20.0,"cacheReadPerMTok":0.25},
                "claude-sonnet-5": {"inputPerMTok":2.0, "outputPerMTok":10.0,"cacheWritePerMTok":2.5, "cacheWrite1hPerMTok":4.0, "cacheReadPerMTok":0.2}
            }}"#,
        )
        .expect("contract rate table must parse")
    }

    /// Structural equality where numbers compare by **value**, not by serde's
    /// internal representation.
    ///
    /// `serde_json::Value::eq` calls `Number(30)` and `Number(30.0)` unequal —
    /// one is an integer, one a float — and the contract's section 10 names
    /// exactly that pair (`0` vs `0.0`, `23` vs `23.0`) as a formatting
    /// difference to be resolved by comparing parsed values. A plain
    /// `assert_eq!` over `Value` is therefore too strict to express the
    /// contract, and it fails on a grading that is correct.
    fn json_eq_by_value(a: &Value, b: &Value) -> bool {
        match (a, b) {
            (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
                (Some(x), Some(y)) => x == y,
                _ => x == y,
            },
            (Value::Array(x), Value::Array(y)) => {
                x.len() == y.len() && x.iter().zip(y).all(|(a, b)| json_eq_by_value(a, b))
            }
            (Value::Object(x), Value::Object(y)) => {
                x.len() == y.len()
                    && x.iter()
                        .all(|(k, v)| y.get(k).is_some_and(|w| json_eq_by_value(v, w)))
            }
            _ => a == b,
        }
    }

    /// The acceptance test: the whole grading, compared as parsed JSON.
    #[test]
    fn fixture_grades_exactly_as_the_contract_records() {
        let got = grade_transcript_with(FIXTURE, &contract_prices(), 30.0).to_json();
        let want: Value = serde_json::from_str(EXPECTED).expect("expected file must parse");
        assert!(
            json_eq_by_value(&got, &want),
            "grading diverges from the contract's expected file\n  got:  {got}\n  want: {want}"
        );
    }

    #[test]
    fn single_pass_scan_and_grade_matches_two_pass_on_fixture_and_edge_cases() {
        let prices = contract_prices();
        let (stream_scan, stream_grade) =
            scan_and_grade_reader(std::io::Cursor::new(FIXTURE.as_bytes()), &prices).unwrap();
        assert_eq!(
            stream_scan,
            crate::transcript::scan_transcript(FIXTURE, None)
        );
        let want_grade = grade_transcript(FIXTURE, &prices).to_json();
        assert!(
            json_eq_by_value(&stream_grade.to_json(), &want_grade),
            "single-pass grading diverged on fixture"
        );

        // Edge cases: lenient string/u64 fields, non-bool isSidechain fallback,
        // 1h cache creation sub-bucket, and prompt privacy.
        let edge = [
            r#"{"type":"user","timestamp":"2026-01-01T00:00:00Z","message":{"role":"user","content":"secret-prompt-text"}}"#,
            r#"{"type":"assistant","timestamp":"2026-01-01T00:01:00Z","message":{"id":"m1","role":"assistant","model":"claude-opus-5","usage":{"input_tokens":100,"cache_creation_input_tokens":50,"cache_creation":{"ephemeral_1h_input_tokens":20},"cache_read_input_tokens":30,"output_tokens":10}}}"#,
            r#"{"type":"assistant","timestamp":"2026-01-01T00:02:00Z","message":{"id":"m2","role":"assistant","model":"claude-opus-5","usage":{"input_tokens":"bad","output_tokens":5}}}"#,
            r#"{"type":"assistant","isSidechain":"not-a-bool","timestamp":"2026-01-01T00:03:00Z","message":{"id":"m3","role":"assistant","model":"claude-sonnet-5","usage":{"input_tokens":40,"output_tokens":4}}}"#,
        ]
        .join("\n");
        let (edge_scan, edge_grade) =
            scan_and_grade_reader(std::io::Cursor::new(edge.as_bytes()), &prices).unwrap();
        assert_eq!(edge_scan, crate::transcript::scan_transcript(&edge, None));
        assert!(
            json_eq_by_value(
                &edge_grade.to_json(),
                &grade_transcript(&edge, &prices).to_json()
            ),
            "single-pass grading diverged on edge cases"
        );
        assert!(!format!("{edge_scan:?}").contains("secret-prompt-text"));
    }

    /// A line that is not valid UTF-8 is skipped; the grade still comes back
    /// with the lines around it counted (#1758).
    #[test]
    fn the_session_path_skips_a_line_that_is_not_utf8() {
        let line = |id: &str| {
            format!(
                r#"{{"type":"assistant","timestamp":"2026-01-01T00:01:00Z","message":{{"id":"{id}","role":"assistant","model":"claude-opus-5","usage":{{"input_tokens":100,"output_tokens":1}}}}}}"#
            )
        };
        let mut bytes = line("m1").into_bytes();
        bytes.extend_from_slice(b"\n{\"x\":\"\xff\"}\n");
        bytes.extend_from_slice(line("m2").as_bytes());
        let (scan, _) =
            scan_and_grade_reader(std::io::Cursor::new(&bytes), &contract_prices()).unwrap();
        let crate::transcript::TranscriptScan::Usage(usage) = scan else {
            panic!("expected usage, got {scan:?}");
        };
        assert_eq!(usage.scan.tokens.input, 200);
    }

    /// The session path feeds the scanner through `feed_token_scanner`, not
    /// `feed_line`; a message written as several lines still counts once there.
    #[test]
    fn the_session_path_counts_a_repeated_message_once() {
        let line = |out: u64| {
            format!(
                r#"{{"type":"assistant","timestamp":"2026-01-01T00:01:00Z","message":{{"id":"m1","role":"assistant","model":"claude-opus-5","usage":{{"input_tokens":100,"output_tokens":{out}}}}}}}"#
            )
        };
        let transcript = [line(1), line(1), line(9)].join("\n");
        let (scan, _) = scan_and_grade_reader(
            std::io::Cursor::new(transcript.as_bytes()),
            &contract_prices(),
        )
        .unwrap();
        let crate::transcript::TranscriptScan::Usage(usage) = scan else {
            panic!("expected usage, got {scan:?}");
        };
        assert_eq!(usage.scan.tokens.input, 100);
        assert_eq!(usage.scan.tokens.output, 9);
        assert_eq!(usage.total_tokens, 109);
    }

    /// The comparison above must be able to fail — a helper that returns true
    /// for everything would make the acceptance test unfalsifiable, and it is
    /// the only thing standing between a wrong grading and a green suite.
    #[test]
    fn the_value_comparison_can_go_red() {
        let base: Value = serde_json::from_str(EXPECTED).expect("expected file must parse");

        assert!(json_eq_by_value(&base, &base), "identical must match");
        assert!(
            json_eq_by_value(&json!({"n": 30}), &json!({"n": 30.0})),
            "int and float of the same value must match"
        );
        assert!(
            !json_eq_by_value(&json!({"n": 30}), &json!({"n": 31})),
            "different numbers must not match"
        );
        assert!(
            !json_eq_by_value(&json!({"n": 0}), &json!({"n": null})),
            "a measured zero must never equal an unmeasurable null"
        );
        assert!(
            !json_eq_by_value(&json!({"a": 1}), &json!({"a": 1, "b": 2})),
            "an extra key must not match"
        );
        assert!(
            !json_eq_by_value(&json!([1, 2]), &json!([2, 1])),
            "array order matters"
        );

        let mut mutated = base.clone();
        mutated["gaps"][1]["coldRestartUsd"] = json!(2.10926);
        assert!(
            !json_eq_by_value(&base, &mutated),
            "the banker's-rounding value must not compare equal to the contract's"
        );
    }

    /// The copied fixture must be the file that was reviewed, byte for byte.
    ///
    /// Byte-identity is all this proves. It is not a leak check — that is
    /// `assert-fixture-keys.sh`, which the contract requires in CI against
    /// this copy.
    #[test]
    fn embedded_fixture_matches_the_reviewed_bytes() {
        assert_eq!(FIXTURE.len(), 3671, "fixture byte length");
        assert_eq!(FIXTURE.lines().count(), 27, "fixture record count");
    }

    /// A live transcript is appended to while this runs, so its last line is
    /// routinely half-written. That must cost one record, never the grading.
    #[test]
    fn a_truncated_final_line_is_skipped_not_an_error() {
        let whole = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:10:00Z"}"#,
        );
        let truncated = format!("{whole}\n{{\"type\":\"assist");

        let grade = grade_transcript(&truncated, &contract_prices());
        assert_eq!(grade.wall_clock_ms, 600_000, "the two intact records grade");
    }

    /// Roughly a quarter of a real transcript carries no timestamp.
    #[test]
    fn records_without_a_parseable_timestamp_are_dropped() {
        let t = concat!(
            r#"{"type":"last-prompt"}"#,
            "\n",
            r#"{"type":"mode","timestamp":"not-a-timestamp"}"#,
            "\n",
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
        );
        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.wall_clock_ms, 0, "only one record survives");
        assert!(grade.gaps.is_empty());
    }

    /// The platform adds record types; one it adds next month must not fail a
    /// line, and must still contribute its timestamp.
    #[test]
    fn an_unknown_record_type_still_grades() {
        let t = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"some-type-invented-later","timestamp":"2020-01-01T02:00:00Z","novelField":{"a":1}}"#,
        );
        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.wall_clock_ms, 7_200_000);
        assert_eq!(grade.gaps.len(), 1, "an unknown type still bounds a gap");
    }

    /// `Some(0.0)` and `None` are different answers. A gap that never exceeded
    /// the TTL cost a measured nothing.
    #[test]
    fn a_gap_over_the_minimum_but_under_the_ttl_costs_a_measured_zero() {
        let t = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T00:46:00Z","message":{"model":"claude-opus-5","usage":{"input_tokens":1,"cache_read_input_tokens":2,"cache_creation_input_tokens":900000}}}"#,
        );
        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.gaps.len(), 1);
        assert_eq!(grade.gaps[0].gap_ms, 2_760_000, "46 minutes");
        assert_eq!(
            grade.gaps[0].cold_restart_usd(),
            Some(0.0),
            "under the TTL is a measured zero, never null, however large the write"
        );
        assert!(!grade.flags.cold_restart);
    }

    /// A span of exactly `GAP_MIN_MS` is not a gap; one millisecond more is.
    #[test]
    fn the_gap_minimum_is_strict() {
        let exact = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00.000Z"}"#,
            "\n",
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:45:00.000Z"}"#,
        );
        let over = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00.000Z"}"#,
            "\n",
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:45:00.001Z"}"#,
        );
        assert!(grade_transcript(exact, &contract_prices()).gaps.is_empty());
        assert_eq!(grade_transcript(over, &contract_prices()).gaps.len(), 1);
    }

    /// An unpriced restart model is unmeasurable, not free.
    #[test]
    fn an_unpriced_restart_model_yields_null_not_zero() {
        let t = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T02:00:00Z","message":{"model":"a-model-nobody-priced","usage":{"input_tokens":1,"cache_read_input_tokens":1,"cache_creation_input_tokens":500000}}}"#,
        );
        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.gaps.len(), 1);
        assert_eq!(grade.gaps[0].cold_restart_usd(), None);
        assert_eq!(
            grade.cold_restart_usd_total, 0.0,
            "an unmeasurable gap contributes nothing to the total"
        );
        assert!(grade.flags.cold_restart, "the gap happened regardless");
    }

    /// Each prompt's turn runs to its last record; the wait to the next prompt
    /// is steering, capped at 30 minutes. Tool results, meta rows and records
    /// before the first prompt are not prompts and open no turn.
    #[test]
    fn session_time_splits_into_exec_and_steering() {
        let t = [
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            r#"{"type":"user","timestamp":"2020-01-01T00:01:00Z","message":{"content":"first"}}"#,
            r#"{"type":"user","timestamp":"2020-01-01T00:02:00Z","message":{"content":[{"type":"tool_result","tool_use_id":"t1"}]}}"#,
            r#"{"type":"user","timestamp":"2020-01-01T00:03:00Z","isMeta":true,"message":{"content":"meta"}}"#,
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:04:00Z"}"#,
            r#"{"type":"user","timestamp":"2020-01-01T00:09:00Z","message":{"content":"second"}}"#,
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:11:00Z"}"#,
            r#"{"type":"user","timestamp":"2020-01-01T02:00:00Z","message":{"content":"third"}}"#,
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T02:00:30Z"}"#,
        ]
        .join("\n");
        let prices = contract_prices();
        let grade = grade_transcript(&t, &prices);
        // Turns: 1->4 (3m), 9->11 (2m), 120->120.5 (30s).
        assert_eq!(grade.assistant_exec_ms, (3 * 60 + 2 * 60 + 30) * 1000);
        // Waits: 4->9 (5m), then 11->120 capped at 30m.
        assert_eq!(grade.human_steering_ms, (5 + 30) * 60_000);
        let (_, streamed) = scan_and_grade_reader(t.as_bytes(), &prices).unwrap();
        assert_eq!(streamed.assistant_exec_ms, grade.assistant_exec_ms);
        assert_eq!(streamed.human_steering_ms, grade.human_steering_ms);
        assert!(
            grade.to_json().get("assistantExecMs").is_none(),
            "the grading contract's shape stays as it was"
        );
    }

    /// Turn 1's usage is the startup tax: cache-create heavy on a cold start,
    /// cache-read heavy on a warm prefix. A sidechain turn earlier in the
    /// file and a later turn do not change it; no turn means none.
    #[test]
    fn startup_tokens_are_the_first_main_thread_turn() {
        let turn = |ts: &str, side: bool, input: u64, create: u64, read: u64| {
            json!({"type": "assistant", "timestamp": ts, "isSidechain": side,
                "message": {"model": "claude-opus-4-1", "usage": {"input_tokens": input,
                "cache_creation_input_tokens": create, "cache_read_input_tokens": read}}})
            .to_string()
        };
        let prices = contract_prices();
        let cold = [
            turn("2020-01-01T00:00:01Z", true, 9, 9, 9),
            turn("2020-01-01T00:00:02Z", false, 3, 40_000, 0),
            turn("2020-01-01T00:00:03Z", false, 5, 100, 40_000),
        ]
        .join("\n");
        let want = StartupTokens {
            input: 3,
            cache_create: 40_000,
            cache_read: 0,
            total: 40_003,
        };
        assert_eq!(grade_transcript(&cold, &prices).startup_tokens, Some(want));
        let (_, streamed) = scan_and_grade_reader(cold.as_bytes(), &prices).unwrap();
        assert_eq!(streamed.startup_tokens, Some(want));

        let warm = turn("2020-01-01T00:00:02Z", false, 2, 500, 38_000);
        let got = grade_transcript(&warm, &prices).startup_tokens.unwrap();
        assert_eq!((got.cache_read, got.total), (38_000, 38_502));
        assert_eq!(
            got.to_json(),
            json!({"input": 2, "cacheCreate": 500, "cacheRead": 38_000, "total": 38_502})
        );

        let none =
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#;
        assert_eq!(grade_transcript(none, &prices).startup_tokens, None);
    }

    /// An agent transcript is all sidechain rows; its turn 1 still counts.
    #[test]
    fn an_agent_transcripts_startup_tokens_include_sidechain_rows() {
        let t = [
            r#"{"type":"assistant","timestamp":"2020-01-01T00:00:05Z","isSidechain":true,"message":{"model":"claude-opus-4-1","usage":{"input_tokens":4,"cache_creation_input_tokens":10,"cache_read_input_tokens":0}}}"#,
            r#"{"type":"assistant","timestamp":"2020-01-01T00:00:02Z","isSidechain":true,"message":{"model":"claude-opus-4-1","usage":{"input_tokens":2,"cache_creation_input_tokens":300,"cache_read_input_tokens":9000}}}"#,
            "not json",
        ]
        .join("\n");
        let got = startup_tokens(&t).expect("a turn");
        assert_eq!(
            (got.input, got.cache_create, got.cache_read, got.total),
            (2, 300, 9000, 9302)
        );
        assert_eq!(startup_tokens("{}"), None);
    }

    /// A session with one prompt still has one span, closing at the last
    /// timestamped record.
    #[test]
    fn a_single_prompt_session_has_one_span() {
        let t = concat!(
            r#"{"type":"user","timestamp":"2020-01-01T00:00:00Z","message":{"content":"do the thing"}}"#,
            "\n",
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:10:00Z"}"#,
        );
        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.user_prompts, 1);
        assert_eq!(grade.longest_turn_ms, 600_000);
    }

    /// Both spellings of "this user record carried a prompt" must count: the
    /// raw `message.content` string, and the `contentIsString` boolean a
    /// projected transcript carries in its place.
    #[test]
    fn a_prompt_counts_in_both_the_raw_and_projected_forms() {
        let raw =
            r#"{"type":"user","timestamp":"2020-01-01T00:00:00Z","message":{"content":"hello"}}"#;
        let projected = r#"{"type":"user","timestamp":"2020-01-01T00:00:00Z","message":{"contentIsString":true}}"#;
        let array_content = r#"{"type":"user","timestamp":"2020-01-01T00:00:00Z","message":{"content":[{"type":"tool_result","content":"..."}]}}"#;
        let meta = r#"{"type":"user","timestamp":"2020-01-01T00:00:00Z","isMeta":true,"message":{"content":"hello"}}"#;

        let p = contract_prices();
        assert_eq!(grade_transcript(raw, &p).user_prompts, 1, "raw string");
        assert_eq!(
            grade_transcript(projected, &p).user_prompts,
            1,
            "projected boolean"
        );
        assert_eq!(
            grade_transcript(array_content, &p).user_prompts,
            0,
            "a tool-result array is not a prompt"
        );
        assert_eq!(
            grade_transcript(meta, &p).user_prompts,
            0,
            "isMeta excluded"
        );
    }

    /// A `<synthetic>` record carries full `usage` but is not a turn, and an
    /// assistant record with no `usage` is not one either.
    #[test]
    fn synthetic_and_usageless_assistant_records_are_not_turns() {
        let t = concat!(
            r#"{"type":"assistant","timestamp":"2020-01-01T00:00:00Z","message":{"model":"<synthetic>","usage":{"input_tokens":9,"cache_read_input_tokens":9,"cache_creation_input_tokens":9}}}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T00:00:01Z","message":{"model":"claude-opus-5"}}"#,
        );
        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.assistant_turns, 0);
        assert_eq!(grade.peak_context_tokens, 0);
        assert_eq!(grade.context_tier, "under500k");
    }

    /// The exact-half rounding case, isolated from the fixture.
    ///
    /// `106,798 x 19.75` is exactly `2,109,260.5`. Half-away-from-zero rounds
    /// it up; banker's rounding — Python's builtin — rounds it to even and
    /// gives `2.10926`. This pins the *rounding mode*, and nothing else: both
    /// the shipped and the divide-first arithmetic agree here (see
    /// [`usd_per_mtok`]), so it cannot guard the arithmetic.
    #[test]
    fn an_exact_half_rounds_away_from_zero() {
        assert_eq!(usd_per_mtok(106_798, 19.75), 2.109261);
        assert_ne!(
            usd_per_mtok(106_798, 19.75),
            2.10926,
            "banker's rounding would give this"
        );
    }

    /// A second exact half, at the opus spread, where the contract's own
    /// recorded value is wrong.
    ///
    /// `93,161 x 9.5` is exactly `885,029.5`, so the half-away-from-zero
    /// rounding of `0.8850295` is `0.885030`. The contract's section 9 records
    /// `0.885029` for this gap and `6.324216` for that session's total; both
    /// come from dividing before rounding, which loses the exact half — the
    /// same trap section 5 documents and which section 8's session happened to
    /// dodge because its quotient round-trips exactly. Recomputed in exact
    /// decimal arithmetic against the live transcript: `0.885030` and
    /// `6.324217`. Filed for correction; this test is the record.
    #[test]
    fn the_opus_spread_has_its_own_exact_half() {
        assert_eq!(usd_per_mtok(93_161, 9.5), 0.885030);
        assert_ne!(
            usd_per_mtok(93_161, 9.5),
            0.885029,
            "the divide-first answer, which the contract records"
        );
    }

    /// One rebuild is billed once, to the gap nearest the turn that paid it.
    ///
    /// Two gaps separated only by a bookkeeping record both resolve to the same
    /// following turn, because no turn ran in between — which is precisely why
    /// no second rebuild was billed. Reading that one turn's
    /// `cache_creation_input_tokens` from both gaps reports twice what
    /// Anthropic charged.
    ///
    /// Shaped after the real session this was measured on: two over-TTL gaps,
    /// an `away_summary` between them, one turn afterwards.
    #[test]
    fn one_rebuild_is_billed_once_across_consecutive_gaps() {
        let t = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            // 2h gap ends here — a bookkeeping record, NOT a turn, so nothing
            // was rebuilt and nothing was billed.
            r#"{"type":"system","subtype":"away_summary","timestamp":"2020-01-01T02:00:00Z"}"#,
            "\n",
            // A second 2h gap ends at the one turn that actually ran.
            r#"{"type":"assistant","timestamp":"2020-01-01T04:00:00Z","message":{"model":"claude-opus-5","usage":{"input_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":1000000}}}"#,
        );

        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.gaps.len(), 2, "both spans are still gaps");
        assert!(
            grade.gaps.iter().all(|g| g.gap_ms > CACHE_TTL_MS),
            "both are over the TTL — the one-hour gate is unchanged"
        );

        // 1,000,000 x (10.00 - 0.50) / 1e6 = 9.50, charged once.
        assert_eq!(
            grade.gaps[0].cold_restart_usd(),
            Some(0.0),
            "the earlier gap rebuilt nothing — a measured zero, never a null, \
             because the question is answerable and the answer is zero"
        );
        assert_eq!(
            grade.gaps[1].cold_restart_usd(),
            Some(9.5),
            "the gap nearest the turn carries the whole charge"
        );
        assert_eq!(
            grade.cold_restart_usd_total, 9.5,
            "one rebuild, one charge — 19.0 would be the double-count"
        );

        // Both gaps still report as restarts; only the money moved.
        assert!(grade.flags.cold_restart);
        assert_eq!(
            grade.gaps[0].charged_turn, None,
            "zeroed gaps carry no turn"
        );
        assert_eq!(grade.gaps[1].charged_turn, Some(0));
    }

    /// A non-charging gap between two duplicates must not break the dedup.
    ///
    /// The linear pass tracks only the previous charged index, so it must skip
    /// a gap with no charged turn *without* clearing that memory. Clearing
    /// would let the earlier duplicate keep its charge — the exact bug the
    /// pass exists to remove, reintroduced by an optimisation.
    ///
    /// Layout: a 2h gap, then a 55-minute gap (over GAP_MIN_MS, under the TTL,
    /// so a measured zero with no turn), then a 2h gap ending on the session's
    /// only assistant turn. The first and last both resolve to that one turn.
    #[test]
    fn a_non_charging_gap_between_duplicates_does_not_reset_the_dedup() {
        let t = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T02:00:00Z"}"#,
            "\n",
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T02:05:00Z"}"#,
            "\n",
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T03:00:00Z"}"#,
            "\n",
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T03:05:00Z"}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T05:05:00Z","message":{"model":"claude-opus-5","usage":{"input_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":1000000}}}"#,
        );

        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.gaps.len(), 3, "2h, 55m, 2h");
        assert_eq!(grade.gaps[1].gap_ms, 55 * 60 * 1000);
        assert!(
            grade.gaps[1].gap_ms > GAP_MIN_MS && grade.gaps[1].gap_ms <= CACHE_TTL_MS,
            "the middle gap must be a gap that charges nothing"
        );

        assert_eq!(
            grade.gaps[0].cold_restart_usd(),
            Some(0.0),
            "the earlier duplicate is zeroed across the non-charging gap"
        );
        assert_eq!(grade.gaps[1].cold_restart_usd(), Some(0.0), "under the TTL");
        assert_eq!(
            grade.gaps[2].cold_restart_usd(),
            Some(9.5),
            "the gap nearest the turn keeps the whole charge"
        );
        assert_eq!(
            grade.cold_restart_usd_total, 9.5,
            "19.0 would mean the middle gap reset the dedup"
        );
    }

    /// A measured zero and an unmeasurable gap must stay distinguishable.
    ///
    /// `charged_turn` is `None` for three different reasons — a zeroed
    /// duplicate, an under-TTL gap, and a gap nothing could price — so it
    /// cannot answer "did this cost nothing?". `cold_restart_basis` can, and
    /// this pins that: `Some((0, _))` is a measured zero, `None` is
    /// unmeasurable, and converting one into the other turns "we could not
    /// price this" into "this was free".
    #[test]
    fn a_measured_zero_is_distinguishable_from_an_unmeasurable_gap() {
        // Over the TTL, but no turn follows at all -> unmeasurable.
        let no_turn = concat!(
            r#"{"type":"assistant","timestamp":"2020-01-01T00:00:00Z","message":{"model":"claude-opus-5","usage":{"input_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":10}}}"#,
            "\n",
            r#"{"type":"system","subtype":"away_summary","timestamp":"2020-01-01T09:00:00Z"}"#,
        );
        let g = grade_transcript(no_turn, &contract_prices());
        assert_eq!(g.gaps.len(), 1);
        assert_eq!(g.gaps[0].cold_restart_basis, None, "unmeasurable");
        assert_eq!(g.gaps[0].cold_restart_usd(), None);

        // Under the TTL -> a measured zero, same `charged_turn`, different basis.
        let under = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T00:50:00Z","message":{"model":"claude-opus-5","usage":{"input_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":900000}}}"#,
        );
        let g2 = grade_transcript(under, &contract_prices());
        assert_eq!(g2.gaps.len(), 1);
        assert_eq!(
            g2.gaps[0].cold_restart_basis,
            Some(NO_CHARGE),
            "measured zero"
        );
        assert_eq!(g2.gaps[0].cold_restart_usd(), Some(0.0));

        // The two are indistinguishable by charged_turn — which is the point.
        assert_eq!(g.gaps[0].charged_turn, g2.gaps[0].charged_turn);
        assert_ne!(
            g.gaps[0].cold_restart_basis, g2.gaps[0].cold_restart_basis,
            "the basis is what separates them"
        );
    }

    /// The dedup must not touch gaps that resolve to *different* turns.
    #[test]
    fn separate_rebuilds_are_each_billed() {
        let t = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T02:00:00Z","message":{"model":"claude-opus-5","usage":{"input_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":1000000}}}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T05:00:00Z","message":{"model":"claude-opus-5","usage":{"input_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":2000000}}}"#,
        );
        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.gaps.len(), 2);
        assert_eq!(grade.gaps[0].cold_restart_usd(), Some(9.5));
        assert_eq!(grade.gaps[1].cold_restart_usd(), Some(19.0));
        assert_eq!(
            grade.cold_restart_usd_total, 28.5,
            "two turns ran, two rebuilds were billed, both are charged"
        );
    }

    /// The session total sums the **unrounded** per-gap values and rounds once.
    ///
    /// This is the one place the contract's prose and its own recorded data
    /// disagree. The field table says "sum of non-null `coldRestartUsd`,
    /// rounded to 6 places" — and `coldRestartUsd` is itself defined as
    /// rounded, so read literally the total is a sum of rounded values. But the
    /// real four-gap session the contract records in section 8 totals
    /// `12.936211`, and only sum-then-round produces that; summing the rounded
    /// per-gap figures gives `12.936212`. Verified live against that
    /// transcript: every other field agreed to the millisecond and the cent.
    ///
    /// The contract's fixture cannot arbitrate, because it has exactly one
    /// nonzero gap and one value rounds the same either way. So this test
    /// builds the case the fixture is missing — two gaps whose half-micro-dollar
    /// remainders both round up — and pins the answer the recorded session gives.
    #[test]
    fn the_total_sums_unrounded_values_then_rounds_once() {
        // Gap A restarts on fable-5-1 (spread 19.75) at 106,798 tokens
        //   -> 2.1092605 exact, 2.109261 rounded.
        // Gap B restarts on opus-5 (spread 9.5) at 767,197 tokens
        //   -> 7.2883715 exact, 7.288372 rounded.
        let t = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T02:00:00Z","message":{"model":"claude-fable-5-1","usage":{"input_tokens":0,"cache_read_input_tokens":0,"cache_creation_input_tokens":106798}}}"#,
            "\n",
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T02:00:01Z"}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T05:00:00Z","message":{"model":"claude-opus-5","usage":{"input_tokens":0,"cache_read_input_tokens":0,"cache_creation_input_tokens":767197}}}"#,
        );

        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.gaps.len(), 2, "two gaps, both over the TTL");
        assert_eq!(grade.gaps[0].cold_restart_usd(), Some(2.109261));
        assert_eq!(grade.gaps[1].cold_restart_usd(), Some(7.288372));

        let sum_of_rounded = 2.109261_f64 + 7.288372_f64;
        assert_eq!(
            round_to(sum_of_rounded, 6),
            9.397633,
            "the reading this test exists to rule out"
        );
        assert_eq!(
            grade.cold_restart_usd_total, 9.397632,
            "summing the exact values and rounding once gives one micro-dollar less"
        );
        assert_ne!(
            grade.cold_restart_usd_total,
            round_to(sum_of_rounded, 6),
            "if these ever agree, this test has stopped distinguishing the two readings"
        );
    }

    /// Round on the numerator, not after a division that is then undone.
    ///
    /// This is the case that makes [`usd_per_mtok`]'s arithmetic falsifiable.
    /// Rewriting it as `round(t * r / 1e6 * 1e6) / 1e6` leaves the contract
    /// fixture entirely green — verified by mutation — because the fixture's
    /// quotient happens to round-trip exactly. 102 tokens at the same rate does
    /// not: the round-trip loses a unit in the last place and the dollar figure
    /// comes out a millionth low.
    #[test]
    fn a_rounding_round_trip_would_change_the_answer() {
        let tokens = 102_u64;
        let rate = 19.75_f64;

        assert_eq!(usd_per_mtok(tokens, rate), 0.002015);

        let round_tripped = (tokens as f64 * rate / 1_000_000.0 * 1_000_000.0).round() / 1e6;
        assert_eq!(round_tripped, 0.002014, "the discarded form's answer");
        assert_ne!(
            usd_per_mtok(tokens, rate),
            round_tripped,
            "if these ever agree, this test has stopped guarding anything"
        );
    }

    /// The tier boundaries are inclusive at the bottom, and `over750k` implies
    /// `context500k`.
    #[test]
    fn context_tiers_are_inclusive_at_their_lower_bound() {
        let at = |n: u64| {
            let t = format!(
                r#"{{"type":"assistant","timestamp":"2020-01-01T00:00:00Z","message":{{"model":"claude-opus-5","usage":{{"input_tokens":{n},"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}}}}}"#
            );
            grade_transcript(&t, &contract_prices())
        };
        assert_eq!(at(499_999).context_tier, "under500k");
        assert_eq!(at(500_000).context_tier, "over500k");
        assert_eq!(at(749_999).context_tier, "over500k");

        let big = at(750_000);
        assert_eq!(big.context_tier, "over750k");
        assert!(big.flags.context_500k, "over750k implies context500k");
        assert!(big.flags.context_750k);
    }

    /// A trigger the platform invents lands in `other` rather than being
    /// dropped, and `maxPreTokens` is the max across every boundary.
    #[test]
    fn an_unknown_compaction_trigger_lands_in_other() {
        let t = concat!(
            r#"{"type":"system","subtype":"compact_boundary","timestamp":"2020-01-01T00:00:00Z","compactMetadata":{"trigger":"invented-later","preTokens":10}}"#,
            "\n",
            r#"{"type":"system","subtype":"compact_boundary","timestamp":"2020-01-01T00:00:01Z","compactMetadata":{"preTokens":99}}"#,
        );
        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(grade.compactions.other, 2, "unknown and absent both count");
        assert_eq!(grade.compactions.manual, 0);
        assert_eq!(grade.compactions.auto, 0);
        assert_eq!(grade.compactions.max_pre_tokens, 99);
        assert!(!grade.flags.auto_compacted);
    }

    /// A session with nothing to charge reports a POSITIVE zero.
    ///
    /// Rust's `impl Sum for f64` seeds the fold at `-0.0`, so an empty or
    /// fully-filtered sum yields negative zero, `round_to` preserves the sign,
    /// and `serde_json` writes the literal text `-0.0`. Most sessions have no
    /// gap at all, so this would have put a negative dollar total on the
    /// majority of rows. No JSON-comparing test can catch it: `Value` equality
    /// is IEEE `==`, under which `-0.0 == 0.0`. Assert on the sign bit.
    #[test]
    fn a_session_with_no_cold_restart_totals_positive_zero() {
        let no_gap = concat!(
            r#"{"type":"user","timestamp":"2020-01-01T00:00:00Z","message":{"content":"hi"}}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T00:00:10Z","message":{"model":"claude-opus-5","usage":{"input_tokens":5,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}}"#,
        );
        let total = grade_transcript(no_gap, &contract_prices()).cold_restart_usd_total;
        assert_eq!(total, 0.0);
        assert!(
            !total.is_sign_negative(),
            "a total of -0.0 serializes as the literal text `-0.0`"
        );

        // Same for a session whose only gaps are unmeasurable.
        let unpriced = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T02:00:00Z","message":{"model":"nobody-priced-this","usage":{"input_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":500}}}"#,
        );
        let total = grade_transcript(unpriced, &contract_prices()).cold_restart_usd_total;
        assert!(
            !total.is_sign_negative(),
            "filtered-out gaps must not flip the sign"
        );
    }

    /// A `null` in a numeric field costs that field, never the whole record.
    ///
    /// `#[serde(default)]` covers a *missing* key but not a present `null`, so
    /// non-`Option` `u64`s would fail the `Record` and drop the line — taking
    /// its **timestamp** with it, which shrinks `wallClockMs` and merges or
    /// loses whatever gap that record bounded.
    #[test]
    fn a_null_numeric_field_costs_the_field_not_the_record() {
        let t = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"system","subtype":"compact_boundary","timestamp":"2020-01-01T03:00:00Z","compactMetadata":{"trigger":"auto","preTokens":null}}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T03:00:01Z","message":{"model":"claude-opus-5","usage":{"input_tokens":null,"cache_read_input_tokens":7,"cache_creation_input_tokens":null}}}"#,
        );
        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(
            grade.wall_clock_ms, 10_801_000,
            "3h00m01s — the null-carrying record kept its timestamp"
        );
        assert_eq!(grade.gaps.len(), 1, "the gap it bounded still exists");
        assert_eq!(
            grade.compactions.auto, 1,
            "and it still counted as a compaction"
        );
        assert_eq!(
            grade.compactions.max_pre_tokens, 0,
            "only the null field is lost"
        );
        assert_eq!(grade.assistant_turns, 1);
        assert_eq!(grade.peak_context_tokens, 7, "the non-null count survives");
    }

    /// Token counts come from an untrusted file; a plain `+` panics in debug
    /// and wraps in release, and the wrap is worse — it reports a confident
    /// wrong `contextTier` instead of crashing.
    #[test]
    fn absurd_token_counts_saturate_rather_than_wrap() {
        let t = format!(
            r#"{{"type":"assistant","timestamp":"2020-01-01T00:00:00Z","message":{{"model":"claude-opus-5","usage":{{"input_tokens":{max},"cache_read_input_tokens":{max},"cache_creation_input_tokens":1}}}}}}"#,
            max = u64::MAX
        );
        let grade = grade_transcript(&t, &contract_prices());
        assert_eq!(grade.peak_context_tokens, u64::MAX);
        assert_eq!(
            grade.context_tier, "over750k",
            "saturated, not wrapped to a small number"
        );
    }

    /// An empty transcript grades to zeroes rather than panicking.
    #[test]
    fn an_empty_transcript_grades_to_zero() {
        let grade = grade_transcript("", &contract_prices());
        assert_eq!(grade.wall_clock_ms, 0);
        assert_eq!(grade.active_ms, 0);
        assert_eq!(grade.turns_per_prompt, None);
        assert!(!grade.flags.grind, "no prompts cannot be a grind");
        assert_eq!(grade.longest_turn_ms, 0);
    }

    /// The emitted timestamp always carries exactly three fractional digits,
    /// including when they are zero.
    #[test]
    fn emitted_timestamps_always_carry_three_fractional_digits() {
        assert_eq!(iso_millis(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_millis(1), "1970-01-01T00:00:00.001Z");
        assert_eq!(iso_millis(1_577_836_800_000), "2020-01-01T00:00:00.000Z");
    }

    /// The shape-only visitor must never bind prompt text. Grading a record
    /// whose content is a long string produces the same counts as one whose
    /// content is a short string — the value is not read, only its shape.
    #[test]
    fn prompt_text_is_read_for_shape_only() {
        let long = "x".repeat(50_000);
        let a = format!(
            r#"{{"type":"user","timestamp":"2020-01-01T00:00:00Z","message":{{"content":"{long}"}}}}"#
        );
        let b = r#"{"type":"user","timestamp":"2020-01-01T00:00:00Z","message":{"content":"x"}}"#;

        let p = contract_prices();
        let ga = grade_transcript(&a, &p);
        let gb = grade_transcript(b, &p);
        assert_eq!(ga.user_prompts, gb.user_prompts);

        // And nothing from the transcript reaches the emitted JSON.
        let emitted = ga.to_json().to_string();
        assert!(
            !emitted.contains("xxxx"),
            "no prompt text may reach an emitted grading record"
        );
    }

    /// The module owns two transcript-supplied strings — `message.model` and
    /// `compactMetadata.trigger`. Neither reaches an emitted surface today.
    /// This pins that, because nothing else does.
    ///
    /// `prompt_text_is_read_for_shape_only` covers `message.content`, and
    /// `transcript.rs`'s `prompt_content_is_not_deserialized_or_emitted`
    /// covers `scan_transcript`, not this module. Adding `"model": …` to
    /// `Gap::to_json` is a plausible future ask — a reader wants to know which
    /// model a restart was priced on — and without this test it would leak a
    /// transcript string with nothing going red.
    #[test]
    fn transcript_supplied_strings_never_reach_the_emitted_grading() {
        let sentinel = "SENTINEL-must-not-be-emitted";
        let t = format!(
            concat!(
                r#"{{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}}"#,
                "\n",
                r#"{{"type":"system","subtype":"compact_boundary","timestamp":"2020-01-01T00:30:00Z","compactMetadata":{{"trigger":"{s}","preTokens":42}}}}"#,
                "\n",
                r#"{{"type":"assistant","timestamp":"2020-01-01T02:00:00Z","message":{{"model":"{s}","usage":{{"input_tokens":1,"cache_read_input_tokens":2,"cache_creation_input_tokens":3}}}}}}"#,
            ),
            s = sentinel
        );

        let grade = grade_transcript(&t, &contract_prices());
        // The sentinel was genuinely read — otherwise this test proves nothing.
        assert_eq!(grade.assistant_turns, 1, "the model string was parsed");
        assert_eq!(
            grade.compactions.other, 1,
            "the trigger string was parsed and bucketed"
        );

        let emitted = grade.to_json().to_string();
        assert!(
            !emitted.contains(sentinel),
            "a transcript-supplied string reached the grading: {emitted}"
        );
    }

    /// A wrong *type* must cost the field, not the record — the same rule as
    /// `null`, which `Option` alone does not give.
    #[test]
    fn a_wrong_typed_field_costs_the_field_not_the_record() {
        let t = concat!(
            r#"{"type":"system","subtype":"informational","timestamp":"2020-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"type":"assistant","timestamp":"2020-01-01T03:00:00Z","message":{"model":"claude-opus-5","usage":{"input_tokens":"10","cache_read_input_tokens":[1,2],"cache_creation_input_tokens":{"nested":true}}}}"#,
        );
        let grade = grade_transcript(t, &contract_prices());
        assert_eq!(
            grade.wall_clock_ms, 10_800_000,
            "the record kept its timestamp despite three wrong-typed counts"
        );
        assert_eq!(grade.gaps.len(), 1, "the gap it bounded still exists");
        assert_eq!(grade.assistant_turns, 1, "it is still a turn");
        assert_eq!(grade.peak_context_tokens, 0, "only the bad fields are lost");
    }

    /// The grind flag compares against the emitted, rounded value, so the flag
    /// and the number printed beside it can never disagree.
    #[test]
    fn grind_uses_the_emitted_turns_per_prompt() {
        let mut t = String::from(
            r#"{"type":"user","timestamp":"2020-01-01T00:00:00Z","message":{"content":"go"}}"#,
        );
        for i in 0..31 {
            t.push_str(&format!(
                "\n{{\"type\":\"assistant\",\"timestamp\":\"2020-01-01T00:00:{i:02}Z\",\"message\":{{\"model\":\"claude-opus-5\",\"usage\":{{\"input_tokens\":1,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0}}}}}}"
            ));
        }
        let grade = grade_transcript(&t, &contract_prices());
        assert_eq!(grade.turns_per_prompt, Some(31.0));
        assert!(grade.flags.grind, "31 > 30");

        let lower = grade_transcript_with(&t, &contract_prices(), 40.0);
        assert!(!lower.flags.grind, "the threshold is a parameter");
        assert_eq!(
            lower.to_json()["config"]["grindTurnsPerPrompt"],
            json!(40.0),
            "the grading names the threshold it ran under"
        );
    }
}

// ---------------------------------------------------------------------------
// Transcript resolution
// ---------------------------------------------------------------------------

/// The Claude config root: `CLAUDE_CONFIG_DIR`, else `~/.claude`.
///
/// Thin `Option`-wrapper over the canonical resolver,
/// [`cadence_hooks_core::paths::claude_config_dir`] — this crate must not
/// carry its own second copy of the `CLAUDE_CONFIG_DIR` fallback logic
/// (cadence-hooks#599). Returns `None` only when neither `CLAUDE_CONFIG_DIR`
/// nor a resolvable home directory is set — the same "nothing to resolve
/// against" gate as before, though [`cadence_hooks_core::paths::user_home`]
/// now also honors `USERPROFILE`/`HOMEDRIVE`+`HOMEPATH`, so this recognizes
/// a home on Windows where the old bare-`HOME`-env check would not. The
/// actual path construction (tilde expansion, comma-list) always runs
/// through the shared resolver, and so does the "is a config dir named at
/// all" test — [`cadence_hooks_core::paths::config_dir_is_named`] — so a
/// degenerate `CLAUDE_CONFIG_DIR` of only commas or whitespace counts as
/// unset here exactly as it does in the resolver.
pub fn claude_config_root() -> Option<std::path::PathBuf> {
    let raw = std::env::var("CLAUDE_CONFIG_DIR").ok();
    let has_config_dir = cadence_hooks_core::paths::config_dir_is_named(raw.as_deref());
    if has_config_dir || cadence_hooks_core::paths::user_home().is_some() {
        Some(cadence_hooks_core::paths::claude_config_dir())
    } else {
        None
    }
}

/// Is this the canonical 8-4-4-4-12 hex UUID shape?
///
/// A shape gate, not a validity check. It runs *before* the value is joined
/// into any path, so a session id can never carry `..`, a separator, or a glob
/// metacharacter into the filesystem walk below.
fn is_uuid_shaped(s: &str) -> bool {
    let groups = [8, 4, 4, 4, 12];
    let mut parts = s.split('-');
    for want in groups {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.len() != want || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
    }
    parts.next().is_none()
}

/// Find the transcript for `session_id` under `<root>/projects/*/<uuid>.jsonl`.
///
/// **The project-dir slug is never trusted.** It names the cwd at session
/// birth, not the work — one graded session spanned four cwds and four
/// branches and lives under the slug of a directory it left early. So every
/// project dir is searched and the id is what identifies the file.
///
/// Subagent transcripts sit at `<project>/<session>/subagents/agent-*.jsonl`,
/// strictly deeper than the one level this reads, so they are structurally
/// unreachable here rather than filtered out by name.
///
/// Zero hits and several hits are both errors, and the message names which —
/// silently taking the first of several would grade an arbitrary session and
/// report it as the requested one.
pub fn resolve_session_transcript(
    session_id: &str,
    root: &std::path::Path,
) -> Result<std::path::PathBuf, String> {
    if !is_uuid_shaped(session_id) {
        return Err(format!(
            "session id is not a UUID: {session_id:?} (expected 8-4-4-4-12 hex)"
        ));
    }

    let projects = root.join("projects");
    let Ok(entries) = std::fs::read_dir(&projects) else {
        return Err(format!(
            "no project directory to search: {}",
            projects.display()
        ));
    };

    let mut hits: Vec<std::path::PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path().join(format!("{session_id}.jsonl")))
        .filter(|p| p.is_file())
        .collect();
    hits.sort();

    match hits.len() {
        0 => Err(format!(
            "no transcript for session {session_id} under {}",
            projects.display()
        )),
        1 => Ok(hits.remove(0)),
        n => Err(format!(
            "session {session_id} matches {n} transcripts under {} — pass --transcript to choose:\n  {}",
            projects.display(),
            hits.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join("\n  ")
        )),
    }
}

#[cfg(test)]
mod config_root_tests {
    use super::*;
    use crate::common::ENV_LOCK;

    /// Run `f` with `CLAUDE_CONFIG_DIR` and the whole home-var family set to
    /// the given values, restoring every one afterwards.
    ///
    /// `HOME`, `USERPROFILE`, `HOMEDRIVE` and `HOMEPATH` are all cleared or
    /// set together because `user_home()` reads all four in order — leaving
    /// one behind would let the ambient environment answer a test that is
    /// asserting on an absent home. Holds the crate-wide `ENV_LOCK`, since
    /// process env is global and these tests run beside every other
    /// env-mutating test in the crate, and restores through a `Drop` guard so
    /// a failing assertion cannot leave the whole suite with no `HOME` (the
    /// `WorktreeEnvGuard` shape in `crates/session/src/start.rs`).
    const CONFIG_ENV_VARS: [&str; 5] = [
        "CLAUDE_CONFIG_DIR",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
    ];

    /// Restores every var in [`CONFIG_ENV_VARS`] to the value it carried when
    /// the guard was built.
    struct ConfigEnvGuard(Vec<(&'static str, Option<String>)>);

    impl Drop for ConfigEnvGuard {
        fn drop(&mut self) {
            // SAFETY: only constructed inside `with_config_env`, which holds
            // ENV_LOCK for this guard's whole lifetime (declared after the
            // lock, so it drops before the lock releases — panic included).
            unsafe {
                for (key, value) in self.0.drain(..) {
                    match value {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    fn with_config_env<F: FnOnce()>(config_dir: Option<&str>, home: Option<&str>, f: F) {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _restore = ConfigEnvGuard(
            CONFIG_ENV_VARS
                .iter()
                .map(|k| (*k, std::env::var(k).ok()))
                .collect(),
        );

        // SAFETY: serialized against every other env-mutating test via ENV_LOCK.
        unsafe {
            for key in CONFIG_ENV_VARS {
                std::env::remove_var(key);
            }
            if let Some(v) = config_dir {
                std::env::set_var("CLAUDE_CONFIG_DIR", v);
            }
            if let Some(v) = home {
                std::env::set_var("HOME", v);
            }
        }

        f();
    }

    #[test]
    fn config_root_expands_tilde_entry() {
        with_config_env(Some("~/work-claude"), Some("/home/test"), || {
            assert_eq!(
                claude_config_root(),
                Some(std::path::PathBuf::from("/home/test/work-claude")),
                "a `~/` entry must expand against HOME, not stay literal"
            );
        });
    }

    #[test]
    fn config_root_takes_first_comma_entry() {
        with_config_env(
            Some("/first/claude,/second/claude"),
            Some("/home/test"),
            || {
                assert_eq!(
                    claude_config_root(),
                    Some(std::path::PathBuf::from("/first/claude")),
                    "a comma list resolves to its first entry"
                );
            },
        );
    }

    #[test]
    fn config_root_refuses_degenerate_config_dir() {
        for degenerate in [",", " , , ", " ", ""] {
            with_config_env(Some(degenerate), None, || {
                assert_eq!(
                    claude_config_root(),
                    None,
                    "{degenerate:?} names no config dir, and with no home there is \
                     nothing to fall back to — must not resolve to a temp dir"
                );
            });
        }
    }
}

#[cfg(test)]
mod resolve_tests {
    use super::*;

    fn seed(root: &std::path::Path, project: &str, name: &str) {
        let dir = root.join("projects").join(project);
        std::fs::create_dir_all(&dir).expect("create project dir");
        std::fs::write(dir.join(name), "{}\n").expect("write transcript");
    }

    const ID: &str = "0e0e5f58-9ca8-4d51-bb3e-1d79a02636ae";

    #[test]
    fn a_non_uuid_session_id_is_refused_before_any_path_is_built() {
        let dir = tempfile::tempdir().expect("tempdir");
        for bad in [
            "../../etc/passwd",
            "not-a-uuid",
            "0e0e5f58-9ca8-4d51-bb3e-1d79a02636a", // one short
            "0e0e5f58-9ca8-4d51-bb3e-1d79a02636aeZ", // one long
            "0e0e5f58_9ca8_4d51_bb3e_1d79a02636ae", // wrong separator
            "0e0e5f58-9ca8-4d51-bb3e-1d79a02636*e", // glob metacharacter
            "",
        ] {
            let err = resolve_session_transcript(bad, dir.path())
                .expect_err("a non-UUID must be refused");
            assert!(err.contains("not a UUID"), "{bad:?} -> {err}");
        }
    }

    #[test]
    fn a_single_hit_resolves_whatever_the_project_slug_says() {
        let dir = tempfile::tempdir().expect("tempdir");
        seed(
            dir.path(),
            "-Users-cameron-somewhere-else",
            &format!("{ID}.jsonl"),
        );
        let got = resolve_session_transcript(ID, dir.path()).expect("must resolve");
        assert!(got.ends_with(format!("{ID}.jsonl")));
    }

    #[test]
    fn a_subagent_transcript_is_not_reachable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("projects/-p/session-dir/subagents");
        std::fs::create_dir_all(&sub).expect("create subagent dir");
        std::fs::write(sub.join(format!("{ID}.jsonl")), "{}\n").expect("write");
        let err = resolve_session_transcript(ID, dir.path()).expect_err("must not resolve");
        assert!(err.contains("no transcript"), "{err}");
    }

    #[test]
    fn several_hits_are_an_error_naming_every_candidate() {
        let dir = tempfile::tempdir().expect("tempdir");
        seed(dir.path(), "-project-a", &format!("{ID}.jsonl"));
        seed(dir.path(), "-project-b", &format!("{ID}.jsonl"));
        let err = resolve_session_transcript(ID, dir.path()).expect_err("ambiguous must fail");
        assert!(err.contains("matches 2 transcripts"), "{err}");
        assert!(
            err.contains("-project-a"),
            "names the first candidate: {err}"
        );
        assert!(
            err.contains("-project-b"),
            "names the second candidate: {err}"
        );
    }

    #[test]
    fn a_missing_projects_directory_is_a_named_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = resolve_session_transcript(ID, dir.path()).expect_err("must fail");
        assert!(err.contains("no project directory"), "{err}");
    }
}

// ---------------------------------------------------------------------------
// CLI action
// ---------------------------------------------------------------------------

/// `cadence-hooks metrics grade` — print one transcript's grading as JSON.
///
/// A CLI action, not a hook: it has no `hooks.json` wiring, reads no stdin
/// payload, and is not subject to `CADENCE_DISABLE`. The thin I/O wrapper over
/// [`grade_transcript`]; every decision it makes is which file to read.
///
/// Returns the process exit code: `0` on success, `1` with a reason on stderr
/// when the transcript cannot be identified or read. Unlike a guard, this
/// **fails closed** — printing an empty or partial grading would be read as a
/// measurement, and a cost figure nobody can trace to a file is worse than no
/// figure (ADR-0001 protects a user from a guard's own failure; there is no
/// operation here to avoid blocking).
pub fn run_grade(
    transcript: Option<String>,
    session_id: Option<String>,
    prices_path: Option<String>,
) -> u8 {
    let path = match (transcript, session_id) {
        (Some(p), _) => std::path::PathBuf::from(p),
        (None, id) => {
            let Some(id) = id
                .or_else(|| std::env::var("CLAUDE_CODE_SESSION_ID").ok())
                .filter(|s| !s.is_empty())
            else {
                eprintln!(
                    "metrics grade: no transcript named. Pass --transcript <path> or \
                     --session-id <uuid>, or run inside a session (CLAUDE_CODE_SESSION_ID)."
                );
                return 1;
            };
            let Some(root) = claude_config_root() else {
                eprintln!(
                    "metrics grade: cannot locate the Claude config directory \
                     (set CLAUDE_CONFIG_DIR, or HOME — on Windows USERPROFILE, \
                     or HOMEDRIVE plus HOMEPATH), so --session-id cannot be resolved."
                );
                return 1;
            };
            match resolve_session_transcript(&id, &root) {
                Ok(p) => p,
                Err(reason) => {
                    eprintln!("metrics grade: {reason}");
                    return 1;
                }
            }
        }
    };

    let contents = match std::fs::read(&path) {
        Ok(bytes) => crate::price_transcript::drop_undecodable_lines(bytes),
        Err(e) => {
            eprintln!("metrics grade: cannot read {}: {e}", path.display());
            return 1;
        }
    };

    let prices = Prices::load(prices_path.as_deref());
    let grading = grade_transcript(&contents, &prices).to_json();
    match serde_json::to_string_pretty(&grading) {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => {
            eprintln!("metrics grade: cannot serialize the grading: {e}");
            1
        }
    }
}

/// Containment gate for the embedded grading fixture.
///
/// The contract requires the reviewed leak gate
/// (`scripts/assert-fixture-keys.sh` in `cameronsjo/cadence-ecosystem`) to run
/// in CI against this copy, and calls that a blocking acceptance criterion. That
/// script is 249 lines of security-critical `jq` and lives in another repo;
/// copying it here would put two copies of one gate on two release cadences,
/// which is how a gate goes quietly stale.
///
/// So this asserts the two properties that make the remote gate's verdict
/// transferable instead:
///
/// 1. **Byte-identity.** The digest below is the reviewed file's. Any edit to
///    the fixture fails here, loudly, naming the digest — so the remote gate's
///    "this file is clean" continues to describe *this* file.
/// 2. **Containment.** Every leaf path in every record is one of the fifteen
///    the contract permits, compared as path *arrays* rather than dot-joined
///    strings — a flat key named `usage.input_tokens` inside `message` renders
///    identically to an allowlisted path when joined, and a fixture carrying
///    1,512 records of leaked prose under exactly that key once passed a gate
///    built that way.
///
/// **Read the second one narrowly: it inspects keys, never values.** Five of
/// the fifteen permitted paths are free-form strings (`type`, `subtype`,
/// `timestamp`, `message.model`, `compactMetadata.trigger`), so a *future*
/// fixture could carry prose, a home-directory path, or a credential inside
/// one of those values and pass unchanged. Nor are value types checked —
/// `compactMetadata.preTokens` could be a paragraph. "Every leaf path is
/// permitted" is a real property and a smaller one than it sounds.
///
/// What this deliberately does **not** carry is the remote gate's prose
/// detector, which is exactly the value-side check the paragraph above is
/// missing. That gap only matters for a fixture that is not this one — these
/// bytes are pinned — so it is filed as cadence-ecosystem#546 rather than
/// reimplemented from prose here: two independent readers rebuilding that
/// gate's sibling from a written description produced three different
/// programs.
///
/// Both embedded files are digest-pinned, not just the transcript one. The
/// expected-output file is loaded by the same `include_str!` mechanism and is
/// equally worth knowing to be the reviewed copy.
#[cfg(test)]
mod fixture_gate {
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    const FIXTURE: &str = include_str!("../testdata/grading/contract-cases.jsonl");
    const EXPECTED: &str = include_str!("../testdata/grading/contract-cases.expected.json");

    /// The transcript fixture's digest, recorded in the contract, section 2.
    const REVIEWED_SHA256: &str =
        "124b7c9e21cde80a4a1ea7f348a63d009c1e706afac0b8078bc00598396db52c";

    /// The expected-output file's digest. The contract records no value for
    /// this one, so it is pinned here at the bytes reviewed alongside the
    /// transcript — otherwise the second embedded file is guarded by nothing
    /// while the first looks thoroughly covered.
    const REVIEWED_EXPECTED_SHA256: &str =
        "38fde929a1b4b4c59fb8bdaba01815df0912843a2a7c967cc8d87958f0b9719a";

    /// The fifteen paths the grading record contract permits.
    const ALLOWED: &[&[&str]] = &[
        &["type"],
        &["timestamp"],
        &["isSidechain"],
        &["isMeta"],
        &["subtype"],
        &["compactMetadata", "trigger"],
        &["compactMetadata", "preTokens"],
        &["message", "model"],
        &["message", "contentIsString"],
        &["message", "usage", "input_tokens"],
        &["message", "usage", "output_tokens"],
        &["message", "usage", "cache_read_input_tokens"],
        &["message", "usage", "cache_creation_input_tokens"],
        &[
            "message",
            "usage",
            "cache_creation",
            "ephemeral_1h_input_tokens",
        ],
        &[
            "message",
            "usage",
            "cache_creation",
            "ephemeral_5m_input_tokens",
        ],
    ];

    /// Line endings must survive checkout, or every digest below is a lie.
    ///
    /// `include_str!` reads from the **working tree**, so a checkout that
    /// rewrites line endings changes the bytes the digests see. A Windows
    /// runner with the default `core.autocrlf=true` did exactly that: all 27
    /// lines gained a `\r`, the file measured 3,698 bytes instead of 3,671,
    /// and the byte-identity assertion failed reporting *drift* — blaming the
    /// file for something the checkout did to it.
    ///
    /// `.gitattributes` pins both fixtures `-text`. This test is the
    /// diagnosis: it fails first and says why, so nobody re-derives that from
    /// a digest mismatch again.
    #[test]
    fn the_fixtures_carry_no_carriage_returns() {
        for (name, body) in [
            ("contract-cases.jsonl", FIXTURE),
            ("contract-cases.expected.json", EXPECTED),
        ] {
            assert!(
                !body.contains('\r'),
                "{name} contains CR bytes — the checkout converted its line \
                 endings, so every digest assertion here is measuring the \
                 wrong bytes. Check that .gitattributes still marks \
                 crates/metrics/testdata/grading/* as -text."
            );
        }
    }

    #[test]
    fn the_fixture_is_byte_identical_to_the_reviewed_copy() {
        let digest = format!("{:x}", Sha256::digest(FIXTURE.as_bytes()));
        assert_eq!(
            digest, REVIEWED_SHA256,
            "the grading fixture has drifted from the copy the contract reviewed; \
             re-copy it from cadence-ecosystem or re-run the leak gate and update \
             the contract's recorded digest"
        );
    }

    #[test]
    fn the_expected_output_is_byte_identical_to_the_reviewed_copy() {
        let digest = format!("{:x}", Sha256::digest(EXPECTED.as_bytes()));
        assert_eq!(
            digest, REVIEWED_EXPECTED_SHA256,
            "the expected-output fixture has drifted; it is what the acceptance \
             test grades against, so an unreviewed edit here silently redefines \
             correct"
        );
    }

    /// A path found in a record, and whether it named a value or an empty
    /// container.
    ///
    /// The two obey different rules, which is why they stay apart. A **leaf**
    /// must be one of the fifteen allowed paths exactly. An **empty
    /// container** need only be a *proper prefix* of one: the committed
    /// fixture carries `"message":{}` on a user record with no content, so
    /// requiring it to be an allowed path outright would fail the very file
    /// this gate exists to bless — while ignoring empty containers entirely
    /// lets `{"message":{"secretBag":{}}}` ride through invisibly, since it
    /// has no leaf under it at all. Neither single rule covers both.
    enum Found {
        Leaf(Vec<String>),
        EmptyContainer(Vec<String>),
    }

    /// Collect every path: `false`- and `null`-valued leaves included, and
    /// empty containers as their own kind.
    ///
    /// A `paths(scalars)`-style filter cannot see a `false` or `null` — the
    /// select drops it — and `isSidechain: false` sits on most records here. A
    /// gate blind to a third of its input is not a gate.
    fn walk(value: &Value, prefix: &mut Vec<String>, out: &mut Vec<Found>) {
        match value {
            Value::Object(map) if map.is_empty() => {
                out.push(Found::EmptyContainer(prefix.clone()));
            }
            Value::Array(items) if items.is_empty() => {
                out.push(Found::EmptyContainer(prefix.clone()));
            }
            Value::Object(map) => {
                for (k, v) in map {
                    prefix.push(k.clone());
                    walk(v, prefix, out);
                    prefix.pop();
                }
            }
            Value::Array(items) => {
                for (i, v) in items.iter().enumerate() {
                    prefix.push(format!("[{i}]"));
                    walk(v, prefix, out);
                    prefix.pop();
                }
            }
            _ => out.push(Found::Leaf(prefix.clone())),
        }
    }

    /// Is `path` a *proper* prefix of some allowed path — a legitimate
    /// intermediate container rather than a key of its own?
    fn is_container_prefix(path: &[String], allowed: &[Vec<String>]) -> bool {
        allowed
            .iter()
            .any(|a| a.len() > path.len() && a.starts_with(path))
    }

    #[test]
    fn every_fixture_path_is_one_the_contract_permits() {
        let allowed: Vec<Vec<String>> = ALLOWED
            .iter()
            .map(|p| p.iter().map(|s| (*s).to_string()).collect())
            .collect();

        for (n, line) in FIXTURE.lines().enumerate() {
            let record: Value =
                serde_json::from_str(line).unwrap_or_else(|e| panic!("line {}: {e}", n + 1));
            assert!(
                record.is_object(),
                "line {}: a non-object record is skipped by every name-based check",
                n + 1
            );

            let mut found = Vec::new();
            walk(&record, &mut Vec::new(), &mut found);
            for item in found {
                match item {
                    Found::Leaf(path) => assert!(
                        allowed.contains(&path),
                        "line {}: leaf {path:?} is not one of the fifteen paths \
                         the contract permits",
                        n + 1
                    ),
                    Found::EmptyContainer(path) => assert!(
                        is_container_prefix(&path, &allowed),
                        "line {}: empty container {path:?} prefixes no permitted \
                         path — an unlisted key with nothing under it is still \
                         an unlisted key",
                        n + 1
                    ),
                }
            }
        }
    }

    /// The containment check must be able to fail — otherwise it is decoration.
    #[test]
    fn the_containment_check_can_go_red() {
        let allowed: Vec<Vec<String>> = ALLOWED
            .iter()
            .map(|p| p.iter().map(|s| (*s).to_string()).collect())
            .collect();

        let scan = |json: &str| {
            let v: Value = serde_json::from_str(json).expect("parses");
            let mut found = Vec::new();
            walk(&v, &mut Vec::new(), &mut found);
            found
        };
        let passes = |f: &Found| match f {
            Found::Leaf(p) => allowed.contains(p),
            Found::EmptyContainer(p) => is_container_prefix(p, &allowed),
        };

        // A dotted key impersonating a nested path: byte-identical to an
        // allowlisted path once joined, and a different path as an array.
        let found = scan(r#"{"message":{"usage.input_tokens":"leaked prose"}}"#);
        assert!(
            matches!(&found[..], [Found::Leaf(p)] if p == &["message", "usage.input_tokens"]),
            "a dotted key must read as one segment, not a nested path"
        );
        assert!(!passes(&found[0]), "a dotted key must not pass");

        // `false` and `null` leaves must be visible, not silently dropped.
        let found = scan(r#"{"secretFlag":false,"nested":{"x":null}}"#);
        assert_eq!(found.len(), 2, "false and null leaves must both be seen");
        assert!(found.iter().all(|f| !passes(f)), "both must be rejected");

        // An empty container at a key that prefixes nothing must fail — it
        // has no leaf under it, so a leaf-only scan could not see it at all.
        let found = scan(r#"{"message":{"usage":{"iterations":[]}}}"#);
        assert!(
            matches!(&found[..], [Found::EmptyContainer(p)]
                if p == &["message", "usage", "iterations"]),
            "an empty array surfaces as its own container path"
        );
        assert!(!passes(&found[0]), "iterations prefixes nothing permitted");

        let found = scan(r#"{"message":{"secretBag":{}}}"#);
        assert!(
            !passes(&found[0]),
            "an empty object at an unlisted key must fail — an unlisted key \
             with nothing under it is still an unlisted key"
        );

        // But an empty container that IS a proper prefix of a permitted path
        // is legitimate: the committed fixture carries `"message":{}` on a
        // user record with no content, and rejecting it would fail the very
        // file this gate exists to bless.
        let found = scan(r#"{"message":{}}"#);
        assert!(
            matches!(&found[..], [Found::EmptyContainer(p)] if p == &["message"]),
            "an empty object surfaces as a container path"
        );
        assert!(passes(&found[0]), "`message` prefixes `message.model`");
    }
}
