//! Scan a Claude Code transcript JSONL and sum token usage over a range.
//!
//! Pure port of `scan-tokens.sh`. Given the transcript contents and an optional
//! `from` message id, sum the token usage of every assistant message *after*
//! that id (exclusive). A message's usage counts once, however many lines repeat
//! it. Locally-synthesized `<synthetic>` records count as
//! scanned and can be the marker, but add no tokens and no model bucket.
//! Returns `None` when there is nothing to report — no
//! matching messages, the marker isn't found, or the range is empty — mirroring
//! the bash "emit nothing, skip the commit" behavior.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

use cadence_hooks_core::transcript::{CappedLines, TRANSCRIPT_SCAN_MAX_BYTES, open_transcript};
use serde::Deserialize;

/// The model string Claude Code writes for a locally-synthesized assistant
/// record. Such a record carries `usage` but is no model call: the scan adds
/// no tokens or model bucket for it, and the session grader does not count it
/// as a turn.
pub(crate) const SYNTHETIC_MODEL: &str = "<synthetic>";

/// Token totals for a scanned range.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Tokens {
    pub input: u64,
    /// Grand total of cache-creation tokens, from the API's authoritative
    /// scalar. Always the sum of every TTL bucket, named or not.
    pub cache_create: u64,
    /// The 1-hour-TTL slice of `cache_create`, which bills at 2x input rather
    /// than the 5-minute 1.25x. Zero on transcripts predating the sub-bucket.
    pub cache_create_1h: u64,
    pub cache_read: u64,
    pub output: u64,
}

/// Result of scanning a transcript range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanResult {
    /// Grand total of all tokens in the range (all models combined).
    pub tokens: Tokens,
    pub last_message_id: String,
    /// Assistant records in the range, `<synthetic>` ones included, so this
    /// counts records rather than model calls: a message written as several
    /// lines counts several times here and once in the tokens.
    pub messages_scanned: usize,
    /// The model of the last non-synthetic assistant message in the range
    /// (backward-compat), or `unknown` when the range holds only synthetic
    /// records.
    pub model: String,
    /// Per-model token buckets, sorted by model name (BTreeMap order).
    /// Single-model ranges produce a one-entry vec; a range of only
    /// `<synthetic>` records produces an empty one.
    pub by_model: Vec<(String, Tokens)>,
}

#[derive(Deserialize)]
struct Line {
    message: Option<Message>,
}

#[derive(Deserialize)]
struct Message {
    id: Option<String>,
    role: Option<String>,
    model: Option<String>,
    usage: Option<Usage>,
}

#[derive(Deserialize)]
struct Usage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    cache_creation_input_tokens: u64,
    /// Per-TTL breakdown of the scalar above. Absent on older transcripts.
    ///
    /// Read leniently: an unexpected shape here degrades to `None` rather than
    /// failing the whole line. A strict field would be a silent data-loss path
    /// — `scan_tokens` skips an unparseable line entirely, so one unfamiliar
    /// `cache_creation` shape would drop that message's *scalar* token counts
    /// too, and dropping the marker message would skip the whole record.
    #[serde(default, deserialize_with = "lenient_cache_creation")]
    cache_creation: Option<CacheCreation>,
    #[serde(default)]
    cache_read_input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
}

/// The `usage.cache_creation` object's TTL sub-buckets.
///
/// Only the 1-hour bucket is read: it is the one that bills at a different
/// rate. The 5-minute slice is derived as `cache_create - cache_create_1h`, so
/// a TTL bucket this struct does not name still lands in the total and simply
/// bills at the 5-minute rate rather than vanishing.
#[derive(Deserialize)]
pub(crate) struct CacheCreation {
    #[serde(default)]
    pub(crate) ephemeral_1h_input_tokens: u64,
}

/// Deserialize `cache_creation` without letting its shape veto the whole line.
///
/// Never fails: an unexpected shape yields `None`, so the message's
/// authoritative `cache_creation_input_tokens` scalar still lands in the
/// ledger and only the 1-hour split is lost. The strict form would discard the
/// message's tokens outright — the failure this parser exists to avoid.
pub(crate) fn lenient_cache_creation<'de, D>(
    deserializer: D,
) -> Result<Option<CacheCreation>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(raw.and_then(|v| serde_json::from_value(v).ok()))
}

/// Incremental, line-by-line token usage accumulator.
///
/// Powers both the in-memory [`scan_tokens`] helper and the streaming
/// [`scan_tokens_reader`] / [`scan_tokens_file`] paths, as well as the
/// single-pass scan+grade stream in [`crate::session_grade`].
pub struct TokenScanner<'a> {
    from: Option<&'a str>,
    marker: &'a str,
    started: bool,
    marker_seen: bool,
    /// The scan began after the marker's last billed line ([`Self::resumed`]).
    resumed: bool,
    tokens: Tokens,
    by_model: BTreeMap<String, Tokens>,
    /// Usage already counted per message id: Claude Code writes one line per
    /// content block and repeats the message's usage on each.
    counted: HashMap<String, Tokens>,
    /// Message ids an earlier commit row of this session already billed.
    billed: Option<&'a HashSet<String>>,
    messages_scanned: usize,
    last_id: Option<String>,
    last_model: Option<String>,
    last_message_offset: Option<u64>,
}

impl<'a> TokenScanner<'a> {
    /// Start scanning. `from == None` or `Some("")` sums from the first line;
    /// otherwise accumulation begins strictly after the assistant message with
    /// `id == from`.
    #[must_use]
    pub fn new(from: Option<&'a str>) -> Self {
        let marker = from.unwrap_or("");
        let started = marker.is_empty();
        Self {
            from,
            marker,
            started,
            marker_seen: started,
            resumed: false,
            tokens: Tokens::default(),
            by_model: BTreeMap::new(),
            counted: HashMap::new(),
            billed: None,
            messages_scanned: 0,
            last_id: None,
            last_model: None,
            last_message_offset: None,
        }
    }

    /// Continue strictly after the line of `marker` that a caller has already
    /// verified and consumed, so later lines of that message are still known.
    #[must_use]
    fn resumed(marker: &'a str) -> Self {
        Self {
            started: true,
            marker_seen: true,
            resumed: true,
            ..Self::new(Some(marker))
        }
    }

    /// Add no tokens for messages in `billed`. Lines of one message can fall
    /// on both sides of a commit, and `from` names only the last message
    /// before it (cameronsjo/cadence-hooks#1786).
    #[must_use]
    fn skipping(self, billed: &'a HashSet<String>) -> Self {
        Self {
            billed: Some(billed),
            ..self
        }
    }

    /// Feed one JSONL line (without trailing newline) at byte offset `0`.
    pub fn feed_line(&mut self, line: &str) {
        self.feed_line_at(line, 0);
    }

    /// Feed one JSONL line (without trailing newline) located at `line_offset`
    /// in the underlying transcript file.
    pub fn feed_line_at(&mut self, line: &str, line_offset: u64) {
        // Cheap byte-scan pre-filter (#96): before the marker, only pay for a
        // full JSON parse on a line that could BE the marker. This bounds the
        // O(transcript) parse to the tail past the marker — the hot-path cost
        // on every commit. A candidate is still fully parsed and accepted only
        // when it is an assistant message with id == marker, so a content
        // substring match never false-starts accumulation.
        if !self.started && !line.contains(self.marker) {
            return;
        }
        let Ok(parsed) = serde_json::from_str::<Line>(line) else {
            return;
        };
        let Some(m) = parsed.message else {
            return;
        };
        if m.role.as_deref() != Some("assistant") {
            return;
        }
        let (Some(id), Some(u)) = (m.id, m.usage) else {
            return;
        };
        let create_1h = u
            .cache_creation
            .as_ref()
            .map_or(0, |c| c.ephemeral_1h_input_tokens);
        self.record_assistant_usage(
            id,
            m.model,
            u.input_tokens,
            u.cache_creation_input_tokens,
            create_1h,
            u.cache_read_input_tokens,
            u.output_tokens,
            line_offset,
        );
    }

    /// Feed an already-parsed assistant message with usage. Used by the
    /// single-pass streaming scan+grade path so each line is deserialized once.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_assistant_usage(
        &mut self,
        id: String,
        model: Option<String>,
        input_tokens: u64,
        cache_creation_input_tokens: u64,
        create_1h: u64,
        cache_read_input_tokens: u64,
        output_tokens: u64,
        line_offset: u64,
    ) {
        if !self.started {
            if Some(id.as_str()) == self.from {
                self.started = true;
                self.marker_seen = true;
            }
            // The marker message itself is excluded from the sum.
            return;
        }

        // A locally-synthesized record (Code Mode writes many) is no model
        // call: it bills nothing and has no price, so a bucket for it would
        // add `<synthetic>` to `byModel` and a false gap to `unpricedModels`.
        // It still counts as scanned and still moves the marker: a second
        // commit in the same Code Mode turn has only synthetic records after
        // the first commit's marker, and `log-commit` writes no row for an
        // empty range.
        if model.as_deref() == Some(SYNTHETIC_MODEL) {
            self.messages_scanned += 1;
            self.last_id = Some(id);
            self.last_message_offset = Some(line_offset);
            return;
        }

        // A later line of the marker message repeats usage the previous range
        // already billed. Like a synthetic record, it still counts as scanned
        // and moves the marker, so a commit made there keeps its row.
        //
        // The previous range ended at the marker's LAST line (that is the
        // offset it recorded), so everything between an earlier marker line
        // and this one was billed there too. A scan from byte 0 starts at the
        // first marker line, so it starts over here
        // (#1711: lines `m1, m2, m1` with marker `m1` billed `m2` twice).
        //
        // Not when the scan resumed after that last line, nor when the billed
        // ids already leave out what was billed: a message between marker
        // lines is then new, and starting over would lose it (#1786).
        if !self.marker.is_empty() && id == self.marker {
            let billed_ids_cover_it = self.billed.is_some_and(|b| b.contains(&id));
            if !self.resumed
                && !billed_ids_cover_it
                && self.messages_scanned > 0
                && self.last_id.as_deref() != Some(self.marker)
            {
                self.tokens = Tokens::default();
                self.by_model.clear();
                self.counted.clear();
                self.messages_scanned = 0;
                self.last_model = None;
            }
            self.messages_scanned += 1;
            self.last_id = Some(id);
            if self.last_model.is_none() {
                self.last_model = model;
            }
            self.last_message_offset = Some(line_offset);
            return;
        }

        // A later line of a message some earlier commit row billed, handled as
        // the marker's own later lines are: scanned, moves the marker, adds no
        // tokens. Output that grew after the commit is not billed either, so
        // the commit rows can fall short of the session row, never pass it.
        if self.billed.is_some_and(|billed| billed.contains(&id)) {
            self.messages_scanned += 1;
            self.last_id = Some(id);
            if self.last_model.is_none() {
                self.last_model = model;
            }
            self.last_message_offset = Some(line_offset);
            return;
        }

        // A model priced by prompt size bills the whole request at the tier its
        // own prompt falls in, so the bucket is chosen from this message's
        // full prompt, read before the count-once deltas below (#1710).
        let prompt_tokens = input_tokens
            .saturating_add(cache_creation_input_tokens)
            .saturating_add(cache_read_input_tokens);

        // Count a message once. Its last line can carry more output tokens
        // than its first, so each field counts at its largest value. An empty
        // id names no message, so such lines add in full rather than merging
        // unrelated messages into one (#1711).
        let mut unnamed = Tokens::default();
        let seen = if id.is_empty() {
            &mut unnamed
        } else {
            self.counted.entry(id.clone()).or_default()
        };
        let grow = |seen: &mut u64, now: u64| {
            let more = now.saturating_sub(*seen);
            *seen = seen.saturating_add(more);
            more
        };
        let input_tokens = grow(&mut seen.input, input_tokens);
        let cache_creation_input_tokens = grow(&mut seen.cache_create, cache_creation_input_tokens);
        let create_1h = grow(&mut seen.cache_create_1h, create_1h);
        let cache_read_input_tokens = grow(&mut seen.cache_read, cache_read_input_tokens);
        let output_tokens = grow(&mut seen.output, output_tokens);

        // The scalar is the API's authoritative total; the sub-bucket is read
        // alongside it, never instead of it. Summing the named sub-buckets
        // would silently drop any future TTL the struct does not name out of
        // the ledger and out of the cost.
        // Saturating: a corrupt line near `u64::MAX` must not wrap the sum
        // in a release build (#1711).
        let add = |t: &mut Tokens| {
            t.input = t.input.saturating_add(input_tokens);
            t.cache_create = t.cache_create.saturating_add(cache_creation_input_tokens);
            t.cache_create_1h = t.cache_create_1h.saturating_add(create_1h);
            t.cache_read = t.cache_read.saturating_add(cache_read_input_tokens);
            t.output = t.output.saturating_add(output_tokens);
        };
        add(&mut self.tokens);
        let model_key = model.unwrap_or_else(|| "unknown".to_string());
        let bucket_key =
            crate::prices::tier_key(&model_key, prompt_tokens).unwrap_or_else(|| model_key.clone());
        add(self.by_model.entry(bucket_key).or_default());

        self.messages_scanned += 1;
        self.last_id = Some(id);
        self.last_model = Some(model_key);
        self.last_message_offset = Some(line_offset);
    }

    /// Finish scanning and return the aggregated [`ScanResult`], or `None` if
    /// the marker was not found or no assistant messages followed it.
    #[must_use]
    pub fn finish(self) -> Option<ScanResult> {
        self.finish_with_offset().map(|(result, _)| result)
    }

    /// Finish scanning and return both the [`ScanResult`] and the byte offset
    /// of the line containing `last_message_id`.
    #[must_use]
    pub fn finish_with_offset(self) -> Option<(ScanResult, u64)> {
        if !self.marker_seen || self.messages_scanned == 0 {
            // Marker predated this transcript, or nothing new since it — skip
            // rather than overcount (mirrors the bash "emit nothing" behavior).
            return None;
        }
        let result = ScanResult {
            tokens: self.tokens,
            last_message_id: self.last_id?,
            messages_scanned: self.messages_scanned,
            model: self.last_model.unwrap_or_else(|| "unknown".to_string()),
            by_model: self.by_model.into_iter().collect(),
        };
        Some((result, self.last_message_offset.unwrap_or(0)))
    }
}

/// True when `line` is an assistant message with `usage` and `id == expected_id`.
fn line_matches_marker(line: &str, expected_id: &str) -> bool {
    if !line.contains(expected_id) {
        return false;
    }
    let Ok(parsed) = serde_json::from_str::<Line>(line) else {
        return false;
    };
    let Some(m) = parsed.message else {
        return false;
    };
    m.usage.is_some()
        && m.role.as_deref() == Some("assistant")
        && m.id.as_deref() == Some(expected_id)
}

/// Sum token usage for assistant messages after `from` (exclusive).
///
/// - `from` is `None` or empty: scan from the start.
/// - `from` not found among scanned messages: returns `None` (the marker
///   predates this transcript — skip rather than overcount).
/// - No assistant messages in range: returns `None`. A range holding only
///   `<synthetic>` records is not empty: it returns zero tokens, so a commit
///   made later in the same Code Mode turn still gets its row.
pub fn scan_tokens(transcript: &str, from: Option<&str>) -> Option<ScanResult> {
    let mut scanner = TokenScanner::new(from);
    for line in transcript.lines() {
        scanner.feed_line(line);
    }
    scanner.finish()
}

/// Stream token usage from a [`BufRead`] starting at `initial_offset`,
/// returning both the [`ScanResult`] and the byte offset of the last scanned
/// assistant message's line.
pub fn scan_tokens_reader<R: BufRead>(
    reader: R,
    from: Option<&str>,
    initial_offset: u64,
) -> std::io::Result<Option<(ScanResult, u64)>> {
    scan_with(TokenScanner::new(from), reader, initial_offset).map(|read| read.result)
}

/// What one pass of a [`TokenScanner`] over a reader found.
struct ReaderScan {
    result: Option<(ScanResult, u64)>,
    /// The `from` marker was seen. A `None` result alone cannot tell "marker
    /// absent" from "marker seen, nothing after it", and the tail fallback
    /// must treat those two differently.
    marker_seen: bool,
    /// See [`FileScan::counted_ids`].
    counted_ids: Vec<String>,
}

fn scan_with<R: BufRead>(
    mut scanner: TokenScanner<'_>,
    mut reader: R,
    initial_offset: u64,
) -> std::io::Result<ReaderScan> {
    let mut buf = Vec::new();
    let mut pos = initial_offset;
    loop {
        buf.clear();
        let line_offset = pos;
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        pos += n as u64;
        // A line that is not valid UTF-8 cannot be a JSON record, so it is
        // skipped like any other malformed line. `read_line` would fail the
        // whole scan on it and drop the row (cameronsjo/cadence-hooks#1758).
        let Ok(text) = std::str::from_utf8(&buf) else {
            continue;
        };
        let line = text.trim_end_matches(['\r', '\n']);
        scanner.feed_line_at(line, line_offset);
    }
    Ok(ReaderScan {
        marker_seen: scanner.marker_seen,
        counted_ids: scanner.counted.keys().cloned().collect(),
        result: scanner.finish_with_offset(),
    })
}

/// What [`scan_tokens_file_capped`] read: the scan, and whether the file ran
/// past the cap so the scan covers only its first part.
#[derive(Debug)]
pub struct FileScan {
    pub result: Option<(ScanResult, u64)>,
    pub partial: bool,
    /// Ids of the messages `result` counts tokens for, in no order. A later
    /// scan passes them as `billed`.
    pub counted_ids: Vec<String>,
}

/// Stream token usage from a transcript file, seeking directly to `hint_offset`
/// when both `from` and `hint_offset` are provided and the line at
/// `hint_offset` is confirmed to be the `from` assistant message.
///
/// If the file was truncated, rewritten, or `hint_offset` does not point at
/// the expected `from` message line, rewinds to byte 0 and performs a full
/// streaming scan. Reads at most [`TRANSCRIPT_SCAN_MAX_BYTES`]; see
/// [`scan_tokens_file_capped`].
pub fn scan_tokens_file(
    path: &Path,
    from: Option<&str>,
    hint_offset: Option<u64>,
) -> std::io::Result<Option<(ScanResult, u64)>> {
    scan_tokens_file_capped(
        path,
        from,
        hint_offset,
        &HashSet::new(),
        TRANSCRIPT_SCAN_MAX_BYTES,
    )
    .map(|s| s.result)
}

/// [`scan_tokens_file`] with the read bounded to `max_bytes` from where the
/// scan starts (the verified marker line, or byte 0), and no tokens added for
/// the messages in `billed`.
///
/// The path must be a regular file: a FIFO, a device, a directory, or a
/// symlink to one is refused with an error before anything blocks
/// ([`open_transcript`]). Past the cap the scan stops at the last whole line
/// that fits and [`FileScan::partial`] is `true`; the result then covers the
/// messages read so far, and its offset lets the next scan resume there.
pub fn scan_tokens_file_capped(
    path: &Path,
    from: Option<&str>,
    hint_offset: Option<u64>,
    billed: &HashSet<String>,
    max_bytes: u64,
) -> std::io::Result<FileScan> {
    let mut file = open_transcript(path).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "transcript is not a regular file",
        )
    })?;
    if let (Some(marker), Some(offset)) = (from.filter(|m| !m.is_empty()), hint_offset) {
        let file_len = file.metadata()?.len();
        if offset < file_len {
            file.seek(SeekFrom::Start(offset))?;
            let mut reader = CappedLines::new(BufReader::new(&mut file), max_bytes);
            // Read bytes, not a String: a stale offset can start partway
            // through a multi-byte character, and `read_line` would return
            // `InvalidData` before the rewind below runs. A line that is not
            // valid UTF-8 cannot be the marker line, so it counts as stale.
            let mut raw = Vec::new();
            let n = reader.read_until(b'\n', &mut raw)?;
            let matched = n > 0
                && std::str::from_utf8(&raw).is_ok_and(|line| {
                    line_matches_marker(line.trim_end_matches(['\r', '\n']), marker)
                });
            if matched {
                // Verified the marker line at `offset`; stream only the tail.
                let read = scan_with(
                    TokenScanner::resumed(marker).skipping(billed),
                    &mut reader,
                    offset + n as u64,
                )?;
                return Ok(FileScan {
                    result: read.result,
                    partial: reader.truncated(),
                    counted_ids: read.counted_ids,
                });
            }
            // Hint was stale (file truncated/rewritten): rewind and scan from 0.
            drop(reader);
            file.seek(SeekFrom::Start(0))?;
        }
    }
    let mut reader = CappedLines::new(BufReader::new(&mut file), max_bytes);
    let read = scan_with(TokenScanner::new(from).skipping(billed), &mut reader, 0)?;
    let partial = reader.truncated();
    drop(reader);
    if let Some(marker) = from.filter(|m| !m.is_empty())
        && partial
        && read.result.is_none()
    {
        // The head window ended before the marker: it sits past the cap, so
        // a head-only scan would drop the commit's row with no trace.
        return scan_tail_for_marker(&mut file, marker, billed, max_bytes);
    }
    Ok(FileScan {
        result: read.result,
        partial,
        counted_ids: read.counted_ids,
    })
}

/// The fallback when a from-0 scan hit the cap before `marker`: scan the last
/// `max_bytes` of the file, starting at its first whole line.
///
/// - Marker inside that tail window: the range after it is read whole, so the
///   result is exact and not partial. With nothing after the marker that
///   result is `None`, the same as a short transcript, never the whole window.
/// - Marker in neither window: the range since it is larger than the cap (or
///   it predates this transcript). The tail window is priced from its first
///   whole line and marked partial, so the row reads as "at least this much"
///   instead of being dropped.
///
/// Offsets stay absolute, so the next commit can resume from this row.
fn scan_tail_for_marker(
    file: &mut std::fs::File,
    marker: &str,
    billed: &HashSet<String>,
    max_bytes: u64,
) -> std::io::Result<FileScan> {
    use std::io::Read as _;

    let len = file.metadata()?.len();
    let start = len.saturating_sub(max_bytes);
    // Find the first line that starts at or after `start`: when the byte
    // before `start` is a newline, `start` already begins a line; otherwise
    // the partial line up to the next newline is skipped.
    let mut base = start;
    if start > 0 {
        file.seek(SeekFrom::Start(start - 1))?;
        let mut prev = [0u8; 1];
        file.read_exact(&mut prev)?;
        if prev[0] != b'\n' {
            let mut reader = BufReader::new(&mut *file);
            let mut fragment = Vec::new();
            let skipped = (&mut reader)
                .take(max_bytes)
                .read_until(b'\n', &mut fragment)?;
            base = start + skipped as u64;
        }
    }

    file.seek(SeekFrom::Start(base))?;
    let mut reader = CappedLines::new(BufReader::new(&mut *file), max_bytes);
    let read = scan_with(
        TokenScanner::new(Some(marker)).skipping(billed),
        &mut reader,
        base,
    )?;
    if read.marker_seen {
        // Found in the tail: the range after it is exact, even when it is
        // empty (the marker is the newest message, so there is no row).
        return Ok(FileScan {
            result: read.result,
            partial: reader.truncated(),
            counted_ids: read.counted_ids,
        });
    }
    drop(reader);

    file.seek(SeekFrom::Start(base))?;
    let mut reader = CappedLines::new(BufReader::new(&mut *file), max_bytes);
    let read = scan_with(TokenScanner::new(None).skipping(billed), &mut reader, base)?;
    Ok(FileScan {
        result: read.result,
        partial: true,
        counted_ids: read.counted_ids,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two assistant messages with usage, plus a user line that must be ignored.
    fn fixture() -> String {
        [
            r#"{"type":"user","message":{"role":"user","content":"hi"}}"#,
            r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":2,"output_tokens":3}}}"#,
            r#"{"message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":20,"cache_creation_input_tokens":0,"cache_read_input_tokens":8,"output_tokens":4}}}"#,
        ]
        .join("\n")
    }

    #[test]
    fn cold_start_sums_all() {
        let result = scan_tokens(&fixture(), None).unwrap();
        assert_eq!(result.tokens.input, 30);
        assert_eq!(result.tokens.cache_create, 5);
        assert_eq!(result.tokens.cache_read, 10);
        assert_eq!(result.tokens.output, 7);
        assert_eq!(result.messages_scanned, 2);
        assert_eq!(result.last_message_id, "m2");
        assert_eq!(result.model, "claude-opus-4-7");
    }

    /// One message written as several lines, the way Claude Code writes one line
    /// per content block; the last line carries the final output count.
    fn repeated(id: &str, outputs: &[u64]) -> String {
        outputs
            .iter()
            .map(|out| {
                format!(
                    r#"{{"message":{{"id":"{id}","role":"assistant","model":"claude-opus-4-7","usage":{{"input_tokens":10,"cache_creation_input_tokens":6,"cache_creation":{{"ephemeral_1h_input_tokens":4}},"cache_read_input_tokens":100,"output_tokens":{out}}}}}}}"#
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_message_written_as_several_lines_counts_once() {
        let result = scan_tokens(&repeated("m1", &[1, 1, 7]), None).unwrap();
        let once = Tokens {
            input: 10,
            cache_create: 6,
            cache_create_1h: 4,
            cache_read: 100,
            output: 7,
        };
        assert_eq!(result.tokens, once);
        assert_eq!(result.by_model, vec![("claude-opus-4-7".to_string(), once)]);
    }

    #[test]
    fn a_haiku_5_5_prompt_over_the_bound_gets_its_own_bucket() {
        let line = |id: &str, input: u64, read: u64| {
            format!(
                r#"{{"message":{{"id":"{id}","role":"assistant","model":"claude-haiku-5-5","usage":{{"input_tokens":{input},"cache_read_input_tokens":{read},"output_tokens":10}}}}}}"#
            )
        };
        let transcript = [
            line("m1", 5_000, 95_000), // exactly at the bound: base tier
            line("m2", 5_000, 95_001), // one over: upper tier
            line("m2", 5_000, 95_001), // a repeat line stays in its tier
        ]
        .join("\n");
        let r = scan_tokens(&transcript, None).unwrap();
        let keys: Vec<&str> = r.by_model.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["claude-haiku-5-5", "claude-haiku-5-5@over-100000"]);
        assert_eq!(r.by_model[1].1.cache_read, 95_001);
        assert_eq!(
            r.model, "claude-haiku-5-5",
            "the row's model has no tier suffix"
        );
        let prices = crate::prices::Prices::embedded();
        let tiered = crate::compute_cost::compute_cost_by_model(&r.by_model, &prices);
        let flat = crate::compute_cost::compute_cost(&r.tokens, "claude-haiku-5-5", &prices);
        assert!(tiered > flat, "upper tier bills more: {tiered} vs {flat}");
    }

    #[test]
    fn a_smaller_or_interleaved_repeat_adds_nothing() {
        let transcript = [
            repeated("m1", &[7]),
            repeated("m2", &[5]),
            repeated("m1", &[3]),
        ]
        .join("\n");
        let result = scan_tokens(&transcript, None).unwrap();
        assert_eq!(result.tokens.output, 12);
        assert_eq!(result.tokens.cache_read, 200);
    }

    #[test]
    fn a_late_marker_line_starts_the_range_over() {
        // The previous range billed m1 and m2 and ended at the late m1 line,
        // so a scan from byte 0 must bill nothing, as the resume path does.
        let transcript = [
            repeated("m1", &[7]),
            repeated("m2", &[5]),
            repeated("m1", &[7]),
        ]
        .join("\n");
        let result = scan_tokens(&transcript, Some("m1")).expect("row kept at zero");
        assert_eq!(result.tokens, Tokens::default());
        assert!(result.by_model.is_empty(), "{:?}", result.by_model);
        assert_eq!(result.last_message_id, "m1");
    }

    #[test]
    fn messages_with_an_empty_id_each_add_in_full() {
        let transcript = [repeated("", &[5]), repeated("", &[5])].join("\n");
        let result = scan_tokens(&transcript, None).unwrap();
        assert_eq!(result.tokens.output, 10);
        assert_eq!(result.tokens.input, 20);
    }

    #[test]
    fn sums_saturate_instead_of_wrapping() {
        let big = format!(
            r#"{{"message":{{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{{"input_tokens":{max},"output_tokens":1}}}}}}
{{"message":{{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{{"input_tokens":{max},"output_tokens":1}}}}}}"#,
            max = u64::MAX
        );
        let result = scan_tokens(&big, None).unwrap();
        assert_eq!(result.tokens.input, u64::MAX);
        assert_eq!(result.by_model[0].1.input, u64::MAX);
    }

    #[test]
    fn later_lines_of_the_marker_message_are_not_billed_again() {
        let transcript = [repeated("m1", &[1, 1, 7]), repeated("m2", &[5])].join("\n");
        let result = scan_tokens(&transcript, Some("m1")).unwrap();
        assert_eq!(result.tokens.output, 5);
        assert_eq!(result.tokens.cache_read, 100);
        assert_eq!(result.last_message_id, "m2");
    }

    #[test]
    fn a_range_of_only_marker_lines_keeps_its_row_at_zero() {
        let result = scan_tokens(&repeated("m1", &[1, 7]), Some("m1")).unwrap();
        assert_eq!(result.tokens, Tokens::default());
        assert!(result.by_model.is_empty());
        assert_eq!(result.last_message_id, "m1");
        assert_eq!(result.model, "claude-opus-4-7");
    }

    #[test]
    fn resuming_at_the_marker_line_does_not_bill_its_later_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let first = repeated("m1", &[1]);
        let write = |rest: &[String]| {
            let text = std::iter::once(&first).chain(rest).cloned();
            std::fs::write(&path, text.collect::<Vec<_>>().join("\n") + "\n").unwrap();
        };
        let scan = |hint| scan_tokens_file(&path, Some("m1"), hint).unwrap().unwrap();

        write(&[repeated("m1", &[7]), repeated("m2", &[5])]);
        let (hinted, offset) = scan(Some(0));
        assert_eq!(hinted.tokens.output, 5);
        assert_eq!(hinted.tokens.cache_read, 100);
        assert_eq!(scan(None), (hinted, offset));

        // A commit made mid-message keeps its row, at zero tokens.
        write(&[repeated("m1", &[7])]);
        let (only_marker, offset) = scan(Some(0));
        assert_eq!(only_marker.tokens, Tokens::default());
        assert_eq!(only_marker.last_message_id, "m1");
        assert_eq!(scan(None), (only_marker, offset));
    }

    /// #1786: `m1` has lines on both sides of the commit whose marker is `m2`.
    #[test]
    fn a_billed_message_adds_no_tokens_and_still_moves_the_marker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let line = |id: &str, output: u64| {
            format!(
                r#"{{"message":{{"id":"{id}","role":"assistant","model":"claude-opus-4-7","usage":{{"input_tokens":10,"output_tokens":{output}}}}}}}"#
            ) + "\n"
        };
        let text = [line("m1", 1), line("m2", 1), line("m3", 1), line("m1", 9)].concat();
        std::fs::write(&path, &text).unwrap();
        let offset = line("m1", 1).len() as u64;
        let billed = HashSet::from(["m1".to_string(), "m2".to_string()]);
        // Resuming at the marker's offset and scanning from byte 0 agree.
        for hint in [Some(offset), None] {
            let scan = scan_tokens_file_capped(&path, Some("m2"), hint, &billed, u64::MAX).unwrap();
            let (result, end) = scan.result.unwrap();
            assert_eq!(result.tokens.input, 10, "only m3 counts");
            assert_eq!(result.tokens.output, 1, "m1's later output is not billed");
            assert_eq!(result.messages_scanned, 2);
            assert_eq!(result.last_message_id, "m1");
            assert_eq!(end, (text.len() - line("m1", 9).len()) as u64);
            assert_eq!(scan.counted_ids, ["m3"]);
        }
    }

    /// #1786: `m2` is new, so a later line of the marker `m1` must not drop it.
    #[test]
    fn a_new_message_before_a_late_marker_line_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let text = ["m1", "m2", "m1"].map(|id| repeated(id, &[7])).join("\n");
        std::fs::write(&path, text).unwrap();
        let billed = HashSet::from(["m1".to_string()]);
        for hint in [Some(0), None] {
            let scan = scan_tokens_file_capped(&path, Some("m1"), hint, &billed, u64::MAX).unwrap();
            assert_eq!(scan.result.unwrap().0.tokens.output, 7, "hint {hint:?}");
            assert_eq!(scan.counted_ids, ["m2"], "hint {hint:?}");
        }
    }

    #[test]
    fn from_marker_sums_remainder() {
        let result = scan_tokens(&fixture(), Some("m1")).unwrap();
        assert_eq!(result.tokens.input, 20);
        assert_eq!(result.messages_scanned, 1);
        assert_eq!(result.last_message_id, "m2");
    }

    #[test]
    fn marker_at_end_yields_none() {
        assert!(scan_tokens(&fixture(), Some("m2")).is_none());
    }

    #[test]
    fn marker_absent_yields_none() {
        // Marker not in transcript — skip rather than overcount from the start.
        assert!(scan_tokens(&fixture(), Some("nonexistent")).is_none());
    }

    #[test]
    fn empty_transcript_yields_none() {
        assert!(scan_tokens("", None).is_none());
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let transcript = [
            "garbage not json",
            r#"{"message":{"id":"m1","role":"assistant","model":"claude-haiku-4-5","usage":{"input_tokens":1,"output_tokens":1}}}"#,
        ]
        .join("\n");
        let result = scan_tokens(&transcript, None).unwrap();
        assert_eq!(result.messages_scanned, 1);
        assert_eq!(result.tokens.input, 1);
        // Absent cache fields default to zero.
        assert_eq!(result.tokens.cache_read, 0);
    }

    /// A line that is not valid UTF-8 is skipped, and the lines around it
    /// still count, with offsets that include its bytes (#1758).
    #[test]
    fn a_line_that_is_not_utf8_is_skipped() {
        let first = r#"{"message":{"id":"m1","role":"assistant","model":"claude-haiku-4-5","usage":{"input_tokens":1,"output_tokens":1}}}"#;
        let second = r#"{"message":{"id":"m2","role":"assistant","model":"claude-haiku-4-5","usage":{"input_tokens":2,"output_tokens":2}}}"#;
        let bad: &[u8] = b"{\"x\":\"\xff\xfe\"}";
        let mut bytes = Vec::new();
        bytes.extend_from_slice(first.as_bytes());
        bytes.push(b'\n');
        bytes.extend_from_slice(bad);
        bytes.push(b'\n');
        bytes.extend_from_slice(second.as_bytes());
        let (result, offset) = scan_tokens_reader(std::io::Cursor::new(&bytes), None, 0)
            .expect("a bad line does not fail the scan")
            .expect("both messages scanned");
        assert_eq!(result.messages_scanned, 2);
        assert_eq!(result.tokens.input, 3);
        assert_eq!(result.last_message_id, "m2");
        assert_eq!(offset, (first.len() + 1 + bad.len() + 1) as u64);
    }

    #[test]
    fn model_falls_back_to_unknown() {
        let transcript =
            r#"{"message":{"id":"m1","role":"assistant","usage":{"output_tokens":1}}}"#;
        let result = scan_tokens(transcript, None).unwrap();
        assert_eq!(result.model, "unknown");
    }

    // --- by_model bucket tests ---

    #[test]
    fn synthetic_records_add_no_tokens_or_bucket() {
        // Non-zero usage on purpose: the filter keys on the model string, not
        // on the record happening to carry zeros.
        let t = [
            r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":10,"output_tokens":3}}}"#,
            r#"{"message":{"id":"s1","role":"assistant","model":"<synthetic>","usage":{"input_tokens":500,"cache_read_input_tokens":7,"output_tokens":9}}}"#,
        ]
        .join("\n");
        let r = scan_tokens(&t, None).expect("the range is scanned");
        assert_eq!(r.by_model.len(), 1, "{:?}", r.by_model);
        assert_eq!(r.by_model[0].0, "claude-opus-4-7");
        assert_eq!(r.tokens.input, 10);
        assert_eq!(r.tokens.cache_read, 0);
        assert_eq!(r.tokens.output, 3);
        assert_eq!(r.model, "claude-opus-4-7");
        assert_eq!(r.messages_scanned, 2);
        assert_eq!(
            r.last_message_id, "s1",
            "a synthetic record still moves the marker"
        );
    }

    #[test]
    fn a_marker_on_a_synthetic_id_resolves() {
        let t = [
            r#"{"message":{"id":"s1","role":"assistant","model":"<synthetic>","usage":{"input_tokens":0}}}"#,
            r#"{"message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":4}}}"#,
        ]
        .join("\n");
        let r = scan_tokens(&t, Some("s1")).expect("marker found");
        assert_eq!(r.tokens.input, 4);
        assert_eq!(r.last_message_id, "m2");
    }

    /// Two commits in one Code Mode turn: after the first commit's marker the
    /// range holds only synthetic records, and it must still scan (zero
    /// tokens, no bucket) so `log-commit` writes the second row.
    #[test]
    fn a_range_of_only_synthetic_records_scans_as_zero() {
        let t = [
            r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":4}}}"#,
            r#"{"message":{"id":"s1","role":"assistant","model":"<synthetic>","usage":{"input_tokens":1}}}"#,
            r#"{"message":{"id":"s2","role":"assistant","model":"<synthetic>","usage":{"input_tokens":1}}}"#,
        ]
        .join("\n");
        let r = scan_tokens(&t, Some("s1")).expect("a synthetic-only range is not empty");
        assert_eq!(r.tokens, Tokens::default());
        assert!(r.by_model.is_empty(), "{:?}", r.by_model);
        assert_eq!(r.model, "unknown");
        assert_eq!(r.last_message_id, "s2");
    }

    /// Single-model range: by_model has exactly one entry matching the totals.
    #[test]
    fn single_model_by_model_has_one_bucket() {
        let result = scan_tokens(&fixture(), None).unwrap();
        assert_eq!(result.by_model.len(), 1);
        let (model, tokens) = &result.by_model[0];
        assert_eq!(model, "claude-opus-4-7");
        assert_eq!(tokens.input, 30);
        assert_eq!(tokens.cache_create, 5);
        assert_eq!(tokens.cache_read, 10);
        assert_eq!(tokens.output, 7);
    }

    /// Model-transition range: two buckets in deterministic (sorted) order.
    #[test]
    fn two_model_transition_by_model_has_two_buckets() {
        let transcript = [
            r#"{"message":{"id":"m1","role":"assistant","model":"claude-sonnet-4-5","usage":{"input_tokens":100,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":10}}}"#,
            r#"{"message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":200,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":20}}}"#,
        ]
        .join("\n");
        let result = scan_tokens(&transcript, None).unwrap();
        assert_eq!(result.by_model.len(), 2);
        // BTreeMap order: claude-opus-4-7 < claude-sonnet-4-5 lexicographically
        let (model0, tok0) = &result.by_model[0];
        let (model1, tok1) = &result.by_model[1];
        assert_eq!(model0, "claude-opus-4-7");
        assert_eq!(tok0.input, 200);
        assert_eq!(tok0.output, 20);
        assert_eq!(model1, "claude-sonnet-4-5");
        assert_eq!(tok1.input, 100);
        assert_eq!(tok1.output, 10);
        // Grand total still correct
        assert_eq!(result.tokens.input, 300);
        assert_eq!(result.tokens.output, 30);
    }

    /// Unknown-model messages produce an "unknown" bucket (but contribute $0 to cost).
    #[test]
    fn unknown_model_gets_own_bucket() {
        let transcript =
            r#"{"message":{"id":"m1","role":"assistant","usage":{"output_tokens":5}}}"#;
        let result = scan_tokens(transcript, None).unwrap();
        assert_eq!(result.by_model.len(), 1);
        let (model, tokens) = &result.by_model[0];
        assert_eq!(model, "unknown");
        assert_eq!(tokens.output, 5);
    }

    // --- 1-hour cache-creation sub-bucket (cadence-ecosystem#522) ---

    #[test]
    fn one_hour_sub_bucket_is_captured_without_disturbing_the_scalar() {
        // Every cache write in the sampled corpus lands in the 1h bucket, and
        // the scalar equals 5m + 1h.
        let transcript = r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-5","usage":{"input_tokens":4,"cache_creation_input_tokens":1000,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":1000},"cache_read_input_tokens":7,"output_tokens":2}}}"#;
        let r = scan_tokens(transcript, None).unwrap();
        assert_eq!(r.tokens.cache_create, 1000, "scalar is the grand total");
        assert_eq!(r.tokens.cache_create_1h, 1000);
        let (_, bucket) = &r.by_model[0];
        assert_eq!(bucket.cache_create, 1000, "per-model bucket tracks too");
        assert_eq!(bucket.cache_create_1h, 1000);
    }

    #[test]
    fn legacy_scalar_only_leaves_the_one_hour_bucket_at_zero() {
        // Transcripts predating `cache_creation` must price entirely at the
        // 5-minute rate, exactly as they do today.
        let r = scan_tokens(&fixture(), None).unwrap();
        assert_eq!(r.tokens.cache_create, 5);
        assert_eq!(r.tokens.cache_create_1h, 0);
    }

    #[test]
    fn scalar_exceeding_the_named_sub_buckets_is_still_counted_in_full() {
        // The guard for reading the scalar rather than summing sub-buckets: an
        // unnamed TTL (here, a hypothetical 1-day bucket) must not vanish from
        // the total. 900 = 1000 scalar - 100 named 1h.
        let transcript = r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-5","usage":{"cache_creation_input_tokens":1000,"cache_creation":{"ephemeral_5m_input_tokens":400,"ephemeral_1d_input_tokens":500,"ephemeral_1h_input_tokens":100},"output_tokens":1}}}"#;
        let r = scan_tokens(transcript, None).unwrap();
        assert_eq!(
            r.tokens.cache_create, 1000,
            "the unnamed 1d bucket must stay in the total"
        );
        assert_eq!(r.tokens.cache_create_1h, 100);
    }

    #[test]
    fn unexpected_cache_creation_shape_keeps_the_message_counted() {
        // A strict field would fail the whole line here, dropping the
        // authoritative scalar along with the 1h split — silent data loss in a
        // cost ledger. Only the split may be lost.
        for shape in [
            r#""not-an-object""#,
            "42",
            "[1,2,3]",
            r#"{"ephemeral_1h_input_tokens":"seventeen"}"#,
            r#"{"ephemeral_1h_input_tokens":-5}"#,
            r#"{"ephemeral_1h_input_tokens":1.5}"#,
            "null",
        ] {
            let transcript = format!(
                r#"{{"message":{{"id":"m1","role":"assistant","model":"claude-opus-5","usage":{{"input_tokens":9,"cache_creation_input_tokens":1000,"cache_creation":{shape},"output_tokens":2}}}}}}"#
            );
            let r = scan_tokens(&transcript, None)
                .unwrap_or_else(|| panic!("message must survive cache_creation={shape}"));
            assert_eq!(r.tokens.input, 9, "input survives {shape}");
            assert_eq!(r.tokens.cache_create, 1000, "scalar survives {shape}");
            assert_eq!(r.tokens.cache_create_1h, 0, "split degrades on {shape}");
        }
    }

    #[test]
    fn an_unparseable_marker_message_would_skip_the_whole_record() {
        // The control proving the test above measures something: scan_tokens
        // drops a line it cannot parse, and dropping the marker returns None —
        // which is why cache_creation must never be able to fail a line.
        let transcript = [
            r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-5","usage":{"input_tokens":1,"output_tokens":1}}}"#,
            "{ not json at all",
        ]
        .join("\n");
        assert!(
            scan_tokens(&transcript, Some("nonexistent-marker")).is_none(),
            "a dropped line takes its message out of the scan entirely"
        );
    }

    #[test]
    fn marker_substring_in_earlier_content_does_not_false_start() {
        // #96: a user line mentions "m1" before the real m1 assistant message.
        // The contains() pre-filter parses it but must reject it (not an
        // assistant message with id==m1), so only m2 is summed — not m1+m2.
        let transcript = [
            r#"{"type":"user","message":{"role":"user","content":"continue from m1"}}"#,
            r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-8","usage":{"input_tokens":10,"output_tokens":1}}}"#,
            r#"{"message":{"id":"m2","role":"assistant","model":"claude-opus-4-8","usage":{"input_tokens":20,"output_tokens":2}}}"#,
        ]
        .join("\n");
        let r = scan_tokens(&transcript, Some("m1")).unwrap();
        assert_eq!(
            r.tokens.input, 20,
            "m2 only; 30 would mean a false start on m1"
        );
        assert_eq!(r.messages_scanned, 1);
        assert_eq!(r.last_message_id, "m2");
    }

    #[test]
    fn scan_tokens_file_resumes_from_verified_byte_offset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transcript.jsonl");
        let line1 = r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":10,"output_tokens":1}}}"#;
        let line2 = r#"{"message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":20,"output_tokens":2}}}"#;
        let line3 = r#"{"message":{"id":"m3","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":30,"output_tokens":3}}}"#;
        std::fs::write(&path, format!("{line1}\n{line2}\n")).unwrap();

        let (first, offset) = scan_tokens_file(&path, None, None).unwrap().unwrap();
        assert_eq!(first.last_message_id, "m2");
        assert_eq!(offset, (line1.len() + 1) as u64);

        // Append m3 and resume directly from m2's byte offset.
        std::fs::write(&path, format!("{line1}\n{line2}\n{line3}\n")).unwrap();
        let (second, offset2) = scan_tokens_file(&path, Some("m2"), Some(offset))
            .unwrap()
            .unwrap();
        assert_eq!(second.tokens.input, 30);
        assert_eq!(second.messages_scanned, 1);
        assert_eq!(second.last_message_id, "m3");
        assert_eq!(offset2, (line1.len() + 1 + line2.len() + 1) as u64);

        // No new lines after m3 -> None even with a valid offset hint.
        assert!(
            scan_tokens_file(&path, Some("m3"), Some(offset2))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn scan_tokens_file_falls_back_when_offset_is_stale_or_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transcript.jsonl");
        let line1 = r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":10,"output_tokens":1}}}"#;
        let line2 = r#"{"message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":25,"output_tokens":4}}}"#;
        std::fs::write(&path, format!("{line1}\n{line2}\n")).unwrap();

        // Stale offset pointing into the middle of line1 must rewind and still find m1 -> m2.
        let (res, _) = scan_tokens_file(&path, Some("m1"), Some(5))
            .unwrap()
            .unwrap();
        assert_eq!(res.tokens.input, 25);
        assert_eq!(res.last_message_id, "m2");

        // Offset past EOF (truncated file) must rewind and still find m1 -> m2.
        let (res_eof, _) = scan_tokens_file(&path, Some("m1"), Some(999_999))
            .unwrap()
            .unwrap();
        assert_eq!(res_eof.tokens.input, 25);
        assert_eq!(res_eof.last_message_id, "m2");
    }

    #[test]
    fn scan_tokens_file_rewinds_when_offset_splits_a_multibyte_char() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transcript.jsonl");
        let line0 = r#"{"type":"user","message":{"role":"user","content":"price in €"}}"#;
        let line1 = r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":10,"output_tokens":1}}}"#;
        let line2 = r#"{"message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":25,"output_tokens":4}}}"#;
        std::fs::write(&path, format!("{line0}\n{line1}\n{line2}\n")).unwrap();

        // An offset one byte into the 3-byte euro sign is stale: the scan must
        // rewind and find m1 -> m2 instead of failing with InvalidData.
        let split = (line0.find('€').unwrap() + 1) as u64;
        let (res, _) = scan_tokens_file(&path, Some("m1"), Some(split))
            .unwrap()
            .unwrap();
        assert_eq!(res.tokens.input, 25);
        assert_eq!(res.last_message_id, "m2");
    }

    // --- bounded file scans (CAM-2973) ---

    #[test]
    fn scan_tokens_file_refuses_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(scan_tokens_file(dir.path(), None, None).is_err());
    }

    /// A FIFO with no writer would block a plain `File::open` forever.
    #[cfg(unix)]
    #[test]
    fn scan_tokens_file_refuses_a_fifo_promptly() {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("t.jsonl");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: c is a valid NUL-terminated path; mkfifo only creates a node.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(scan_tokens_file(&fifo, None, None).is_err());
        });
        let refused = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("scanning a FIFO must not block");
        assert!(refused);
    }

    #[test]
    fn scan_tokens_file_past_the_cap_is_partial() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let text = fixture();
        std::fs::write(&path, &text).unwrap();
        // The cap ends one byte into m2's line: m2 is dropped whole.
        let cap = (text.rfind('\n').unwrap() + 2) as u64;
        let scan = scan_tokens_file_capped(&path, None, None, &HashSet::new(), cap).unwrap();
        assert!(scan.partial);
        let (result, _) = scan.result.unwrap();
        assert_eq!(result.tokens.input, 10);
        assert_eq!(result.last_message_id, "m1");

        // The resume from a hint is capped from the marker line, too.
        let line1 = r#"{"message":{"id":"m1","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":10,"output_tokens":1}}}"#;
        let line2 = r#"{"message":{"id":"m2","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":20,"output_tokens":2}}}"#;
        let line3 = r#"{"message":{"id":"m3","role":"assistant","model":"claude-opus-4-7","usage":{"input_tokens":30,"output_tokens":3}}}"#;
        std::fs::write(&path, format!("{line1}\n{line2}\n{line3}\n")).unwrap();
        let cap = (line1.len() + 1 + line2.len() + 1) as u64;
        let resumed =
            scan_tokens_file_capped(&path, Some("m1"), Some(0), &HashSet::new(), cap).unwrap();
        assert!(resumed.partial);
        let (result, _) = resumed.result.unwrap();
        assert_eq!(result.tokens.input, 20, "m2 only; m3 is past the cap");
    }

    #[test]
    fn scan_tokens_file_of_a_normal_file_is_whole_and_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let text = fixture();
        std::fs::write(&path, &text).unwrap();
        let scan = scan_tokens_file_capped(
            &path,
            None,
            None,
            &HashSet::new(),
            TRANSCRIPT_SCAN_MAX_BYTES,
        )
        .unwrap();
        assert!(!scan.partial);
        let (result, _) = scan.result.unwrap();
        let in_memory = scan_tokens(&text, None).unwrap();
        assert_eq!(result.tokens.input, in_memory.tokens.input);
        assert_eq!(result.tokens.output, in_memory.tokens.output);
        assert_eq!(result.last_message_id, in_memory.last_message_id);
        assert_eq!(result.messages_scanned, in_memory.messages_scanned);
        // Exactly at the cap is whole as well.
        let exact =
            scan_tokens_file_capped(&path, None, None, &HashSet::new(), text.len() as u64).unwrap();
        assert!(!exact.partial);
    }

    /// Six equal-length lines `m1`..`m6`, so a cap of N lines lands on a line
    /// boundary.
    fn six_messages() -> (String, u64) {
        let lines: Vec<String> = (1..=6)
            .map(|i| {
                format!(
                    r#"{{"message":{{"id":"m{i}","role":"assistant","model":"claude-opus-4-7","usage":{{"input_tokens":{},"output_tokens":1}}}}}}"#,
                    i * 10
                )
            })
            .collect();
        let line_len = lines[0].len() as u64 + 1;
        assert!(lines.iter().all(|l| l.len() as u64 + 1 == line_len));
        (lines.join("\n") + "\n", line_len)
    }

    /// Review finding on #1885: with no usable hint, a marker past the cap
    /// must not drop the commit's row.
    #[test]
    fn a_marker_past_the_cap_is_found_in_the_tail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let (text, line) = six_messages();
        std::fs::write(&path, &text).unwrap();

        // Marker m5 sits in the last two lines; the range after it is m6.
        let scan =
            scan_tokens_file_capped(&path, Some("m5"), None, &HashSet::new(), 2 * line).unwrap();
        assert!(!scan.partial, "the range after the marker was read whole");
        let (result, offset) = scan.result.unwrap();
        assert_eq!(result.tokens.input, 60);
        assert_eq!(result.last_message_id, "m6");
        assert_eq!(offset, 5 * line, "offsets stay absolute");

        // Same with a cap that starts mid-line: the fragment is skipped.
        let scan = scan_tokens_file_capped(&path, Some("m5"), None, &HashSet::new(), 2 * line + 7)
            .unwrap();
        assert_eq!(scan.result.unwrap().0.tokens.input, 60);
    }

    #[test]
    fn a_marker_in_neither_window_prices_the_tail_as_partial() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let (text, line) = six_messages();
        std::fs::write(&path, &text).unwrap();

        // Marker m3: past the 2-line head window, before the 2-line tail.
        let scan =
            scan_tokens_file_capped(&path, Some("m3"), None, &HashSet::new(), 2 * line).unwrap();
        assert!(scan.partial);
        let (result, offset) = scan.result.unwrap();
        assert_eq!(result.tokens.input, 50 + 60, "the tail window, m5 and m6");
        assert_eq!(result.last_message_id, "m6");
        assert_eq!(offset, 5 * line);

        // Under the cap a missing marker still yields no row (unchanged).
        let whole = scan_tokens_file_capped(&path, Some("nope"), None, &HashSet::new(), 100 * line)
            .unwrap();
        assert!(whole.result.is_none());
        assert!(!whole.partial);
    }

    /// Review finding on #1885: a marker found as the LAST message of the
    /// tail window has an empty range after it; that must not bill the window.
    #[test]
    fn a_marker_ending_the_tail_window_bills_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let (text, line) = six_messages();
        std::fs::write(&path, &text).unwrap();

        let scan =
            scan_tokens_file_capped(&path, Some("m6"), None, &HashSet::new(), 2 * line).unwrap();
        assert!(scan.result.is_none(), "nothing after m6, so no row");
        assert!(!scan.partial);
    }
}
