//! `cadence-hooks metrics price` — price one finished transcript.
//!
//! A CLI action, not a hook. It reuses the pieces `log_session` writes
//! `sessions.jsonl` with — [`scan_transcript`], [`compute_cost_by_model`] and
//! [`UsageScan::priced_breakdown`] — so the printed `costUsd` and `byModel`
//! are the figures a `sessions.jsonl` row for the same transcript carries.
//! There is no pricing logic here.
//!
//! It fails closed: an unreadable transcript, one that is not a regular file
//! or is over [`MAX_TRANSCRIPT_BYTES`], or a named price table that cannot be
//! read or parsed, exits 1 with the reason on stderr rather than printing a
//! cost. A drain worker can influence the transcript path forgectl passes, so
//! a FIFO or `/dev/zero` must not hang or exhaust the caller.

use crate::common::display_safe;
use crate::compute_cost::compute_cost_by_model;
use crate::prices::Prices;
use crate::transcript::{TranscriptScan, scan_transcript};
use serde_json::{Value, json};
use std::io::Read;

/// The largest transcript `metrics price` reads.
pub const MAX_TRANSCRIPT_BYTES: u64 = 512 * 1024 * 1024;

/// Reads `path` as UTF-8 through [`read_capped`]. One bad byte refuses the
/// whole file: this is for a document that must be whole, such as a price
/// table. A transcript goes through [`read_transcript`].
pub(crate) fn read_document(path: &str, cap: u64) -> Result<String, String> {
    String::from_utf8(read_capped(path, cap)?)
        .map_err(|_| format!("cannot read {path:?}: not valid UTF-8"))
}

/// Reads a transcript through [`read_capped`], without the lines that are not
/// UTF-8 ([`drop_undecodable_lines`]).
fn read_transcript(path: &str, cap: u64) -> Result<String, String> {
    read_capped(path, cap).map(drop_undecodable_lines)
}

/// Decode transcript bytes, dropping each line that is not valid UTF-8. Such a
/// line cannot be a JSON record, and the streaming scans skip it too, so
/// `metrics price` and `metrics grade` agree with the `sessions.jsonl` row
/// (cameronsjo/cadence-hooks#1758).
pub(crate) fn drop_undecodable_lines(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| {
        e.as_bytes()
            .split_inclusive(|&b| b == b'\n')
            .filter_map(|line| std::str::from_utf8(line).ok())
            .collect()
    })
}

/// Reads `path`, refusing anything that is not a regular file once symlinks
/// are followed, and anything over `cap` bytes. The file is opened first
/// (non-blocking on Unix, so a FIFO cannot block the open) and the type is
/// checked on the open handle, so the check and the read see one file.
fn read_capped(path: &str, cap: u64) -> Result<Vec<u8>, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot read {path:?}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {path:?}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path:?} is not a regular file"));
    }
    let mut contents = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut contents)
        .map_err(|e| format!("cannot read {path:?}: {e}"))?;
    if contents.len() as u64 > cap {
        return Err(format!("{path:?} is over the {cap}-byte limit"));
    }
    Ok(contents)
}

/// The `{costUsd, byModel, unpricedModels}` object for one transcript string.
///
/// `Err` carries a reason when the transcript has a usage schema that cannot
/// be priced. A transcript with no usage records prices to `$0` with empty
/// lists: readable, just empty.
pub fn price_json(transcript: &str, prices: &Prices) -> Result<Value, String> {
    match scan_transcript(transcript, None) {
        TranscriptScan::Usage(usage) => {
            let (mut by_model, unpriced) = usage.priced_breakdown(prices);
            // Model strings come from the transcript. JSON escapes them, but
            // `jq -r` decodes ESC and bidi characters straight onto the
            // terminal, so strip them here. Pricing already ran on the raw name.
            for entry in &mut by_model {
                if let Some(model) = entry["model"].as_str() {
                    entry["model"] = json!(display_safe(model));
                }
            }
            let unpriced: Vec<String> = unpriced.into_iter().map(display_safe).collect();
            Ok(json!({
                "costUsd": compute_cost_by_model(&usage.scan.by_model, prices),
                "byModel": by_model,
                "unpricedModels": unpriced,
            }))
        }
        TranscriptScan::Diagnostic(d) => Err(format!(
            "transcript usage cannot be priced ({} {}: {})",
            d.harness, d.source_format, d.code
        )),
        TranscriptScan::Empty => Ok(json!({
            "costUsd": 0.0,
            "byModel": [],
            "unpricedModels": [],
        })),
    }
}

/// Entry point for `metrics price`. Returns the process exit code: 0 on a
/// readable transcript (unpriced models included), 1 on one it cannot read or
/// price. Usage errors (exit 2) are clap's.
pub fn run_price(transcript: &str, prices_path: Option<&str>) -> u8 {
    let contents = match read_transcript(transcript, MAX_TRANSCRIPT_BYTES) {
        Ok(c) => c,
        Err(reason) => {
            eprintln!("metrics price: {reason}");
            return 1;
        }
    };
    let prices = match Prices::load_strict(prices_path) {
        Ok(p) => p,
        Err(reason) => {
            eprintln!("metrics price: {reason}");
            return 1;
        }
    };
    match price_json(&contents, &prices) {
        Ok(v) => {
            cadence_hooks_core::outln!("{v}");
            0
        }
        Err(reason) => {
            eprintln!("metrics price: {reason}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two models, a 1h cache write on the first, and one model the table
    /// does not know. Message ids differ so the scan counts each.
    const TRANSCRIPT: &str = concat!(
        r#"{"type":"assistant","message":{"id":"m1","role":"assistant","model":"claude-opus-5","usage":{"input_tokens":1000000,"cache_creation_input_tokens":1000000,"cache_creation":{"ephemeral_1h_input_tokens":400000},"cache_read_input_tokens":2000000,"output_tokens":100000}}}"#,
        "\n",
        r#"{"type":"assistant","message":{"id":"m2","role":"assistant","model":"claude-sonnet-5","usage":{"input_tokens":500000,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":50000}}}"#,
        "\n",
        r#"{"type":"assistant","message":{"id":"m3","role":"assistant","model":"no-such-model-9","usage":{"input_tokens":10,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":10}}}"#,
    );

    /// Hand-computed from `prices.json`:
    /// opus-5: 1M x 5.00 + 600k x 6.25 + 400k x 10.00 + 2M x 0.50 + 100k x 25.00
    ///       = 5 + 3.75 + 4 + 1 + 2.5 = 16.25
    /// sonnet-5: 500k x 2.00 + 50k x 10.00 = 1 + 0.5 = 1.5
    const EXPECTED_USD: f64 = 17.75;

    #[test]
    fn matches_the_table_by_hand() {
        let v = price_json(TRANSCRIPT, &Prices::embedded()).unwrap();
        let cost = v["costUsd"].as_f64().unwrap();
        assert!((cost - EXPECTED_USD).abs() < 0.01, "got {cost}");
        assert_eq!(v["unpricedModels"], json!(["no-such-model-9"]));
        assert_eq!(v["byModel"].as_array().unwrap().len(), 3);
        assert_eq!(v["byModel"][0]["tokens"]["cacheCreate1h"], 400_000);
    }

    #[test]
    fn a_capped_read_refuses_an_oversized_or_non_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        std::fs::write(&path, "0123456789").unwrap();
        let p = path.to_str().unwrap();
        assert_eq!(read_transcript(p, 10).unwrap(), "0123456789");
        assert!(read_transcript(p, 9).unwrap_err().contains("limit"));
        let d = dir.path().to_str().unwrap();
        assert!(read_transcript(d, 10).is_err());
    }

    /// One line that is not UTF-8 costs that line, not the whole price (#1758).
    #[test]
    fn a_line_that_is_not_utf8_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let p = path.to_str().unwrap();
        let (first, rest) = TRANSCRIPT.split_once('\n').unwrap();
        let mut bytes = format!("{first}\n").into_bytes();
        bytes.extend_from_slice(b"\xff\xfe torn\n");
        bytes.extend_from_slice(rest.as_bytes());
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(read_transcript(p, 10_000).unwrap(), TRANSCRIPT);
        // The cap counts the file's bytes, the skipped line's included.
        let len = bytes.len() as u64;
        assert!(read_transcript(p, len).is_ok());
        assert!(read_transcript(p, len - 1).unwrap_err().contains("limit"));
        // A price table is one document, so it is still refused whole.
        assert!(read_document(p, 10_000).unwrap_err().contains("UTF-8"));
    }

    /// Exactly `cap` bytes is accepted, `cap + 1` refused. Removing
    /// `take(cap + 1)` leaves this green: the later length check still
    /// refuses `cap + 1`, so `take` only bounds memory, which a small file
    /// cannot observe.
    #[test]
    fn the_cap_boundary_is_exact() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let p = path.to_str().unwrap();
        std::fs::write(&path, "a".repeat(64)).unwrap();
        assert_eq!(read_transcript(p, 64).unwrap().len(), 64);
        std::fs::write(&path, "a".repeat(65)).unwrap();
        assert!(read_transcript(p, 64).unwrap_err().contains("limit"));
    }

    /// A FIFO with no writer is refused at once rather than blocking.
    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: c is a valid NUL-terminated path; mkfifo only creates a node.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let err = read_transcript(path.to_str().unwrap(), 10).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn control_and_bidi_characters_in_model_names_are_stripped() {
        let transcript = r#"{"type":"assistant","message":{"id":"m1","role":"assistant","model":"evil\u001b[31m\u202emodel","usage":{"input_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":1}}}"#;
        let v = price_json(transcript, &Prices::embedded()).unwrap();
        assert_eq!(v["byModel"][0]["model"], "evil[31mmodel");
        assert_eq!(v["unpricedModels"], json!(["evil[31mmodel"]));
        assert!(!v.to_string().contains("\\u001b"));
    }

    #[test]
    fn an_empty_transcript_prices_to_zero() {
        let v = price_json("", &Prices::embedded()).unwrap();
        assert_eq!(v["costUsd"], 0.0);
        assert_eq!(v["byModel"], json!([]));
        assert_eq!(v["unpricedModels"], json!([]));
    }
}
