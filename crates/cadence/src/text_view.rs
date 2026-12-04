//! The rendered view of a text: what a reader sees once terminal escape
//! sequences are dropped and backslash/percent line-break escapes are decoded.
//!
//! A term or token written right after `ESC[31m`, a charset-select escape
//! (`ESC(B`), a literal `\n`, or `%0A` glue has a word character in front of it
//! in the raw text (`m`, `B`, `n`, `A`), so a word-boundary match misses it,
//! while the rendered text starts the word cleanly. Scanners run on the text as
//! written and again on this view, mapping each view hit back to an original
//! offset (cameronsjo/cadence-hooks#1637, #1783).
//!
//! Single source of truth for both `redact_external_content` (via [`scan_view`])
//! and `redact_secret_output` (via [`strip_ansi_mapped`],
//! [`decode_escapes_mapped`], and [`decode_escape_at`]).

/// Maximum byte length of an OSC sequence (`ESC ] ... BEL/ST`) scanned before
/// treating it as unterminated.
const MAX_OSC_LEN: usize = 256;

/// Length in bytes of an ANSI/ECMA-48 escape sequence starting at `bytes[i]`
/// (which must be `0x1b`), or `None` if `bytes[i..]` does not begin a
/// recognized sequence.
///
/// Recognizes:
/// - CSI: `ESC [ <0x30..=0x3f>* <0x20..=0x2f>* <0x40..=0x7e>`
/// - OSC: `ESC ] <bytes without ESC or CR/LF, <= MAX_OSC_LEN> (BEL | ESC \)`
/// - nF (charset select, e.g. `ESC ( B`): `ESC <0x20..=0x2f>+ <0x30..=0x7e>`
/// - 2-byte Fe/Fp/Fs (e.g. `ESC =`, `ESC 7`, `ESC c`): `ESC <0x30..=0x7e>`
///
/// Every skipped sequence ends on an ASCII byte (`< 0x80`), so the caller's
/// cursor always lands on a valid UTF-8 char boundary.
pub(crate) fn escape_seq_len(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&0x1b) {
        return None;
    }
    let second = *bytes.get(i + 1)?;
    match second {
        // CSI: ESC [ params intermediates final
        b'[' => csi_seq_len(bytes, i),
        // OSC: ESC ] ... BEL (0x07) or ST (ESC \). Stops on any bare ESC or
        // CR/LF so adversarial repeated `ESC ]` stays strictly O(n).
        b']' => {
            let limit = (i + 2 + MAX_OSC_LEN).min(bytes.len());
            let mut j = i + 2;
            while j < limit {
                match bytes[j] {
                    0x07 => return Some(j + 1 - i),
                    0x1b if bytes.get(j + 1) == Some(&b'\\') => return Some(j + 2 - i),
                    0x1b | b'\n' | b'\r' => return None,
                    _ => j += 1,
                }
            }
            None
        }
        // nF: ESC <intermediate 0x20..=0x2f>+ <final 0x30..=0x7e> (e.g. `ESC ( B`)
        0x20..=0x2f => {
            let mut j = i + 2;
            while j < bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && (0x30..=0x7e).contains(&bytes[j]) {
                Some(j + 1 - i)
            } else {
                None
            }
        }
        // 2-byte Fe/Fp/Fs (excluding `[` and `]` handled above).
        0x30..=0x7e => Some(2),
        _ => None,
    }
}

/// Length in bytes of a CSI sequence (`ESC [ <0x30..=0x3f>* <0x20..=0x2f>*
/// <0x40..=0x7e>`) starting at `bytes[i]`, or `None` when `bytes[i..]` does
/// not begin one.
pub(crate) fn csi_seq_len(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&0x1b) || bytes.get(i + 1) != Some(&b'[') {
        return None;
    }
    let mut j = i + 2;
    while j < bytes.len() && (0x30..=0x3f).contains(&bytes[j]) {
        j += 1;
    }
    while j < bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {
        j += 1;
    }
    if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
        Some(j + 1 - i)
    } else {
        None
    }
}

/// Decode one backslash escape (`\n \r \t \" \\ \/`) or percent-encoded
/// whitespace/line-break (`%0A %0a %0D %0d %09`) starting at `bytes[i]`.
/// Returns `(decoded_char, consumed_bytes)`.
pub(crate) fn decode_escape_at(bytes: &[u8], i: usize) -> Option<(char, usize)> {
    match *bytes.get(i)? {
        b'\\' => match *bytes.get(i + 1)? {
            b'n' => Some(('\n', 2)),
            b'r' => Some(('\r', 2)),
            b't' => Some(('\t', 2)),
            b'"' => Some(('"', 2)),
            b'\\' => Some(('\\', 2)),
            b'/' => Some(('/', 2)),
            _ => None,
        },
        b'%' if bytes.get(i + 1) == Some(&b'0') => match *bytes.get(i + 2)? {
            b'a' | b'A' => Some(('\n', 3)),
            b'd' | b'D' => Some(('\r', 3)),
            b'9' => Some(('\t', 3)),
            _ => None,
        },
        _ => None,
    }
}

/// The rendered view of `text` and, for each view byte, the byte offset in
/// `text` it came from. `None` when the view would equal `text`.
///
/// Two passes, in order: ANSI escape sequences ([`escape_seq_len`]) are
/// removed, then backslash and percent line-break escapes
/// ([`decode_escape_at`]) are decoded. A text with none of `ESC`, `\`, or `%`
/// returns `None` without allocating, keeping the hot path cheap.
pub(crate) fn scan_view(text: &str) -> Option<(String, Vec<usize>)> {
    if !text.contains('\x1b') && !text.contains('\\') && !text.contains('%') {
        return None;
    }
    let (stripped, strip_map) = strip_mapped(text, false, escape_seq_len);
    let (view, decode_map) = decode_escapes_for_scan(&stripped);
    if view == text {
        return None;
    }
    let map = decode_map
        .into_iter()
        .map(|i| strip_map.get(i).copied().unwrap_or(text.len()))
        .collect();
    Some((view, map))
}

/// `src` with ANSI escape sequences removed, mapping every UTF-8 byte of a
/// kept char to that char's starting byte offset in `src` (for span-end
/// char-boundary mapping in `redact_secret_output`).
pub(crate) fn strip_ansi_mapped(src: &str) -> (String, Vec<usize>) {
    strip_mapped(src, true, escape_seq_len)
}

/// `src` with only CSI sequences removed (OSC payloads, charset selects and
/// 2-byte escapes kept), mapped like [`strip_ansi_mapped`]. The output masker
/// scans this view beside the full strip, because the full strip deletes OSC
/// payloads and can take a token's first byte as an escape's final byte.
pub(crate) fn strip_csi_mapped(src: &str) -> (String, Vec<usize>) {
    strip_mapped(src, true, csi_seq_len)
}

/// `src` with every escape sequence `seq_len` recognizes removed. When
/// `char_start_only` is true, every byte of a multi-byte char maps to the
/// char's start offset; otherwise bytes map 1-to-1 (`i..i + len`).
fn strip_mapped(
    src: &str,
    char_start_only: bool,
    seq_len: fn(&[u8], usize) -> Option<usize>,
) -> (String, Vec<usize>) {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut map = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = seq_len(bytes, i) {
            i += len;
            continue;
        }
        // Every skipped sequence ends on an ASCII byte, so `i` is a char boundary.
        let Some(c) = src.get(i..).and_then(|rest| rest.chars().next()) else {
            break;
        };
        out.push(c);
        if char_start_only {
            map.extend(std::iter::repeat_n(i, c.len_utf8()));
        } else {
            map.extend(i..i + c.len_utf8());
        }
        i += c.len_utf8();
    }
    (out, map)
}

/// `slice` with [`decode_escape_at`] escapes decoded, mapping every output byte
/// to `orig_at(k)` (the start offset of the source char or escape sequence),
/// for `redact_secret_output::unescape_window`.
pub(crate) fn decode_escapes_mapped(
    slice: &str,
    mut orig_at: impl FnMut(usize) -> usize,
) -> (String, Vec<usize>) {
    let bytes = slice.as_bytes();
    let mut out = String::with_capacity(slice.len());
    let mut map = Vec::with_capacity(slice.len());
    let mut i = 0;
    while i < bytes.len() {
        let origin = orig_at(i);
        if let Some((d, len)) = decode_escape_at(bytes, i) {
            out.push(d);
            map.push(origin);
            i += len;
            continue;
        }
        let Some(c) = slice.get(i..).and_then(|rest| rest.chars().next()) else {
            break;
        };
        out.push(c);
        map.extend(std::iter::repeat_n(origin, c.len_utf8()));
        i += c.len_utf8();
    }
    (out, map)
}

/// `src` with [`decode_escape_at`] escapes decoded, and each output byte's
/// offset in `src`. A decoded backslash char maps to the byte after its
/// backslash, where the raw text has the same char for `\" \\ \/`, so a hit
/// both passes find gets one offset.
fn decode_escapes_for_scan(src: &str) -> (String, Vec<usize>) {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut map = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some((d, len)) = decode_escape_at(bytes, i) {
            out.push(d);
            let mapped = if bytes[i] == b'\\' { i + 1 } else { i };
            map.push(mapped);
            i += len;
            continue;
        }
        let Some(c) = src.get(i..).and_then(|rest| rest.chars().next()) else {
            break;
        };
        out.push(c);
        map.extend(i..i + c.len_utf8());
        i += c.len_utf8();
    }
    (out, map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_has_no_view() {
        assert!(scan_view("plain text, no escapes").is_none());
    }

    #[test]
    fn unchanged_backslash_has_no_view() {
        // `\q` is not a decoded escape, so the view equals the input.
        assert!(scan_view(r"a\qb").is_none());
    }

    #[test]
    fn strips_sgr_and_maps_offsets() {
        let text = "\x1b[1;31macme\x1b[0m";
        let (view, map) = scan_view(text).expect("view");
        assert_eq!(view, "acme");
        assert_eq!(map[0], text.find("acme").unwrap());
        assert_eq!(map.len(), view.len());
    }

    #[test]
    fn decodes_escapes_and_maps_past_the_backslash() {
        let text = r"x\nacme";
        let (view, map) = scan_view(text).expect("view");
        assert_eq!(view, "x\nacme");
        assert_eq!(map[1], 2);
        assert_eq!(map[2], text.find("acme").unwrap());
    }

    #[test]
    fn multibyte_chars_map_byte_for_byte() {
        let text = "\x1b[1m\u{e9}acme";
        let (view, map) = scan_view(text).expect("view");
        assert_eq!(view, "\u{e9}acme");
        assert_eq!(map.len(), view.len());
        assert_eq!(map[view.find("acme").unwrap()], text.find("acme").unwrap());
    }

    #[test]
    fn strips_non_csi_charset_osc_and_two_byte_escapes() {
        // Charset-select `ESC ( B` (#1783).
        let charset = "\x1b(Bacme\x1b)0";
        let (view, map) = scan_view(charset).expect("charset view");
        assert_eq!(view, "acme");
        assert_eq!(map[0], charset.find("acme").unwrap());

        // OSC hyperlink with BEL and ST (`ESC \`).
        let osc_bel = "\x1b]8;;https://example.com\x07acme\x1b]8;;\x07";
        let (view, map) = scan_view(osc_bel).expect("osc bel view");
        assert_eq!(view, "acme");
        assert_eq!(map[0], osc_bel.find("acme").unwrap());

        let osc_st = "\x1b]0;title\x1b\\acme";
        let (view, map) = scan_view(osc_st).expect("osc st view");
        assert_eq!(view, "acme");
        assert_eq!(map[0], osc_st.find("acme").unwrap());

        // Unterminated OSC must not swallow the rest of the text.
        let osc_unterm = "\x1b]0;unterminated\nacme";
        assert!(scan_view(osc_unterm).is_none());

        // 2-byte escape (`ESC =`).
        let two_byte = "\x1b=acme";
        let (view, map) = scan_view(two_byte).expect("2-byte view");
        assert_eq!(view, "acme");
        assert_eq!(map[0], two_byte.find("acme").unwrap());
    }

    #[test]
    fn decodes_percent_line_break_escapes_and_leaves_plain_percent_alone() {
        let text = "foo%0Aacme%0dbar%09baz";
        let (view, map) = scan_view(text).expect("percent view");
        assert_eq!(view, "foo\nacme\rbar\tbaz");
        assert_eq!(map[view.find("acme").unwrap()], text.find("acme").unwrap());
        assert_eq!(map[3], 3); // `%0A` maps to `%`

        // Unrelated percent sequences produce no view.
        assert!(scan_view("100% done %20 %s").is_none());
    }
}
