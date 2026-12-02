//! The rendered view of a text: what a reader sees once terminal colour codes
//! are dropped and JSON/C backslash escapes are decoded.
//!
//! A term or token written right after `ESC[31m` or a literal `\n` has a word
//! character in front of it in the raw text (`m`, `n`), so a word-boundary
//! match misses it, while the rendered text starts the word cleanly. Scanners
//! run on the text as written and again on this view, mapping each view hit
//! back to an original offset (cameronsjo/cadence-hooks#1637).

/// The rendered view of `text` and, for each view byte, the byte offset in
/// `text` it came from. `None` when the view would equal `text`.
///
/// Two passes, in order: ANSI CSI sequences (`ESC [ params intermediates
/// final`) are removed, then `\n \r \t \" \\ \/` are decoded. The byte rules
/// match `redact_secret_output`'s `strip_ansi` and `unescape_window`.
/// A text with neither ESC nor a backslash returns `None` without allocating,
/// which keeps the hot path cheap.
pub(crate) fn scan_view(text: &str) -> Option<(String, Vec<usize>)> {
    if !text.contains('\x1b') && !text.contains('\\') {
        return None;
    }
    let (stripped, strip_map) = strip_csi(text);
    let (view, decode_map) = decode_escapes(&stripped);
    if view == text {
        return None;
    }
    let map = decode_map
        .into_iter()
        .map(|i| strip_map.get(i).copied().unwrap_or(text.len()))
        .collect();
    Some((view, map))
}

/// `src` with CSI sequences removed, and each kept byte's offset in `src`.
fn strip_csi(src: &str) -> (String, Vec<usize>) {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut map = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            let mut j = i + 2;
            while j < bytes.len() && (0x30..=0x3f).contains(&bytes[j]) {
                j += 1;
            }
            while j < bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {
                i = j + 1;
                continue;
            }
        }
        // Only ASCII bytes are ever skipped, so `i` is a char boundary.
        let Some(c) = src.get(i..).and_then(|rest| rest.chars().next()) else {
            break;
        };
        out.push(c);
        map.extend(i..i + c.len_utf8());
        i += c.len_utf8();
    }
    (out, map)
}

/// `src` with `\n \r \t \" \\ \/` decoded, and each output byte's offset in
/// `src`. A decoded char maps to the byte after its backslash, where the raw
/// text has the same char for `\" \\ \/`, so a hit both passes find gets one
/// offset.
fn decode_escapes(src: &str) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(src.len());
    let mut map = Vec::with_capacity(src.len());
    let mut chars = src.char_indices().peekable();
    while let Some((k, c)) = chars.next() {
        if c == '\\'
            && let Some(&(nk, next)) = chars.peek()
        {
            let decoded = match next {
                'n' => Some('\n'),
                'r' => Some('\r'),
                't' => Some('\t'),
                '"' => Some('"'),
                '\\' => Some('\\'),
                '/' => Some('/'),
                _ => None,
            };
            if let Some(d) = decoded {
                chars.next();
                out.push(d);
                map.push(nk);
                continue;
            }
        }
        out.push(c);
        map.extend(k..k + c.len_utf8());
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
}
