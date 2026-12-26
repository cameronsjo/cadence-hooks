//! Mask secret values in Bash output before they reach the model and the
//! transcript (cameronsjo/cadence-hooks#776). PostToolUse, `Bash` only.
//!
//! **The incidents.** Legitimate commands printed live secrets as collateral:
//! `sops -d … | grep -A3 unifi` (the operator wanted to know a key existed),
//! and `docker inspect <c> --format '{{range .Config.Env}}{{println .}}{{end}}'
//! | grep -i HOMEPAGE` (one non-secret config value was wanted; a secret one
//! rode along). Once a value is in the transcript it is in the JSONL on disk
//! and every compaction summary.
//!
//! **Mechanism.** The hook returns `hookSpecificOutput.updatedToolOutput` with
//! the **full** Bash output object `{stdout, stderr, interrupted, isImage}`.
//! Probed on Claude Code 2.1.285 with a made-up canary: the replacement reaches
//! both the model-facing `tool_result` and the persisted `toolUseResult` in the
//! session JSONL, and the raw output is written nowhere in the session. A
//! wrong shape (or `updatedMCPToolOutput`) is silently ignored and the raw
//! output is used, so the shape here must stay exactly that object.
//!
//! **Policy: name strength decides, not value shape.** A miss leaks a secret
//! that cannot be recalled, so a STRONG name (`password`, `passwd`, `pwd`,
//! `passphrase`, `secret`, `token`, `apikey`/`api_key`, `access_key`,
//! `secret_key`, `private_key`, `credential(s)`, `auth_token`, `cookie`, and the
//! `Authorization`/`Proxy-Authorization`/`X-Api-Key`/`X-Auth-Token` headers)
//! masks ANY value in every form — colon, `=`, quoted, JSON, table row,
//! `.netrc` — except booleans/null, obvious placeholders (`***`, `<redacted>`,
//! `[REDACTED]`, `(sensitive value)`, `gho_****`, `Bearer <token>`) and
//! `$VAR`/`${VAR}` references. The unquoted colon form additionally spares a
//! short closed set of prose words (`password: required`, `token: expired`)
//! and type annotations (`password: String,`, `token: Option<String>`). A WEAK
//! name (`…_key`, `auth`, `db_pass`) needs a credential-shaped value in the
//! prose-shaped forms ([`secret_like`]). A bare `PASS`/`FAIL` is a test
//! runner's status word, and `Token expired` (a name, a space, a word, at the
//! start of a line outside a `.netrc`/vault table) is prose, not a pair. A
//! bare `pass:` after an ordinary word on its line (`one record per pass: x`)
//! masks its unquoted value only when the value's first word looks like a
//! credential ([`pass_key_position`], [`first_word`], [`secret_like`]). A
//! corpus test holds everyday output (test runners, builds, git over code,
//! listings, error prose) at zero masks.
//!
//! **Views.** Every detector runs on the output with ANSI CSI sequences
//! removed (`grep --color`, coloured logs), and again on windows around each
//! backslash (bounded by the line and 4 KiB either side) with JSON/C escapes
//! decoded (`\n`, `\t`, `\r`, `\"`, `\\`, `\/`), so a key or token inside a
//! JSON string (`kubectl logs`, JSONL, `gh api` bodies, escaped nested JSON) is
//! seen as if printed raw — without re-scanning a whole 5 MB output because
//! one byte of it was a backslash. Each span maps back to the original bytes
//! and ends after the original char its last byte came from, so a colour reset
//! right after a masked value is kept.
//!
//! **What is masked**, each value replaced in place and every other byte kept:
//! 1. **Credential tokens**, by grammar — the shared `credential_scan`
//!    grammar ([`credential_scan::direct_spans`]), with its left-boundary gate
//!    relaxed and JWTs added (see that function).
//! 2. **Private keys**: from any `-----BEGIN … PRIVATE KEY-----` (PEM, OpenSSH,
//!    PGP `PRIVATE KEY BLOCK`) to the next matching `-----END …-----`, or to
//!    the end of the stream when there is none — armor headers, blank lines and
//!    colour codes included. An END with no BEGIN before it in the same stream
//!    (a key split across stdout and stderr, or cut off at the top) masks from
//!    the stream start to that END. stdout and stderr are handled separately.
//! 3. **URL credentials**: the password in any `scheme://user:pass@host`,
//!    the value of a signature query parameter (`sig`, `signature`,
//!    `X-Amz-Signature`, `X-Goog-Signature`, `x-oss-signature`), and the
//!    secret segment of a Slack, Discord, Teams, Zapier or Mattermost webhook
//!    URL (#1759, #2010).
//! 4. **Secret-named values** — name-keyed. The value is masked when the NAME
//!    is secret-shaped ([`is_secret_name`], matched by `_`/`-`/`.`/camelCase
//!    segment — not `secret_patterns::is_secret_shaped_var_name`, whose bare
//!    substring match is cheap for a nudge and wrong for a mutation). Forms:
//!    `NAME=value` and `name: value`/`name:value` at a line start (masked to
//!    end of line) or mid-line (to the next whitespace or closing quote), YAML
//!    block scalars (`password: |`), `"name": "value"`/number (JSON, pretty or
//!    minified), `"NAME=value"` in a JSON string (`docker inspect` env arrays),
//!    k8s/ECS `name: X` + `value: V` pairs, `--password=V`/`--token V` flags,
//!    `name    value` table rows (vault `kv get`) and `.netrc` `password V`.
//!    A key glued to a grep prefix (`path:3:password: x`), a diff marker
//!    (`+password: x`) or markdown emphasis (`**Password:** x`) is read as a
//!    key after a label ([`glued_spans`]). Cookie values are masked whatever
//!    the cookie is called (`theme=dark` included): a session cookie is a
//!    credential, and readability loses to that. XML too: an element named as
//!    a secret (`<password>V</password>`), and the value a secret-named
//!    `key`/`name` attribute or `<name>`/`<key>` element points at
//!    ([`xml_spans`], #1759).
//!
//! **Deliberately left alone:** names whose last segment is metadata
//! (`KEY_ID`, `secretName`, `PASSWORD_FILE`), a bare `key` (key/value
//! listings), `key` qualified as a non-secret (`primary_key`, `public_key`),
//! token counters (`max_tokens`); a bare unnamed value (`security
//! find-generic-password -w`, `kubectl … -o jsonpath`), which is what the
//! PreToolUse `guard-secret-dump` Ask backstop exists for; split token forms.
//!
//! **Output contract.** `updatedToolOutput` is emitted only when something was
//! actually masked — never an identity rewrite, which would race a sibling
//! hook's real rewrite last-write-wins. Image output is never touched. Any
//! doubt about a span (a non-char-boundary offset) abandons the rewrite: the
//! failure mode is "no change", never corrupted output. Every pass is linear in
//! the output size (every 5 MB adversarial shape measured at 0.37 s CPU or
//! less in a release build).
//!
//! **Escape:** `CADENCE_ALLOW_SECRET_OUTPUT` (truthy) passes output through
//! unmasked and records a bypass row, like `CADENCE_ALLOW_SOPS_DECRYPT`. The
//! issue's `dismiss-*` snooze is intentionally not built: a snooze the session
//! itself can arm from Bash would let the model unmask the very values this
//! exists to keep from it; an env switch has to be set by the operator before
//! the session starts.
//!
//! **Residuals — what this hook cannot close:**
//! - **Other tools are not covered.** Output read back through `BashOutput`, a
//!   background task's `Monitor`, or `Read` of a file the command wrote never
//!   passes through this Bash-matcher hook and is not masked.
//! - OpenTelemetry tool spans and analytics events capture the original
//!   output *before* hooks run (Claude Code hooks docs).
//! - A hook failure or timeout leaves the raw output in place (fail open).
//! - The hook itself receives the raw output on stdin (by design).
//! - The compaction path was not probed; the JSONL and model-facing
//!   `tool_result` were. Very large rewrites, and a rewrite carried beside a
//!   `decision: "block"` from a grouped sibling, are unprobed.
//! - A payload Claude Code cannot deliver as valid JSON (a lone surrogate)
//!   fails the parse, and the raw output stands.
//! - A token printed in an encoded form (base64 of a `ghp_…`), and names
//!   spelled with non-ASCII letters (`PASSWÖRD=…`), are not recognized.
//! - Anything the model reconstructs from the command text itself.

use crate::credential_scan::{self, PEM_END_RE, PEM_KIND};
use crate::text_view::strip_ansi_mapped;
use cadence_hooks_core::display::is_invisible_or_control;
use cadence_hooks_core::worktree::is_truthy;
use cadence_hooks_core::{BypassProvenance, Check, CheckResult, HookInput, ToolResponse};
use regex::{Regex, RegexSet};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

/// The returnable escape: set truthy to see raw output deliberately.
const ESCAPE_ENV: &str = "CADENCE_ALLOW_SECRET_OUTPUT";

/// Replacement for a value masked because of its name.
const NAMED_MARK: &str = "[redacted: secret-named value]";

/// Label for a masked private key.
const KEY_LABEL: &str = "private key";

/// Label for a masked URL password.
const URL_LABEL: &str = "URL password";

/// Longest name the name-keyed rules consider.
const MAX_NAME: usize = 128;

/// How far either side of a decoded escape (`\n` or `%0A`) the decoded-escape
/// pass looks (bounded by the line). Keeps that second pass proportional to the escaped regions,
/// not to the whole output.
const ESCAPE_WINDOW: usize = 4096;

/// Masks secret values in Bash output via `updatedToolOutput`.
pub struct RedactSecretOutput;

impl Check for RedactSecretOutput {
    fn name(&self) -> &str {
        "redact-secret-output"
    }

    fn run(&self, input: &HookInput) -> CheckResult {
        if input.tool_name() != Some("Bash") {
            return CheckResult::allow();
        }
        let Some(response) = input.tool_response.as_ref() else {
            return CheckResult::allow();
        };
        let escape = is_truthy(std::env::var(ESCAPE_ENV).ok().as_deref());
        decide(response, escape)
    }
}

/// Pure core of [`RedactSecretOutput::run`]: the rewrite for `response`, or a
/// plain allow when nothing was masked. `escape` is the resolved env switch.
pub fn decide(response: &ToolResponse, escape: bool) -> CheckResult {
    if response.is_image == Some(true) {
        return CheckResult::allow();
    }
    let stdout = response.stdout.as_deref().unwrap_or("");
    let stderr = response.stderr.as_deref().unwrap_or("");
    let new_stdout = redact(stdout);
    let new_stderr = redact(stderr);
    if new_stdout.is_none() && new_stderr.is_none() {
        return CheckResult::allow();
    }
    if escape {
        return CheckResult::allow_bypassed(BypassProvenance::env_switch(ESCAPE_ENV));
    }
    CheckResult::rewrite_output(serde_json::json!({
        "stdout": new_stdout.as_deref().unwrap_or(stdout),
        "stderr": new_stderr.as_deref().unwrap_or(stderr),
        "interrupted": response.interrupted.unwrap_or(false),
        "isImage": false,
    }))
}

/// What a span is masked as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Label {
    Named,
    Kind(&'static str),
}

#[derive(Debug, Clone, Copy)]
struct Span {
    start: usize,
    end: usize,
    label: Label,
}

fn named(start: usize, end: usize) -> Span {
    Span {
        start,
        end,
        label: Label::Named,
    }
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

/// A transformed copy of (part of) the output and, per byte of the copy, the
/// original byte it came from. `map: None` is the identity (the common case:
/// no colour codes), so no 8-bytes-per-byte map is built for plain output.
struct View<'a> {
    text: Cow<'a, str>,
    map: Option<Vec<usize>>,
}

impl View<'_> {
    /// Original offset of view byte `i`.
    fn orig(&self, i: usize) -> Option<usize> {
        match &self.map {
            None => Some(i),
            Some(map) => map.get(i).copied(),
        }
    }
}

/// The output with ANSI escape sequences (CSI, OSC, charset-select nF, 2-byte
/// Fe/Fp/Fs) removed via [`crate::text_view::strip_ansi_mapped`], and each
/// lone `\r` read as a line break ([`lone_cr_as_lf`]).
fn strip_ansi(src: &str) -> View<'_> {
    if !src.contains('\x1b') {
        return View {
            text: lone_cr_as_lf(Cow::Borrowed(src)),
            map: None,
        };
    }
    let (text, map) = crate::text_view::strip_ansi_mapped(src);
    View {
        text: lone_cr_as_lf(Cow::Owned(text)),
        map: Some(map),
    }
}

/// `text` with every `\r` not followed by `\n` replaced by `\n` (#1759). A
/// progress line (`downloading...\rpassword: x`) redraws from column 0, so
/// what follows the `\r` starts a line as the reader sees it. A `\r\n` stays
/// as it is. One byte for one byte, so the view's map is unchanged.
fn lone_cr_as_lf(text: Cow<'_, str>) -> Cow<'_, str> {
    let lone = |b: &[u8], i: usize| b[i] == b'\r' && b.get(i + 1) != Some(&b'\n');
    let bytes = text.as_bytes();
    if !(0..bytes.len()).any(|i| lone(bytes, i)) {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(if c == '\r' && chars.peek() != Some(&'\n') {
            '\n'
        } else {
            c
        });
    }
    Cow::Owned(out)
}

/// The output with only ANSI CSI sequences (`ESC [ params final`) removed, via
/// [`crate::text_view::strip_csi_mapped`]. `None` when `src` has no ESC (the
/// full strip already equals the raw text there).
fn strip_csi_only(src: &str) -> Option<View<'_>> {
    if !src.contains('\x1b') {
        return None;
    }
    let (text, map) = crate::text_view::strip_csi_mapped(src);
    // Every ESC left here starts no CSI: a lone ESC, or the head of an OSC,
    // charset-select or 2-byte escape the full strip already removed. Read it
    // as a blank, so a name right after it (`x ESCpassword=v`) starts a word
    // (#1759). One byte for one byte, so the map is unchanged.
    let text = text.replace('\x1b', " ");
    Some(View {
        text: lone_cr_as_lf(Cow::Owned(text)),
        map: Some(map),
    })
}

/// `view.text[start..end]` with backslash (`\n \r \t \" \\ \/`) and
/// percent-encoded (`%0A %0a %0D %0d %09`) escapes decoded via
/// [`crate::text_view::decode_escapes_mapped`], mapped to original offsets.
fn unescape_window(view: &View<'_>, start: usize, end: usize, orig_len: usize) -> View<'static> {
    let (text, map) = crate::text_view::decode_escapes_mapped(&view.text[start..end], |k| {
        view.orig(start + k).unwrap_or(orig_len)
    });
    View {
        text: Cow::Owned(text),
        map: Some(map),
    }
}

/// The regions of `text` around decoded backslash (`\n \r \t \" \\ \/`) and
/// percent (`%0A %0a %0D %0d %09`) escapes, each bounded by its line and
/// [`ESCAPE_WINDOW`], merged, on char boundaries.
fn escape_windows(text: &str, mut settled: impl FnMut(usize) -> bool) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out: Vec<(usize, usize)> = Vec::new();
    let mut p = 0;
    while p < bytes.len() {
        if !matches!(bytes[p], b'\\' | b'%') {
            p += 1;
            continue;
        }
        if out.last().is_some_and(|&(_, e)| p < e) {
            p += 1;
            continue;
        }
        // Only an escape the decoded pass changes earns a window: a `\` before
        // a newline or any other char, or a plain `%`, decodes to itself, and
        // re-scanning identical text finds nothing new.
        let Some((_, esc_len)) = crate::text_view::decode_escape_at(bytes, p) else {
            p += 1;
            continue;
        };
        if settled(p) {
            p += esc_len;
            continue;
        }
        let mut lo = p.saturating_sub(ESCAPE_WINDOW);
        while !text.is_char_boundary(lo) {
            lo -= 1;
        }
        let mut hi = (p + ESCAPE_WINDOW).min(text.len());
        while !text.is_char_boundary(hi) {
            hi += 1;
        }
        let start = text[lo..p].rfind('\n').map_or(lo, |i| lo + i + 1);
        let end = text[p..hi].find('\n').map_or(hi, |i| p + i);
        // Adjacent lines merge (`start` is one past the previous `\n`), so a
        // run of escaped lines is one window, not a window per line.
        match out.last_mut() {
            Some(last) if start <= last.1 + 1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
        p += esc_len;
    }
    out
}

/// `text` with every secret value masked, or `None` when nothing was masked
/// (or a span could not be applied safely — fail open to "no change").
pub fn redact(text: &str) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let mut names = Names::default();
    let mut spans = view_spans(text, &strip_ansi(text), &mut names);
    // The full strip deletes OSC payloads (an OSC 8 link's URL, an OSC 52
    // clipboard token, an OSC 0 title) and can read a token's first byte as an
    // escape's final byte (`ESC(ghp_…`). A second pass over the CSI-only view
    // still sees those bytes; its spans are unioned with the first pass's and
    // merged, so a secret either pass finds is masked whole.
    if let Some(csi) = strip_csi_only(text) {
        spans.extend(view_spans(text, &csi, &mut names));
    }
    if spans.is_empty() {
        return None;
    }
    let merged = merge(spans);
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for span in &merged {
        out.push_str(text.get(cursor..span.start)?);
        text.get(span.start..span.end)?;
        match span.label {
            Label::Named => out.push_str(NAMED_MARK),
            Label::Kind(kind) => {
                out.push_str("[redacted: ");
                out.push_str(kind);
                out.push(']');
            }
        }
        cursor = span.end;
    }
    out.push_str(text.get(cursor..)?);
    (out != text).then_some(out)
}

/// `text` with secret values masked ([`redact`]) and every terminal escape,
/// control, bidi and invisible character removed, for output a hook relays
/// itself. Line breaks are kept (a CR counts as one) and a tab becomes a space.
///
/// Masked twice: before the strip, because removing an escape can take a
/// token's first byte with it, and after, because removing an invisible
/// character can join a token that was split.
pub fn redact_for_relay(text: &str) -> String {
    let masked = redact(text);
    let (plain, _) = strip_ansi_mapped(masked.as_deref().unwrap_or(text));
    let plain: String = plain
        .replace("\r\n", "\n")
        .chars()
        .filter_map(|c| match c {
            '\n' | '\r' => Some('\n'),
            '\t' => Some(' '),
            c if is_invisible_or_control(c) => None,
            c => Some(c),
        })
        .collect();
    redact(&plain).unwrap_or(plain)
}

/// Every span the detectors find in `plain` (a stripped view of `text`) and
/// in its decoded-escape windows, mapped back to `text`.
fn view_spans(text: &str, plain: &View<'_>, names: &mut Names) -> Vec<Span> {
    let mut spans = Vec::new();
    collect_mapped(text, plain, names, &mut spans);
    let plain_masks = merge(std::mem::take(&mut spans));
    // An escape adds nothing when decoded if one plain-pass mask runs from it
    // to the end of its line: every character from the escape on, where the
    // decoded text differs and a pair it starts would sit, is masked already.
    // A mask that ends mid-line settles nothing. A weak `=` value stops at the
    // first blank, so in `x auth=abc\npassword: <secret>` the mask covers the
    // `\n` but not ` <secret>`, and only the decoded window reads
    // `password: <secret>` at a line start (#1538). Skipping the settled ones
    // keeps dense lines a line-start mask covers (`PASSWORD=x\nPASSWORD=x…`)
    // to one pass. The line end is cached, so a long line is read once.
    let mut cursor = 0usize;
    let mut line = (usize::MAX, 0usize);
    let settled = |p: usize| {
        let Some(o) = plain.orig(p) else {
            return false;
        };
        while cursor < plain_masks.len() && plain_masks[cursor].end <= o {
            cursor += 1;
        }
        let Some(mask) = plain_masks.get(cursor).filter(|m| m.start <= o) else {
            return false;
        };
        let eol = line_end(&plain.text, p, &mut line);
        // `p` is an escape's first byte (`\` or `%`), so the line holds at
        // least that byte.
        plain
            .orig(eol.max(p + 1) - 1)
            .is_some_and(|last| mask.end > last)
    };
    let windows = escape_windows(&plain.text, settled);
    spans = plain_masks;
    // A glued key's mask settles no escape. Its weak `=` value runs to the
    // first blank, so `+auth=abc\npassword: x` would cover the `\n` whose
    // decoded window reads `password: x` (#1537).
    glued_spans(text, plain, names, &mut spans);
    for (start, end) in windows {
        let window = unescape_window(plain, start, end, text.len());
        collect_mapped(text, &window, names, &mut spans);
        glued_spans(text, &window, names, &mut spans);
    }
    spans
}

/// Sort and merge overlapping spans; a token kind wins the label.
fn merge(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_unstable_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
    let mut merged: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = merged.last_mut()
            && span.start < last.end
        {
            last.end = last.end.max(span.end);
            if let Label::Kind(_) = span.label {
                last.label = span.label;
            }
            continue;
        }
        merged.push(span);
    }
    merged
}

/// Run every detector but [`glued_spans`] over `view` and map its spans back
/// to `original`.
///
/// A span's end maps to just past the original char its last byte came from
/// (a two-byte escape counts whole), so a colour reset right after a masked
/// value is kept, not swallowed.
fn collect_mapped(original: &str, view: &View<'_>, names: &mut Names, spans: &mut Vec<Span>) {
    let mut local = Vec::new();
    let t: &str = &view.text;
    token_spans(t, &mut local);
    url_spans(t, &mut local);
    url_signature_spans(t, &mut local);
    webhook_spans(t, &mut local);
    xml_spans(t, names, &mut local);
    json_pair_spans(t, names, &mut local);
    name_value_json_spans(t, names, &mut local);
    env_string_spans(t, names, &mut local);
    inline_spans(t, names, &mut local);
    quoted_key_spans(t, names, &mut local);
    argv_flag_spans(t, &mut local);
    npmrc_spans(t, &mut local);
    line_spans(t, names, &mut local);
    map_spans(original, view.map.as_deref(), &local, spans);
}

/// Map spans found in a view to `original` through the view's `map` (`None`
/// is the identity) and add them to `spans`.
fn map_spans(original: &str, map: Option<&[usize]>, local: &[Span], spans: &mut Vec<Span>) {
    for &s in local {
        if s.start >= s.end {
            continue;
        }
        let (start, end) = match map {
            None => (s.start, s.end),
            Some(map) => {
                let (Some(&start), Some(&last)) = (map.get(s.start), map.get(s.end - 1)) else {
                    continue;
                };
                (start, char_end(original, last))
            }
        };
        if start >= end {
            continue;
        }
        // Coalesce with the previous span when they touch: detectors emit in
        // ascending order, so this keeps the vector (and its sort) small on
        // dense output.
        if let Some(last) = spans.last_mut()
            && last.label == s.label
            && start >= last.start
            && start <= last.end
        {
            last.end = last.end.max(end);
            continue;
        }
        spans.push(Span {
            start,
            end,
            label: s.label,
        });
    }
}

/// End of the original char (or decoded `\x` / `%0A` escape) starting at `at`.
fn char_end(original: &str, at: usize) -> usize {
    if let Some((_, len)) = crate::text_view::decode_escape_at(original.as_bytes(), at) {
        return (at + len).min(original.len());
    }
    let Some(rest) = original.get(at..) else {
        return original.len();
    };
    let Some(first) = rest.chars().next() else {
        return at;
    };
    at + first.len_utf8()
}

// ---------------------------------------------------------------------------
// Credential tokens and private keys
// ---------------------------------------------------------------------------

fn token_spans(text: &str, spans: &mut Vec<Span>) {
    let mut hits = credential_scan::direct_spans(text);
    hits.sort_by_key(|h| h.start);
    let ends: Vec<(usize, usize)> = if text.contains("-----END") {
        PEM_END_RE
            .find_iter(text)
            .map(|m| (m.start(), m.end()))
            .collect()
    } else {
        Vec::new()
    };
    let first_begin = hits
        .iter()
        .find(|h| h.kind == PEM_KIND)
        .map_or(text.len(), |h| h.start);
    // An END with no BEGIN before it: the tail of a key whose start is in the
    // other stream or was cut off. Mask from the stream start.
    if let Some(&(_, end)) = ends.iter().take_while(|(s, _)| *s < first_begin).last() {
        spans.push(Span {
            start: 0,
            end,
            label: Label::Kind(KEY_LABEL),
        });
    }
    // Each BEGIN masks to the next END (or the end of the stream); a BEGIN
    // already inside a masked key is skipped, so this stays linear.
    let mut covered = 0;
    let mut k = 0;
    for hit in hits {
        if hit.kind != PEM_KIND {
            spans.push(Span {
                start: hit.start,
                end: hit.end,
                label: Label::Kind(hit.kind),
            });
            continue;
        }
        if hit.start < covered {
            continue;
        }
        while k < ends.len() && ends[k].0 < hit.end {
            k += 1;
        }
        let end = ends.get(k).map_or(text.len(), |e| e.1);
        covered = end;
        spans.push(Span {
            start: hit.start,
            end,
            label: Label::Kind(KEY_LABEL),
        });
    }
}

/// `scheme://user:password@host` — the password, whatever the name around it.
static URL_USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"[A-Za-z][A-Za-z0-9+.\-]*://[^\s/?#@:'"]*:([^\s/?#@'"]+)@"#)
        .expect("url userinfo regex is valid")
});

fn url_spans(text: &str, spans: &mut Vec<Span>) {
    if !text.contains("://") {
        return;
    }
    for caps in URL_USERINFO.captures_iter(text) {
        if let Some(pw) = caps.get(1) {
            spans.push(Span {
                start: pw.start(),
                end: pw.end(),
                label: Label::Kind(URL_LABEL),
            });
        }
    }
}

/// Query parameters that carry a URL's signature: Azure SAS `sig`, AWS
/// SigV4 `X-Amz-Signature`, GCS V4 `X-Goog-Signature`, Alibaba OSS V4
/// `x-oss-signature`, and the V2/CloudFront/OSS V1 `Signature`. Whoever holds
/// the URL holds the access it grants until it expires (#1759). Matched in any
/// case.
const SIGNATURE_PARAMS: &[&str] = &[
    "sig",
    "signature",
    "x-amz-signature",
    "x-goog-signature",
    "x-oss-signature",
];

/// The longest parameter name read after a separator. Every name in
/// [`SIGNATURE_PARAMS`] fits; a longer run is not one of them.
const MAX_PARAM_NAME: usize = 32;

/// Does a query value end at this byte? A signature is base64 or hex,
/// percent-encoded, so none of these occurs inside one.
fn ends_query_value(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'&' | b'#' | b';' | b'"' | b'\'' | b'<' | b'>' | b'`' | b')' | b']' | b'\\'
        )
}

/// The length of the parameter separator at `bytes[i]`: `?`, `&`, `#` (a
/// fragment's first parameter) or `;` (the end of an HTML-escaped `&amp;`), or
/// a JSON-escaped `\u0026` in any hex case, which Go's `encoding/json` writes
/// for `&`. `None` when none starts here.
fn query_separator_len(bytes: &[u8], i: usize) -> Option<usize> {
    match bytes.get(i)? {
        b'?' | b'&' | b';' => Some(1),
        // Only a `#` glued to a URL: `# sig` and `#sig=x` open a comment.
        b'#' if i > 0 && !bytes[i - 1].is_ascii_whitespace() && bytes[i - 1] != b'#' => Some(1),
        b'\\'
            if bytes
                .get(i..i + 6)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"\\u0026")) =>
        {
            Some(6)
        }
        _ => None,
    }
}

/// Is `bytes[i..]` the percent-escape `%<hex>` for one of `hexes`, in either
/// case?
fn percent_escape(bytes: &[u8], i: usize, hexes: &[&[u8; 2]]) -> bool {
    bytes.get(i) == Some(&b'%')
        && bytes
            .get(i + 1..i + 3)
            .is_some_and(|h| hexes.iter().any(|x| h.eq_ignore_ascii_case(*x)))
}

/// Can this signature query value be a signature? A boolean or null word, or
/// a number of at most four digits (`?signature=true`, `&sig=1`), is a flag
/// or a counter: no signing scheme makes a signature that short.
fn signature_value(value: &str) -> bool {
    const FLAGS: &[&str] = &["true", "false", "null", "none", "yes", "no", "on", "off"];
    let digits = value.len() <= 4 && value.bytes().all(|b| b.is_ascii_digit());
    !digits && !FLAGS.iter().any(|f| value.eq_ignore_ascii_case(f))
}

/// Is this text right after a quote a signature, not code that goes on after
/// the string (`"?sig=" + x`, `"&sig=".hash($p)`)? Only base64 or
/// percent-encoded text, not led by a `+`, that looks like a credential.
fn quoted_signature(value: &str) -> bool {
    !value.starts_with('+')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-%~".contains(&b))
        && secret_like(value)
}

/// The value of a signature query parameter ([`SIGNATURE_PARAMS`]) after a
/// separator ([`query_separator_len`]). Scheme, host, path and the other
/// parameters stay readable, and a flag value ([`signature_value`]) too.
///
/// A URL percent-encoded once inside another one (`?to=…%3Fsig%3DV%26…`) is
/// read the same way: `%3F`, `%26` or `%23` separates, `%3D` is the `=`, and
/// the value ends at the first escape no signature holds (base64, whose `/`
/// CloudFront writes as `~`, or a percent-encoded one). A value in quotes (`?sig="V"`) masks only when it reads as a
/// credential ([`quoted_signature`]), since source code quotes there to add a
/// variable (#2010).
///
/// Each separator reads at most [`MAX_PARAM_NAME`] bytes, and the scan resumes
/// past each value. A rejected quoted value is read a second time, never more
/// (it holds no quote), so this is linear.
fn url_signature_spans(text: &str, spans: &mut Vec<Span>) {
    let bytes = text.as_bytes();
    if !bytes.iter().any(|b| matches!(b, b'=' | b'%')) {
        return;
    }
    let mut i = 0;
    while i < bytes.len() {
        let encoded = percent_escape(bytes, i, &[b"3f", b"26", b"23"]);
        let sep = if encoded {
            3
        } else if let Some(sep) = query_separator_len(bytes, i) {
            sep
        } else {
            i += 1;
            continue;
        };
        let start = i + sep;
        let mut j = start;
        while j < bytes.len()
            && j - start <= MAX_PARAM_NAME
            && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'-' | b'_'))
        {
            j += 1;
        }
        let equals = if encoded && percent_escape(bytes, j, &[b"3d"]) {
            3
        } else {
            usize::from(!encoded && bytes.get(j) == Some(&b'='))
        };
        if equals == 0
            || !SIGNATURE_PARAMS
                .iter()
                .any(|p| text[start..j].eq_ignore_ascii_case(p))
        {
            i = start;
            continue;
        }
        let mut value = j + equals;
        let quoted = !encoded && matches!(bytes.get(value), Some(b'"' | b'\''));
        value += usize::from(quoted);
        let mut k = value;
        while k < bytes.len()
            && !ends_query_value(bytes[k])
            && !(encoded
                && bytes[k] == b'%'
                && !percent_escape(bytes, k, &[b"25", b"2b", b"2f", b"3d", b"7e"]))
        {
            k += 1;
        }
        let v = &text[value..k];
        if quoted && !quoted_signature(v) {
            // The quoted text can be a URL with a signature of its own.
            i = value;
            continue;
        }
        if k > value && signature_value(v) {
            spans.push(named(value, k));
        }
        i = k;
    }
}

/// What a webhook URL's secret path segment is masked as.
const WEBHOOK_LABEL: &str = "webhook secret";

/// `hooks.slack.com/services/T…/B…/<secret>`, Workflow Builder's
/// `/workflows/T…/A…/<id>/<secret>` and `/triggers/T…/<id>/<secret>`: the
/// last of at least three segments is the secret.
static SLACK_WEBHOOK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i:hooks\.slack\.com)/(?:services|workflows|triggers)/(?:[A-Za-z0-9_]+/){2,}([A-Za-z0-9_]+)",
    )
    .expect("slack webhook regex is valid")
});

/// Teams' `<tenant>.webhook.office.com/webhookb2/<ids>/IncomingWebhook/<secret>
/// /<id>/<signature>`: everything after `IncomingWebhook/` up to the end of
/// the path is masked, the secret and the signature after it.
static TEAMS_WEBHOOK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i:webhook\.office\.com/webhookb2/)[^\s/"'<>]+/(?i:IncomingWebhook)/([^\s"'<>?#\\]+)"#,
    )
    .expect("teams webhook regex is valid")
});

/// `discord.com/api/webhooks/<id>/<secret>` (also `discordapp.com`, and a
/// versioned `/api/v10/`): the segment after the numeric id is the secret.
static DISCORD_WEBHOOK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i:discord(?:app)?\.com)/api(?:/v[0-9]+)?/webhooks/[0-9]+/([A-Za-z0-9_\-]+)")
        .expect("discord webhook regex is valid")
});

/// `hooks.zapier.com/hooks/catch/<account>/<secret>`: the segment after the
/// numeric account id is the secret.
static ZAPIER_WEBHOOK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i:hooks\.zapier\.com)/hooks/(?:catch|standard)/[0-9]+/([A-Za-z0-9_\-]+)")
        .expect("zapier webhook regex is valid")
});

/// Mattermost's `<any host>/hooks/<id>`, also under a subpath. The id is the
/// secret: exactly 26 characters of lowercase base32. The host names nothing,
/// so [`webhook_spans`] also asks for a digit, which a 26-letter page name
/// lacks and nearly every real id has.
static MATTERMOST_WEBHOOK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i:https?)://[^\s"'<>]*?/hooks/([a-z0-9]{26})(?:[^A-Za-z0-9_\-]|$)"#)
        .expect("mattermost webhook regex is valid")
});

/// The secret path segment of a Slack, Discord, Teams, Zapier or Mattermost
/// webhook URL (#1759, #2010). The scheme, host and ids stay readable.
fn webhook_spans(text: &str, spans: &mut Vec<Span>) {
    let lower_has = |needle: &[u8]| {
        text.as_bytes()
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    };
    for (re, needle) in [
        (&*SLACK_WEBHOOK, &b"hooks.slack.com"[..]),
        (&*DISCORD_WEBHOOK, &b"/webhooks/"[..]),
        (&*TEAMS_WEBHOOK, &b"webhook.office.com"[..]),
        (&*ZAPIER_WEBHOOK, &b"hooks.zapier.com"[..]),
        (&*MATTERMOST_WEBHOOK, &b"/hooks/"[..]),
    ] {
        if !lower_has(needle) {
            continue;
        }
        for caps in re.captures_iter(text) {
            if let Some(secret) = caps.get(1)
                && (!std::ptr::eq(re, &*MATTERMOST_WEBHOOK)
                    || secret.as_str().bytes().any(|b| b.is_ascii_digit()))
            {
                spans.push(Span {
                    start: secret.start(),
                    end: secret.end(),
                    label: Label::Kind(WEBHOOK_LABEL),
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// XML
// ---------------------------------------------------------------------------

/// The tag that opens at `bytes[lt]` (a `<`): its name's end, the offset of
/// its closing `>`, and whether it closes itself (`/>`). A `>` inside a
/// quoted attribute value does not end the tag; a quote opens only right after
/// an `=`, so the apostrophe in `hint=it's` opens none. `None` for a closing
/// tag, a comment, a name that is no XML name or longer than [`MAX_NAME`], or
/// a tag with a `<` (quoted or not) or no `>` before the next `<`. The scan
/// stops at the next `<`, so the scans of all tags together stay linear.
fn xml_tag(bytes: &[u8], lt: usize) -> Option<(usize, usize, bool)> {
    let start = lt + 1;
    if !bytes
        .get(start)
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
    {
        return None;
    }
    let mut j = start + 1;
    while j < bytes.len()
        && j - start <= MAX_NAME
        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'.' | b':' | b'-'))
    {
        j += 1;
    }
    let name_end = j;
    if !matches!(
        bytes.get(name_end),
        Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
    ) {
        return None;
    }
    let mut quote = None;
    // Is the last non-blank byte outside quotes an `=`?
    let mut after_eq = false;
    while j < bytes.len() {
        match (bytes[j], quote) {
            (b'<', _) => return None,
            (q, Some(open)) if q == open => quote = None,
            (_, Some(_)) => {}
            (q @ (b'"' | b'\''), None) if after_eq => {
                quote = Some(q);
                after_eq = false;
            }
            (b'>', None) => return Some((name_end, j, bytes[j - 1] == b'/')),
            (b, None) => after_eq = b == b'=' || (after_eq && b.is_ascii_whitespace()),
        }
        j += 1;
    }
    None
}

/// The local part of an XML name (`ns:password` → `password`).
fn xml_local(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

/// The attributes in `text[from..to]` (inside one tag) as `(name, value
/// start, value end)`, values taken out of their quotes. An unquoted value
/// (`hint=it's`) is passed over, and parsing stops at the first thing that is
/// not `name=value`.
fn xml_attrs(text: &str, from: usize, to: usize) -> Vec<(&str, usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut j = from;
    loop {
        while j < to && (bytes[j].is_ascii_whitespace() || bytes[j] == b'/') {
            j += 1;
        }
        let name_start = j;
        while j < to
            && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'.' | b':' | b'-'))
        {
            j += 1;
        }
        if j == name_start {
            return out;
        }
        let name = &text[name_start..j];
        while j < to && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= to || bytes[j] != b'=' {
            return out;
        }
        j += 1;
        while j < to && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= to {
            return out;
        }
        if !matches!(bytes[j], b'"' | b'\'') {
            while j < to && !bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            continue;
        }
        let q = bytes[j];
        let Some(close) = text[j + 1..to].find(q as char) else {
            return out;
        };
        out.push((name, j + 1, j + 1 + close));
        j = j + 2 + close;
    }
}

const CDATA_OPEN: &str = "<![CDATA[";
const CDATA_CLOSE: &str = "]]>";

const COMMENT_OPEN: &str = "<!--";
const COMMENT_CLOSE: &str = "-->";
const DESCRIPTION_CLOSE: &str = "</description";

/// Where the next `close` mark (`]]>`, `-->`, `</description`) at or after a position starts,
/// memoized so that a flood of unterminated openings searches the text once.
struct SectionEnds {
    close: &'static str,
    /// `(searched_from, found)`: the first `close` at or after
    /// `searched_from` starts at `found` (`None`: there is none).
    last: Option<(usize, Option<usize>)>,
}

impl SectionEnds {
    fn new(close: &'static str) -> Self {
        SectionEnds { close, last: None }
    }

    fn next(&mut self, text: &str, from: usize) -> Option<usize> {
        if let Some((searched, found)) = self.last
            && searched <= from
            && found.is_none_or(|f| f >= from)
        {
            return found;
        }
        let found = text[from..].find(self.close).map(|i| from + i);
        self.last = Some((from, found));
        found
    }
}

/// The text body of the element whose start tag `name` ends at `gt`, when
/// that body is the element's only content: plain text up to the next `<`,
/// or one CDATA section, then `</name>`. Returns the trimmed value's bounds
/// and the offset of the closing tag, or `None` for an empty body, child
/// elements, or a body the matching close tag does not follow. The last item
/// is the CDATA section's end when the body is one. A CDATA body ending at
/// `skip_end` (a suffix of one already judged) is `None` before it is
/// trimmed, so nested openings sharing one end stay linear.
fn xml_text_body(
    text: &str,
    gt: usize,
    name: &str,
    cdata: &mut SectionEnds,
    skip_end: usize,
) -> Option<(usize, usize, usize, Option<usize>)> {
    let bytes = text.as_bytes();
    let body = gt + 1;
    let lead = skip_blanks(bytes, body);
    let (value_from, value_to, close_at) = if text[lead..].starts_with(CDATA_OPEN) {
        let inner = lead + CDATA_OPEN.len();
        let end = cdata.next(text, inner)?;
        if end == skip_end {
            return None;
        }
        let after = end + CDATA_CLOSE.len();
        let close = skip_blanks(bytes, after);
        (inner, end, close)
    } else {
        let end = text[body..].find('<').map_or(text.len(), |i| body + i);
        (body, end, end)
    };
    let closing = &bytes[close_at..];
    let closes = closing.starts_with(b"</")
        && closing[2..].starts_with(name.as_bytes())
        && closing[2 + name.len()..]
            .iter()
            .take(MAX_GAP + 1)
            .find(|b| !b.is_ascii_whitespace())
            == Some(&b'>');
    if !closes {
        return None;
    }
    let value = &text[value_from..value_to];
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let a = value_from + (value.len() - value.trim_start().len());
    let cdata_end = (value_from != body).then_some(value_to);
    Some((a, a + trimmed.len(), close_at, cdata_end))
}

/// The most blanks read between a tag and its body, or a body and its close
/// tag; past this the element is not read. Keeps every look-ahead bounded.
const MAX_GAP: usize = 256;

/// `from` moved past at most [`MAX_GAP`] ASCII blanks.
fn skip_blanks(bytes: &[u8], from: usize) -> usize {
    let mut j = from;
    while j < bytes.len() && j - from < MAX_GAP && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    j
}

/// A secret name read from one element that the next element's body holds
/// the value of: `strength`, valid while the text after `from` holds only
/// blanks and at most `closes` closing tags before the next start tag.
#[derive(Clone, Copy)]
struct XmlCarry {
    strength: Strength,
    from: usize,
    closes: u8,
}

/// Sets `carry` aside unless one held already resumes there or sooner.
fn hold(held: &mut Vec<XmlCarry>, carry: XmlCarry) {
    if held.last().is_none_or(|h| carry.from < h.from) {
        held.push(carry);
    }
}

/// Does a start tag named `local` hold the value a carried name points to
/// (`<value>`, plist's `<string>` and `<data>`)?
fn is_value_tag(local: &str) -> bool {
    ["value", "string", "data"]
        .iter()
        .any(|t| local.eq_ignore_ascii_case(t))
}

/// Does a start tag named `local` name the setting the next sibling holds
/// (Hadoop's `<name>`, plist's `<key>`)?
fn is_name_tag(local: &str) -> bool {
    local.eq_ignore_ascii_case("name") || local.eq_ignore_ascii_case("key")
}

/// XML-shaped secrets (#1759). Names are judged by [`Names::get`], values by
/// [`value_masks`] as a quoted value is. Masked:
/// - an element whose tag is a secret name: `<password>V</password>`,
///   Maven's `<server><password>V</password></server>`, a CDATA body;
/// - beside a secret-named `key`/`name` attribute, the `value` attribute
///   (NuGet's `<add key="ClearTextPassword" value="V" />`), else the element's
///   own body (`<entry key="db.password">V</entry>`) or its `<value>` child
///   (`<setting name="ApiKey"><value>V</value></setting>`);
/// - a `<value>`/`<string>` element right after a `<name>`/`<key>` sibling
///   whose text is a secret name (Hadoop's `<name>fs.s3a.secret.key</name>
///   <value>V</value>`, plist's `<key>password</key><string>V</string>` or
///   `<data>`);
/// - XML inside an unmasked CDATA body (`<config><![CDATA[<password>V
///   </password>]]></config>`) by the same rules.
///
/// A comment or a `<description>` element between the name and the value is
/// stepped over (#2010), and still read for secrets of its own.
///
/// Each `<` is read once, every scan stops at the next `<` or after
/// [`MAX_GAP`] blanks, and the ends of CDATA, comments and descriptions are
/// memoized, so this is linear.
fn xml_spans(text: &str, names: &mut Names, spans: &mut Vec<Span>) {
    if !text.contains('<') || !text.contains('>') {
        return;
    }
    let bytes = text.as_bytes();
    let mut cdata = SectionEnds::new(CDATA_CLOSE);
    let mut comments = SectionEnds::new(COMMENT_CLOSE);
    let mut descriptions = SectionEnds::new(DESCRIPTION_CLOSE);
    let mut carry: Option<XmlCarry> = None;
    // Carries set aside while a comment or `<description>` is read, each to
    // hold again from its own `from`, where that comment or body ends. Only a
    // carry that resumes before the last one is added, and there are two kinds
    // of end, so this stays a few entries deep.
    let mut held: Vec<XmlCarry> = Vec::new();
    // End of the last unmasked CDATA body read: a nested opening sharing it
    // (`<a><![CDATA[<a><![CDATA[…]]>`) is a suffix already judged.
    let mut last_cdata_end = usize::MAX;
    let mut p = 0;
    while let Some(off) = text[p..].find('<') {
        let lt = p + off;
        p = lt + 1;
        while let Some(h) = held.pop_if(|h| h.from <= lt) {
            if carry.is_none_or(|c| c.from < h.from) {
                carry = Some(h);
            }
        }
        // A carry holds only across blanks and its allowed closing tags.
        if let Some(c) = carry
            && (c.from > lt || !text[c.from..lt].bytes().all(|b| b.is_ascii_whitespace()))
        {
            carry = None;
        }
        if bytes.get(lt + 1) == Some(&b'/') {
            carry = carry.and_then(|c| {
                let gt = text[lt + 1..]
                    .find(['>', '<'].as_slice())
                    .map(|i| lt + 1 + i)?;
                (c.closes > 0 && bytes[gt] == b'>').then(|| XmlCarry {
                    from: gt + 1,
                    closes: c.closes - 1,
                    ..c
                })
            });
            continue;
        }
        if text[lt..].starts_with(COMMENT_OPEN) {
            // The carry goes on after the comment, and into it: the value
            // commented out there is a secret too.
            let inner = lt + COMMENT_OPEN.len();
            if let Some(c) = carry
                && let Some(end) = comments.next(text, inner)
            {
                let from = end + COMMENT_CLOSE.len();
                hold(&mut held, XmlCarry { from, ..c });
            }
            carry = carry.map(|c| XmlCarry { from: inner, ..c });
            continue;
        }
        let carried = carry.take();
        let Some((name_end, gt, self_closing)) = xml_tag(bytes, lt) else {
            continue;
        };
        let name = &text[lt + 1..name_end];
        let local = xml_local(name);
        let attr_strength = xml_attr_spans(text, name_end, gt, names, spans);
        // A `<description>` keeps the name it follows for the next sibling,
        // whatever it holds.
        if let Some(c) = carried
            && name == "description"
        {
            if self_closing {
                carry = Some(XmlCarry { from: gt + 1, ..c });
            } else if let Some(from) = descriptions.next(text, gt + 1) {
                let closes = 1;
                hold(&mut held, XmlCarry { from, closes, ..c });
            }
        }
        if self_closing {
            continue;
        }
        let Some((a, b, close_at, cdata_end)) =
            xml_text_body(text, gt, name, &mut cdata, last_cdata_end)
        else {
            // Child elements: a secret-named `key`/`name` attribute points at
            // the `<value>` child that comes next.
            if let Some(strength) = attr_strength {
                carry = Some(XmlCarry {
                    strength,
                    from: gt + 1,
                    closes: 0,
                });
            }
            continue;
        };
        let in_cdata = cdata_end.is_some();
        let value = &text[a..b];
        let strength = names
            .get(local)
            .or(attr_strength)
            .or(carried.filter(|_| is_value_tag(local)).map(|c| c.strength));
        let masked = strength.is_some_and(|s| value_masks(s, value, false));
        if masked {
            spans.push(named(a, b));
        } else if is_name_tag(local)
            && let Some(strength) = names.get(xml_local(value))
        {
            // The next sibling, after this element's own close tag, holds it.
            carry = Some(XmlCarry {
                strength,
                from: close_at,
                closes: 1,
            });
        }
        if in_cdata && (masked || carry.is_some()) {
            // Skip a CDATA body that was masked (its content is one span
            // already) or that names the next sibling's secret (the carry
            // starts at its close tag). Any other one is read on, so XML held
            // inside it (a config dump, a test report's `<system-out>`) is
            // scanned too (#1846); a `<` there that starts no tag is passed
            // over as anywhere else.
            p = b;
        } else if let Some(end) = cdata_end {
            last_cdata_end = end;
        }
    }
}

/// A tag's `key`/`name` attribute, when it is a secret name: masks the
/// `value` attribute beside it and returns `None`, or, with no `value`
/// attribute, returns the name's strength for the element's body. See
/// [`xml_spans`].
fn xml_attr_spans(
    text: &str,
    from: usize,
    to: usize,
    names: &mut Names,
    spans: &mut Vec<Span>,
) -> Option<Strength> {
    let attrs = xml_attrs(text, from, to);
    let mut strength = None;
    let mut value = None;
    for &(name, a, b) in &attrs {
        if name.eq_ignore_ascii_case("key") || name.eq_ignore_ascii_case("name") {
            strength = names.get(xml_local(&text[a..b])).or(strength);
        } else if name.eq_ignore_ascii_case("value") {
            value = Some((a, b));
        }
    }
    let strength = strength?;
    let Some((a, b)) = value else {
        return Some(strength);
    };
    if value_masks(strength, &text[a..b], false) {
        spans.push(named(a, b));
    }
    None
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// How sure a name is to hold a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strength {
    /// `password`, `secret`, `token`, `api_key`, `Authorization`, … — every
    /// value is masked except booleans, placeholders and `$VAR` references.
    Strong,
    /// `…_key`, `auth`, `db_pass` — ambiguous; in the prose-shaped forms
    /// (unquoted `name: value`, tables) the value must also look like a
    /// credential ([`secret_like`]).
    Weak,
    /// A strong name whose last segment is metadata (`SECRET_TOKEN_URL`,
    /// `API_KEY_ENV`, `adminPasswordKey`, `existingSecret`): masked unless the
    /// value itself looks like metadata ([`metadata_value`]) — a URL, path,
    /// number, reference, plain word or lowercase k8s-style name.
    Meta,
    /// A whole name that is a glued `…pass` word whose stem also names a
    /// counter or a timestamp (`lastpass`, `hashpass`, `endpass`): masked as
    /// [`Strength::Strong`] is, except a value that is only digits
    /// (`lastpass=1696500000`, `HASHPASS: 12`), which counts something.
    Counter,
    /// A whole name that is a bare `pass` (#1342): masked as
    /// [`Strength::Strong`] is, except an unquoted value of at most six digits
    /// in a plain `pass=5` / `pass: 5` form, which is a test runner's tally
    /// (`pass=5 fail=0`). A quoted or JSON value, a `--pass` flag and a query
    /// string's `&pass=` all mask, as does a longer number. In the mid-line
    /// colon form, out of key position ([`pass_key_position`]), an unquoted
    /// value masks only when, on top of those rules, its first word
    /// ([`first_word`]) is credential-shaped ([`secret_like`]); a quoted value
    /// keeps those rules alone.
    Tally,
    /// A name whose last segment is `webhook` (`WEBHOOK`, `SLACK_WEBHOOK`)
    /// with no strong word before it: masked as [`Strength::Strong`] is,
    /// except a lone plain setting word that ends its field (`webhook:
    /// enabled`, `webhook: cert-manager-webhook`; see [`hook_field_word`],
    /// #1846). A `…WEBHOOK_URL` or `SECRET_WEBHOOK` name is
    /// [`Strength::Strong`].
    Hook,
}

/// Per-call memo of [`name_strength`], so a long run of the same name is
/// classified once.
#[derive(Default)]
struct Names {
    memo: HashMap<String, Option<Strength>>,
    /// The last name looked up (buffer reused): real and adversarial runs
    /// repeat one name.
    last: String,
    last_strength: Option<Strength>,
}

/// Memo entries kept per call; past this, distinct names are classified
/// without being stored, so a flood of distinct names cannot grow the map.
const MEMO_CAP: usize = 1024;

impl Names {
    fn get(&mut self, name: &str) -> Option<Strength> {
        if !self.last.is_empty() && self.last == name {
            return self.last_strength;
        }
        let s = if name.len() > MAX_NAME || !might_be_secret(name) {
            None
        } else if let Some(&s) = self.memo.get(name) {
            s
        } else {
            let s = name_strength(name);
            if self.memo.len() < MEMO_CAP {
                self.memo.insert(name.to_string(), s);
            }
            s
        };
        self.last.clear();
        self.last.push_str(name);
        self.last_strength = s;
        s
    }
}

/// Cheap prefilter for [`name_strength`]: every segment it accepts contains
/// one of these (case-insensitively), so most names skip the segment split.
fn might_be_secret(name: &str) -> bool {
    const NEEDLES: &[&[u8]] = &[
        b"secret", b"token", b"pass", b"pw", b"cred", b"key", b"auth", b"cookie", b"docker",
        b"dsn", b"webhook",
    ];
    let bytes = name.as_bytes();
    NEEDLES
        .iter()
        .any(|n| bytes.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n)))
}

/// Does this NAME hold a secret value? See [`name_strength`].
pub fn is_secret_name(name: &str) -> bool {
    name_strength(name).is_some()
}

/// Classify a NAME by `_`/`-`/`.`/camelCase segment. `None` when it is not a
/// secret name — including when its last segment is metadata (`TOKEN_URL`,
/// `KEY_ID`, `SSH_AUTH_SOCK`, `PASSWORD_FILE`); URL userinfo is masked by its
/// own rule, so a `_URL` exemption never exposes a password.
pub fn name_strength(name: &str) -> Option<Strength> {
    // Test runners' status words, and the shell's working-directory vars.
    if matches!(name, "PASS" | "FAIL" | "OK" | "PWD" | "OLDPWD") {
        return None;
    }
    // AWS's request idempotency field, in the API's own PascalCase spelling
    // only: Vault's `client_token` is a real token and stays strong.
    if name == "ClientToken" {
        return None;
    }
    if name.len() > MAX_NAME {
        return None;
    }
    // Lowercase into a stack buffer and slice segments out of it: no heap
    // allocation per name (a flood of distinct names is the perf worst case).
    let mut buf = [0u8; MAX_NAME];
    let lower = &mut buf[..name.len()];
    lower.copy_from_slice(name.as_bytes());
    lower.make_ascii_lowercase();
    let lower = std::str::from_utf8(lower).ok()?;
    let mut ranges = [(0usize, 0usize); MAX_SEGMENTS];
    let count = segment_ranges(name.as_bytes(), &mut ranges);
    let mut seg_buf = [""; MAX_SEGMENTS];
    let mut n = 0;
    for &(a, b) in &ranges[..count] {
        let seg = &lower[a..b];
        // Numeric segments (`API_KEY_2`) neither qualify nor terminate a name.
        if !seg.bytes().all(|c| c.is_ascii_digit()) {
            seg_buf[n] = seg;
            n += 1;
        }
    }
    let segs = &seg_buf[..n];
    let (&last, body) = segs.split_last()?;
    // `SLACK_WEBHOOK_URL`, `webhookUri`: a webhook's URL is its credential
    // (the secret is in the path), so the `url` suffix does not make it
    // metadata here (#1759). A bare `WEBHOOK`/`SLACK_WEBHOOK` name may hold a
    // setting instead, so a lone plain setting word stays readable (#1846).
    // A strong word before it (`SECRET_WEBHOOK`, `GITHUB_TOKEN_WEBHOOK`)
    // keeps the name strong, whatever the value.
    if last == "webhook" {
        return Some(
            if matches!(
                classify(body),
                Some(Strength::Strong | Strength::Counter | Strength::Tally)
            ) {
                Strength::Strong
            } else {
                Strength::Hook
            },
        );
    }
    if matches!(last, "url" | "uri") && body.last() == Some(&"webhook") {
        return Some(Strength::Strong);
    }
    // A metadata last segment describes the secret rather than holding it —
    // unless the rest of the name is strong, where the VALUE decides (Meta).
    // `…PasswordKey`/`…TokenKey` and `existingSecret` are references too.
    let meta_suffix = METADATA_SUFFIXES.contains(&last)
        || (last == "key"
            && body
                .last()
                .is_some_and(|p| matches!(*p, "password" | "token")))
        || (matches!(last, "secret" | "secrets") && body.last() == Some(&"existing"));
    if meta_suffix {
        return matches!(
            classify(body),
            Some(Strength::Strong | Strength::Counter | Strength::Tally)
        )
        .then_some(Strength::Meta);
    }
    // Only the whole name `pass` is a tally. A numbered one (`pass1`,
    // `pass_2`) reaches the bare-`pass` branch once its digit segment is
    // dropped, and keeps the strength a lone `pass` had before #1342.
    match classify(segs) {
        Some(Strength::Tally) if !name.eq_ignore_ascii_case("pass") => Some(Strength::Strong),
        s => s,
    }
}

fn classify(segs: &[&str]) -> Option<Strength> {
    // Whole-name directives that are not English words (redis, slapd).
    if let [only] = segs
        && matches!(*only, "requirepass" | "masterauth" | "rootpw" | "pw")
    {
        return Some(Strength::Strong);
    }
    // A bare `pass` is also a test runner's tally (`pass=5 fail=0`): see
    // [`Strength::Tally`] (#1342). `DB_PASS` and `PASSWORD` never reach here
    // as a lone `pass` segment and keep their strength.
    if let [only] = segs
        && *only == "pass"
    {
        return Some(Strength::Tally);
    }
    let mut weak = false;
    for (i, seg) in segs.iter().enumerate() {
        let prev = i.checked_sub(1).map(|p| segs[p]);
        match *seg {
            "token" => {
                // `NextToken`, `next_page_token`, `IdempotencyToken`: the
                // camelCase and separated spellings of the pagination and
                // idempotency handles. A `page` token is a handle only as the
                // next or previous page's: `PAGE_TOKEN`/`FB_PAGE_TOKEN` is a
                // Facebook Page access token. Other glued exemptions
                // (`keytoken`, `synctoken`) stay glued-only, so `KEY_TOKEN`
                // is strong.
                let handle = match prev {
                    Some("page") => i >= 2 && matches!(segs[i - 2], "next" | "prev"),
                    Some(p) => HANDLE_TOKEN_QUALIFIERS.contains(&p),
                    None => false,
                };
                if !handle && prev.is_none_or(|p| !TOKEN_COUNT_QUALIFIERS.contains(&p)) {
                    return Some(Strength::Strong);
                }
            }
            "key" | "keys" => match prev {
                Some("api" | "access" | "secret" | "private" | "master" | "signing") => {
                    return Some(Strength::Strong);
                }
                Some(p) if !NON_SECRET_KEY_QUALIFIERS.contains(&p) => weak = true,
                _ => {}
            },
            "auth" => weak = true,
            "pass" => weak |= prev.is_some(),
            s if s
                .strip_suffix("pass")
                .is_some_and(|stem| COUNTER_PASS_PREFIXES.contains(&stem)) =>
            {
                // Only the whole name is a counter (`lastpass`, `HASHPASS`).
                // Beside any other segment it is the strong word it was
                // (`LASTPASS_PASSWORD`, `LASTPASS_PIN`).
                return Some(if segs.len() == 1 {
                    Strength::Counter
                } else {
                    Strength::Strong
                });
            }
            s if STRONG_WORDS.contains(&s) || glued_strong(s) => return Some(Strength::Strong),
            _ => {}
        }
    }
    weak.then_some(Strength::Weak)
}

/// A strong word glued to a prefix: `pgpassword`, `githubtoken`,
/// `clientsecret`, `hftoken`, `masterpassword`. Any prefix counts, except a
/// counter (`maxtoken`) and a short list of non-secret compound words that
/// end in `token` (`jsonwebtoken`, `cancellationtoken`, …).
fn glued_strong(seg: &str) -> bool {
    if NON_SECRET_GLUED.contains(&seg) {
        return false;
    }
    if let Some(prefix) = seg.strip_suffix("token")
        && TOKEN_COUNT_QUALIFIERS.contains(&prefix)
    {
        return false;
    }
    // `…key`: strong when the prefix ENDS with a credential word
    // (`openaiapi|key`, `awssecret|key`, `gcpprivate|key`); otherwise fall
    // through, so `…apikey` still meets `STRONG_SUFFIXES`.
    if let Some(prefix) = seg.strip_suffix("key")
        && GLUED_KEY_PREFIXES.iter().any(|p| prefix.ends_with(p))
    {
        return true;
    }
    if let Some(prefix) = seg.strip_suffix("pass") {
        return !prefix.is_empty() && !NON_SECRET_PASS_PREFIXES.contains(&prefix);
    }
    STRONG_SUFFIXES
        .iter()
        .any(|w| seg.len() > w.len() && seg.ends_with(w))
}

/// Segments before a separate `token` segment that make it a pagination or
/// idempotency handle, not a credential (`NextToken`, `IdempotencyToken`).
/// `page` counts only after `next`/`prev` (`next_page_token`), handled where
/// this is read.
const HANDLE_TOKEN_QUALIFIERS: &[&str] = &["next", "idempotency"];

/// Stems of a glued `…pass` word that may count something: see
/// [`Strength::Counter`].
const COUNTER_PASS_PREFIXES: &[&str] = &["hash", "last", "end"];

/// A value that is only digits, once quotes and a trailing `,`/`;` are
/// trimmed.
fn is_count(value: &str) -> bool {
    let v = value
        .trim()
        .trim_end_matches([',', ';'])
        .trim_matches(['"', '\'']);
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())
}

/// The length of a counter value's leading number when that number is the
/// whole value (#1342): it ends the line, is closed by `,`, `;` or `)`, or
/// the next word starts its own `key=` / `key:` field (`pass=5 fail=0`). The
/// value then ends at the number, and the words after it are judged on their
/// own. A number followed by any other word (`pass=5 hunter2`) is not a count:
/// `None`, which keeps the mask-to-end-of-line extent. `max_digits` bounds the
/// number (a long one under a bare `pass` reads as a PIN).
fn leading_count_len(value: &str, max_digits: Option<usize>) -> Option<usize> {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || max_digits.is_some_and(|max| digits > max) {
        return None;
    }
    let after = &value[digits..];
    let next = after.trim_start_matches([' ', '\t']);
    // Read from the front: this runs once per match, and a trim from the end
    // would walk a long trailing blank run each time.
    let complete = after.chars().all(char::is_whitespace)
        || closes_count(after)
        || (next.len() < after.len() && starts_key_field(next));
    complete.then_some(digits)
}

/// Does `after` start with a closer (`,` `;` `)`) that ends the value?
/// A closer glued to more text counts only when that text is another
/// count field (`5,fail=0`), not a word (`1234,hunter2`, `1234,a:b`).
fn closes_count(after: &str) -> bool {
    let rest = after.trim_start_matches([',', ';', ')']);
    rest.len() < after.len()
        && (rest.chars().next().is_none_or(char::is_whitespace) || starts_count_field(rest))
}

/// Does `text` begin with a `name=<digits>` or `name:<digits>` field that
/// ends at a closer, whitespace or the end of the line?
fn starts_count_field(text: &str) -> bool {
    if !starts_key_field(text) {
        return false;
    }
    let Some(sep) = text.find(['=', ':']) else {
        return false;
    };
    let value = &text[sep + 1..];
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    digits > 0
        && value[digits..]
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || matches!(c, ',' | ';' | ')'))
}

/// Does `text` begin with a `name=` or `name:` field?
fn starts_key_field(text: &str) -> bool {
    let bytes = text.as_bytes();
    let starts_name = bytes
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_');
    let name_len = bytes
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        .count();
    starts_name && matches!(bytes.get(name_len), Some(b'=' | b':'))
}

/// [`leading_count_len`] for a [`Strength::Counter`] stem (`lastpass`).
fn tally_len(value: &str) -> Option<usize> {
    leading_count_len(value, None)
}

/// [`leading_count_len`] for a [`Strength::Tally`] (`pass`): at most six
/// digits.
fn short_tally_len(value: &str) -> Option<usize> {
    leading_count_len(value, Some(6))
}

/// Prefixes that make a glued `…key` a credential (`MASTERKEY`, `SSHKEY`).
/// `…key` is too common a word ending (`monkey`, `hotkey`, `turnkey`,
/// `sortkey`) to accept any prefix.
const GLUED_KEY_PREFIXES: &[&str] = &[
    // Not `signing`: git's `user.signingkey` is a public key ID.
    "master",
    "encryption",
    "ssh",
    "license",
    "api",
    "access",
    "secret",
    "private",
    "client",
    "app",
    "auth",
    "session",
    "jwt",
    "hmac",
    "aes",
    "crypt",
    "gpg",
    "pgp",
    "deploy",
    "service",
    "webhook",
];

/// Word stems before `pass` that are ordinary words (`bypass`, `compass`).
const NON_SECRET_PASS_PREFIXES: &[&str] = &[
    "by", "com", "sur", "over", "under", "tres", "encom", "im", "re", "first", "second", "single",
    "multi", "one", "two", "ask", "sshask", "gitask",
];

/// Glued `…token` words that are not credential names.
const NON_SECRET_GLUED: &[&str] = &[
    "jsonwebtoken",
    "cancellationtoken",
    "continuationtoken",
    "nexttoken",
    "pagetoken",
    "synctoken",
    "resumetoken",
    "keytoken",
    "idempotencytoken",
];

/// Word endings that make a glued segment strong.
const STRONG_SUFFIXES: &[&str] = &[
    "password", "passwd", "passwort", "secret", "apikey", "pwd", "token",
];

/// Segments that make a name a STRONG secret name wherever they sit.
const STRONG_WORDS: &[&str] = &[
    "secret",
    "secrets",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "credential",
    "credentials",
    "creds",
    "apikey",
    "privatekey",
    "secretkey",
    "accesskey",
    "authorization",
    "cookie",
    "dockerconfigjson",
    "dockercfg",
    "dsn",
];

// ---------------------------------------------------------------------------
// Value policy
// ---------------------------------------------------------------------------

/// What makes a value a placeholder wherever it sits in it (`[REDACTED]`,
/// `gho_****…`), spelled in lowercase and matched in any case. [`maskable`]
/// and [`ArgRun::mark()`] both look for these, so a new one goes here, once.
const PLACEHOLDER_MARKS: [&str; 2] = ["redacted", "****"];

/// Can this value be a secret at all? False only for empty, boolean/null,
/// obvious placeholders and variable references.
fn maskable(value: &str) -> bool {
    value_bounds(value, 0, value.len(), &mut |to| {
        value[..to].trim_end().len()
    })
    .is_some_and(|(a, b)| {
        maskable_trimmed(&value[a..b], &mut |s: &str| {
            let lower = s.to_ascii_lowercase();
            PLACEHOLDER_MARKS.iter().any(|mark| lower.contains(mark))
        })
    })
}

/// The bounds [`maskable`] judges inside `text[from..to]`: trimmed, and when
/// that is wrapped in one pair of matching quotes, the inside trimmed again.
/// `None` when nothing is left. `end_of(to)` is the end of `text[..to]` with
/// its trailing blanks dropped; it is asked only when a non-blank lies in
/// `text[from..to]`, so a caller may answer it from an earlier `from`.
fn value_bounds(
    text: &str,
    from: usize,
    to: usize,
    end_of: &mut impl FnMut(usize) -> usize,
) -> Option<(usize, usize)> {
    let trimmed = |from: usize, to: usize, end_of: &mut dyn FnMut(usize) -> usize| {
        let a = to - text[from..to].trim_start().len();
        (a < to).then(|| (a, end_of(to)))
    };
    let (a, b) = trimmed(from, to, end_of)?;
    let bytes = text.as_bytes();
    if b - a >= 2 && bytes[a] == bytes[b - 1] && matches!(bytes[a], b'"' | b'\'') {
        return trimmed(a + 1, b - 1, end_of);
    }
    Some((a, b))
}

/// [`maskable`] of a value already trimmed and taken out of its quotes.
/// `marked(s)` says whether `s` holds `redacted` in any case or `****`; every
/// `s` it is asked about is a piece of `v` that ends where `v` ends.
fn maskable_trimmed(v: &str, marked: &mut impl FnMut(&str) -> bool) -> bool {
    const NO_VALUE: &[&str] = &["true", "false", "null", "none", "nil", "~", "undefined"];
    if v.is_empty()
        || NO_VALUE.iter().any(|w| v.eq_ignore_ascii_case(w))
        || is_placeholder(v, marked)
    {
        return false;
    }
    // An auth scheme followed by a placeholder or a variable reference:
    // `Bearer <token>`, `token ***`, `Bearer $TOKEN`, `Bearer ${TOKEN}`.
    // No scheme is longer than six bytes, so only the first seven are read
    // for the space after it.
    if let Some(k) = v.bytes().take(7).position(|b| b == b' ')
        && ["bearer", "basic", "token", "digest"]
            .iter()
            .any(|scheme| v[..k].eq_ignore_ascii_case(scheme))
        && (is_placeholder(v[k + 1..].trim(), marked) || is_var_ref(v[k..].trim()))
    {
        return false;
    }
    !is_var_ref(v)
}

/// `***`, `gho_****…`, `<redacted>`, `[REDACTED]`, `(sensitive value)`, in any
/// case. `marked` is [`maskable_trimmed`]'s.
fn is_placeholder(s: &str, marked: &mut impl FnMut(&str) -> bool) -> bool {
    marked(s)
        || s.bytes().all(|b| b == b'*')
        || (s.starts_with('<') && s.ends_with('>'))
        || (s.starts_with('(') && s.ends_with(')') && {
            let lower = s.to_ascii_lowercase();
            lower.contains("sensitive") || lower.contains("known after apply")
        })
}

/// `$VAR`, `${VAR}`, `${{ secrets.X }}` — a reference, not a value. A bare
/// `$name` counts only in one case (`$DB_PASS`, `$db_pass`): a mixed-case
/// run after `$` is more likely a password that starts with `$`.
fn is_var_ref(v: &str) -> bool {
    if let Some(inner) = v.strip_prefix("${") {
        return inner.ends_with('}');
    }
    let Some(name) = v.strip_prefix('$') else {
        return false;
    };
    let ident = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    ident
        && (name.chars().all(|c| !c.is_ascii_lowercase())
            || name.chars().all(|c| !c.is_ascii_uppercase()))
}

/// Words a strong name is followed by in prose and schema output, never a
/// credential: `password: required`, `token: expired`.
const PROSE_VALUES: &[&str] = &[
    "required",
    "expired",
    "invalid",
    "missing",
    "optional",
    "empty",
    "unset",
    "set",
    "changed",
    "updated",
    "denied",
    "incorrect",
    "wrong",
    "reset",
    "hidden",
    "masked",
    "sensitive",
    "unknown",
    "default",
    "n/a",
];

/// Source code, not data: a type annotation (`password: String,`,
/// `token: Option<String>,`, `password: &str`). A bare capitalised word with
/// no trailing `,`/`;` (`password: Hunter`) is NOT code — it may be the value.
fn is_code_value(v: &str) -> bool {
    let v = v.trim();
    let body = v.trim_end_matches([',', ';']).trim();
    let typeish = !body.is_empty()
        && body.chars().all(|c| {
            c.is_ascii_alphabetic() || matches!(c, '_' | ':' | '<' | '>' | '&' | '\'' | ' ' | '|')
        });
    let punctuated = body.len() < v.len() || body.contains(['<', '&']) || body.contains("::");
    // `let token: String = get_token();` — a typed binding, not a value.
    let binding = v.split_once(" = ").is_some_and(|(ty, _)| {
        !ty.is_empty()
            && ty.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '_' | ':' | '<' | '>' | '&' | '\'' | ' ' | ',')
            })
    });
    // `process.env.DB_PASSWORD,` / `config.get('token'),` — an expression
    // closing an object-literal entry.
    let expression = body.len() < v.len()
        && body.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && (body.contains('.') || body.contains('('))
        && !body.contains(' ');
    let lower = body.to_ascii_lowercase();
    binding
        || expression
        || v.starts_with('=')
        || (typeish && punctuated)
        || matches!(
            lower.as_str(),
            "string" | "str" | "bool" | "int" | "number" | "any" | "bytes" | "secretstr"
        )
}

/// The value test for a name of `strength`. `colon` is the unquoted
/// `name: value` form, which is also how prose, schemas and source code read.
fn value_masks(strength: Strength, value: &str, colon: bool) -> bool {
    let v = value.trim();
    match (strength, colon) {
        (Strength::Meta, _) => maskable(v) && !metadata_value(v),
        // Only an unquoted `name: value` reads a `#` as a comment here.
        (Strength::Hook, colon) => {
            hook_field_word(v, colon).is_none() && value_masks(Strength::Strong, v, colon)
        }
        (Strength::Counter, colon) => !is_count(v) && value_masks(Strength::Strong, v, colon),
        // The tally exemption lives in the plain forms that read it
        // ([`short_tally_len`]); everywhere else a bare `pass` is strong.
        (Strength::Tally, colon) => value_masks(Strength::Strong, v, colon),
        (Strength::Strong, true) => {
            maskable(v)
                && !PROSE_VALUES.contains(&v.to_ascii_lowercase().as_str())
                && !is_yes_no(v)
                && !is_code_value(v)
        }
        (Strength::Weak, true) => secret_like(v),
        (_, false) => maskable(v),
    }
}

/// The end of a bare `webhook` name's value when that value is a plain
/// setting that ends the field on its own: what a [`Strength::Hook`] name
/// leaves readable (#1846). Any other value masks as a strong name's value
/// does, so no later field on the line can be hidden and no printed shape of
/// a URL needs listing. The value is one word, after at most
/// [`MAX_HOOK_LEAD`] blanks, that starts with a letter or digit, holds only
/// letters, digits, `_`, `.` and `-` (at most [`MAX_HOOK_WORD`] bytes), is not
/// credential-shaped ([`hook_word_is_credential`]), and is followed only by
/// blanks, or, when `comment` (an unquoted value), by blanks and a `#`
/// comment that holds no `/`, `=` or `:`, no credential-shaped word and no
/// strong secret name ([`names_a_secret`]): `enabled`, `cert-manager-webhook`,
/// `enabled  # set by helm`.
/// A quoted value reaches here without its quotes and must be the word alone
/// (`{"webhook": "enabled"}`): inside quotes a `#` is text, so
/// `"enabled # https://…"` masks (#1910 review).
fn hook_field_word(value: &str, comment: bool) -> Option<usize> {
    let b = value.as_bytes();
    let i = b
        .iter()
        .take(MAX_HOOK_LEAD + 1)
        .take_while(|c| c.is_ascii_whitespace())
        .count();
    if i > MAX_HOOK_LEAD {
        return None;
    }
    let n = b[i..]
        .iter()
        .take(MAX_HOOK_WORD + 1)
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
        .count();
    if n == 0 || n > MAX_HOOK_WORD || !b[i].is_ascii_alphanumeric() {
        return None;
    }
    let rest = &value[i + n..];
    let after = rest.trim_start();
    // A comment is read only up to [`MAX_HOOK_COMMENT`] bytes and must hold no
    // `/`, `=` or `:` and no credential-shaped word, so a URL, a path, an id or
    // a `name=value` field left in it (`disabled # was hooks.example.com/h/<id>`,
    // `enabled #password=<secret>`) masks (#1910 review). Nor may it name a
    // secret: the word after `# password` may be one too plain to look like a
    // credential (#2009).
    let note = comment
        && after.starts_with('#')
        && after.len() < rest.len()
        && after.len() <= MAX_HOOK_COMMENT
        && !after.contains(['/', '=', ':'])
        && !after
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
            .any(|w| hook_word_is_credential(w) || names_a_secret(w));
    let alone = after.is_empty() || note;
    (alone && !hook_word_is_credential(&value[i..i + n])).then_some(i + n)
}

/// Is this word of a setting's `#` comment a strong secret name (`password`,
/// `token`)? A bare `pass` (`# all tests pass`), a weak name (`auth`), a
/// metadata name (`token_url`) and `webhook` itself are ordinary words in a
/// comment, so they do not count.
fn names_a_secret(word: &str) -> bool {
    name_strength(word) == Some(Strength::Strong)
}

/// The most blanks [`hook_field_word`] reads before the word.
const MAX_HOOK_LEAD: usize = 16;

/// The longest plain setting word [`hook_field_word`] accepts.
const MAX_HOOK_WORD: usize = 64;

/// The longest `#` comment [`hook_field_word`] reads after a setting word.
const MAX_HOOK_COMMENT: usize = 256;

/// A plain word that still reads as a credential, so a bare `webhook` name
/// masks it (#1910 review): it is mixed-case with a digit (`Zq9vKhunter7Xw`),
/// has a `-`/`_`/`.` group of 16+ bytes (a hex or letters-only token), a run
/// of 7+ digits (an id), a group of 8+ bytes that mixes letters and digits
/// (`a1b2c3d4e5f6`), or two or more groups that mix letters and digits (a
/// UUID). `enabled`, `v2`, `cert-manager-webhook` and `deploy-2024` are not.
fn hook_word_is_credential(word: &str) -> bool {
    let b = word.as_bytes();
    let digit = b.iter().any(u8::is_ascii_digit);
    let mixed = b.iter().any(u8::is_ascii_uppercase) && b.iter().any(u8::is_ascii_lowercase);
    let groups = || word.split(['-', '_', '.']);
    let long = groups().any(|g| g.len() >= 16);
    let digit_run = b.split(|c| !c.is_ascii_digit()).any(|run| run.len() >= 7);
    let mixed_groups = groups()
        .filter(|g| {
            g.bytes().any(|c| c.is_ascii_digit()) && g.bytes().any(|c| c.is_ascii_alphabetic())
        })
        .count();
    let long_mixed = groups().any(|g| {
        g.len() >= 8
            && g.bytes().any(|c| c.is_ascii_digit())
            && g.bytes().any(|c| c.is_ascii_alphabetic())
    });
    (digit && mixed) || long || digit_run || mixed_groups >= 2 || long_mixed
}

/// A bare `YES`/`NO`, optionally closing a parenthesis: MySQL's
/// `Access denied for user 'u'@'h' (using password: YES)` reports whether a
/// password was sent, not the password.
fn is_yes_no(value: &str) -> bool {
    let word = value.trim_end_matches(')').trim();
    word.eq_ignore_ascii_case("yes") || word.eq_ignore_ascii_case("no")
}

/// Does `value` look like metadata rather than a credential: a URL, a path, a
/// number, a reference (`$X`, `${X}`), a plain word, or a lowercase
/// k8s/host-style name (`pg-auth`, `postgres-password`, `auth.example.com`)?
fn metadata_value(value: &str) -> bool {
    // Judge the first word: a mid-line value runs to the end of the line and
    // may carry the closing `}`/`,` of the structure around it.
    let v = value
        .trim()
        .split([' ', '\t', ',', '}', ')', ';'])
        .next()
        .unwrap_or("")
        .trim_matches(['"', '\'']);
    v.contains("://")
        || v.starts_with(['/', '~', '$'])
        || v.starts_with("./")
        || v.chars().all(|c| c.is_ascii_digit() || c == '.')
        || v.chars().all(|c| c.is_ascii_alphabetic())
        || v.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '/' | '_' | ':')
        })
}

/// An HTTP credential header whose value (`Bearer …`, `Basic …`) has spaces
/// by design — never read as prose, even after a label (`curl --trace-ascii`
/// prints `001f: Authorization: Bearer …`).
fn is_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "x-auth-token"
            | "private-token"
            | "api-key"
    )
}

/// For a WEAK name in a prose-shaped form: the value must look like a
/// credential — one word of at least 8 characters that is not a plain word,
/// number, duration, or identifier/type expression. A bare `pass:` out of key
/// position is judged the same way on the first word of its unquoted value
/// ([`first_word`]).
fn secret_like(value: &str) -> bool {
    let v = value.trim().trim_end_matches([',', ';']);
    if !maskable(v) || v.chars().any(char::is_whitespace) || v.chars().count() < 8 {
        return false;
    }
    let all = |f: fn(char) -> bool| v.chars().all(f);
    let plain_word = all(|c| c.is_ascii_alphabetic())
        && (all(|c| c.is_ascii_lowercase())
            || all(|c| c.is_ascii_uppercase())
            || v.chars().skip(1).all(|c| c.is_ascii_lowercase()));
    let number = all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+'));
    let duration = v.starts_with(|c: char| c.is_ascii_digit())
        && all(|c| c.is_ascii_digit() || matches!(c, '.' | 'n' | 's' | 'u' | 'µ' | 'm' | 'h'));
    let code =
        all(|c| c.is_ascii_alphabetic() || matches!(c, '_' | ':' | '<' | '>' | '&' | '\'' | '.'));
    !(plain_word || number || duration || code)
}

// ---------------------------------------------------------------------------
// Secret-named values
// ---------------------------------------------------------------------------

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')
}

/// The name at the end of `head` (after trimming trailing blanks and quotes),
/// with any leading `-`/`--` flag dashes removed.
fn tail_name(head: &str) -> &str {
    let head = head.trim_end_matches([' ', '\t', '"', '\'']);
    let start = head
        .char_indices()
        .rev()
        .take_while(|&(_, c)| is_name_char(c))
        .last()
        .map_or(head.len(), |(i, _)| i);
    head[start..].trim_start_matches('-')
}

/// `"name": "value"` or `"name": 123` anywhere — JSON, pretty or minified.
static JSON_PAIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#""((?:[^"\\\n]|\\.)+)"[ \t]*:[ \t]*(?:"((?:[^"\\\n]|\\.)*)"|(-?[0-9][0-9.eE+\-]*))"#,
    )
    .expect("json pair regex is valid")
});

/// `{"name": "X", "value": "V"}` — ECS / k8s-as-JSON env entries.
static NAME_VALUE_JSON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""name"\s*:\s*"((?:[^"\\\n]|\\.)*)"\s*,\s*"value"\s*:\s*"((?:[^"\\\n]|\\.)*)""#)
        .expect("name/value regex is valid")
});

/// `"NAME=value"` inside a JSON string — `docker inspect`'s `.Config.Env`.
static ENV_STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""[A-Za-z_.][A-Za-z0-9_.\-]*=(?:[^"\\\n]|\\.)*""#)
        .expect("env string regex is valid")
});

/// A mid-line `NAME=` / `--name=` (after a separator, quote or `?`/`&`).
static INLINE_EQ: LazyLock<Regex> = LazyLock::new(|| {
    // No `^`/newline alternative: line-start forms are `line_spans`' job, and
    // matching every line start only to discard it was the cost on
    // name-per-line floods.
    Regex::new(r#"[ \t;|&'"(?,{\[](?:--?)?[A-Za-z_][A-Za-z0-9_.\-]*="#)
        .expect("inline eq regex is valid")
});

/// A mid-line `name:` / `Name: ` (after whitespace, a quote or a bracket).
static INLINE_COLON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"[ \t'"(\[{,][A-Za-z_][A-Za-z0-9_.\-]*:"#).expect("inline colon regex is valid")
});

/// `--name value` (a secret-named flag with its value as the next word).
static FLAG_SPACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(?:^|\s)--([A-Za-z][A-Za-z0-9\-]*)[ \t]+([^\s\-]\S*)")
        .expect("flag regex is valid")
});

/// A line-start assignment head: optional list/quote/diff markers and an
/// `export`/`declare -x`/`set` keyword, a name (optionally quoted, may start
/// with `.`), then `=` or `:`. The value is parsed by hand from the match end.
static LINE_HEAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^[ \t]*(?:[-*>+<][ \t]+)*(?:(?:export|declare[ \t]+-x|set)[ \t]+)?["']?[A-Za-z_.][A-Za-z0-9_.\-]*["']?[ \t]*[=:]"#,
    )
    .expect("line head regex is valid")
});

/// `name  value` — a table row (vault `kv get`, `.netrc` lines) whose value
/// is one word.
static WS_ROW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([ \t]*)([A-Za-z_.][A-Za-z0-9_.\-]*)([ \t]+)(\S(?:.*\S)?)[ \t]*$")
        .expect("row regex is valid")
});

/// k8s `name: X` (optionally a list item) — the key of a following `value:`.
static K8S_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^[ \t]*(?:-[ \t]+)?name:[ \t]*["']?([A-Za-z_.][A-Za-z0-9_.\-]*)["']?[ \t]*$"#)
        .expect("k8s name regex is valid")
});

/// k8s `value: V`.
static K8S_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[ \t]*(?:-[ \t]+)?value:[ \t]*").expect("k8s value regex is valid")
});

/// `.netrc` inline `password V`.
static NETRC_PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|\s)(?:password|passwd)[ \t]+(\S+)").expect("netrc regex is valid")
});

/// Where the `"` closing a JSON string that starts at `from` sits.
fn json_string_end(text: &str, from: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            b'\n' => return None,
            _ => i += 1,
        }
    }
    None
}

fn json_pair_spans(text: &str, names: &mut Names, spans: &mut Vec<Span>) {
    if !text.contains("\":") && !text.contains("\" :") && !text.contains("\"\t:") {
        return;
    }
    // Each search resumes at the end of the previous VALUE, not of the match,
    // so the quote closing one value can open the next name. Escaped nested
    // JSON (`"{"password":"…"}"` once decoded) would otherwise misalign and
    // hide the pair. Every step moves forward, so this stays linear.
    let mut pos = 0;
    while pos < text.len() {
        let Some(m) = JSON_PAIR.find_at(text, pos) else {
            break;
        };
        let Some(name_end) = json_string_end(text, m.start() + 1) else {
            break;
        };
        let name = &text[m.start() + 1..name_end];
        let after = text[name_end + 1..m.end()].trim_start_matches([' ', '\t', ':']);
        let value_start = m.end() - after.len();
        let (vs, ve) = if after.starts_with('"') {
            (value_start + 1, m.end() - 1)
        } else {
            (value_start, m.end())
        };
        pos = ve.max(name_end + 1).max(m.start() + 1);
        if vs <= ve
            && let Some(strength) = names.get(name)
            && value_masks(strength, &text[vs..ve], false)
        {
            spans.push(named(vs, ve));
        }
    }
}

fn name_value_json_spans(text: &str, names: &mut Names, spans: &mut Vec<Span>) {
    if !text.contains("\"value\"") {
        return;
    }
    for caps in NAME_VALUE_JSON.captures_iter(text) {
        let (Some(name), Some(value)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        if let Some(strength) = names.get(name.as_str())
            && value_masks(strength, value.as_str(), false)
        {
            spans.push(named(value.start(), value.end()));
        }
    }
}

fn env_string_spans(text: &str, names: &mut Names, spans: &mut Vec<Span>) {
    if !text.contains('"') || !text.contains('=') {
        return;
    }
    for m in ENV_STRING.find_iter(text) {
        let body = &text[m.start() + 1..m.end() - 1];
        let Some((name, value)) = body.split_once('=') else {
            continue;
        };
        let vs = m.start() + 1 + name.len() + 1;
        if let Some(strength) = names.get(name)
            && value_masks(strength, value, false)
        {
            spans.push(named(vs, vs + value.len()));
        }
    }
}

/// A single-quoted or symbol key with its value: Python dict/repr
/// (`{'password': 'V'}`, `environ({'GITHUB_TOKEN': 'V'})`), tuples
/// (`('password', 'V')`), subscript assignment (`os.environ['API_TOKEN'] =
/// 'V'`), and Ruby (`'password' => 'V'`, `:password => "V"`).
static QUOTED_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:'([A-Za-z_.][A-Za-z0-9_.\-]*)'\]?|:([A-Za-z_][A-Za-z0-9_]*))[ \t]*(?::|=>|,|=)[ \t]*(?:'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)")"#,
    )
    .expect("quoted key regex is valid")
});

fn quoted_key_spans(text: &str, names: &mut Names, spans: &mut Vec<Span>) {
    if !text.contains('\'') && !text.contains("=>") {
        return;
    }
    // Resume at the end of each VALUE, so `'a': 'b', 'password': 'V'` and a
    // value's closing quote opening the next key both align (linear).
    let mut pos = 0;
    while pos < text.len() {
        let Some(caps) = QUOTED_KEY.captures_at(text, pos) else {
            break;
        };
        let (Some(whole), Some(name)) = (caps.get(0), caps.get(1).or_else(|| caps.get(2))) else {
            break;
        };
        let Some(value) = caps.get(3).or_else(|| caps.get(4)) else {
            break;
        };
        pos = value.end().max(whole.start() + 1);
        if let Some(strength) = names.get(name.as_str())
            && value_masks(strength, value.as_str(), false)
        {
            spans.push(named(value.start(), value.end()));
        }
    }
}

/// Credentials passed as short flags on a command line — what `set -x`
/// traces, `ps` and `history` print. Command-aware: the flag means a
/// password only for these tools (`-P` is psql's port, `-p` ssh's).
/// `(command, flag regex)`; group 1 is the value.
static ARGV_FLAGS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        // mysql family: `-pVALUE` (attached only; a bare `-p` prompts).
        ("mysql", r#"(?:^|\s)-p('[^'\n]*'|"[^"\n]*"|[^\s'"]\S*)"#),
        ("mariadb", r#"(?:^|\s)-p('[^'\n]*'|"[^"\n]*"|[^\s'"]\S*)"#),
        // curl `-u user:VALUE`, a flag cluster ending in `u` (`-su`,
        // `-fsSu`), or `--user user:VALUE`.
        (
            "curl",
            r#"(?:^|\s)(?:-[A-Za-z]*u|--user)[ \t=]*['"]?[^\s:'"]*:([^\s'"]+)"#,
        ),
        // `docker|podman|helm registry login -p VALUE` / `-p=VALUE` / `-up V`.
        (" login", r"(?:^|\s)-[a-zA-Z]*p(?:[ \t]+|=)(\S+)"),
        ("sshpass", r"(?:^|\s)-p[ \t]*(\S+)"),
        ("redis-cli", r"(?:^|\s)-a[ \t]+(\S+)"),
        ("mongo", r"(?:^|\s)-p[ \t]+(\S+)"),
        ("smbclient", r"(?:^|\s)-U[ \t]*[^\s%]*%(\S+)"),
        ("zip", r"(?:^|\s)-P[ \t]+(\S+)"),
        ("unzip", r"(?:^|\s)-P[ \t]+(\S+)"),
        ("7z", r"(?:^|\s)-p(\S+)"),
        ("rar", r"(?:^|\s)-p(\S+)"),
        ("openssl", r"pass:(\S+)"),
        ("ngrok", r"authtoken[ \t]+(\S+)"),
        (
            "keytool",
            r"(?:^|\s)-(?:src|dest)?(?:storepass|keypass)[ \t]+(\S+)",
        ),
        ("lftp", r"(?:^|\s)-u[ \t]+[^\s,]*,(\S+)"),
        // `htpasswd -b[other flags] FILE USER PASSWORD`.
        (
            "htpasswd",
            r"(?:^|\s)-[a-zA-Z]*b[a-zA-Z]*[ \t]+\S+[ \t]+\S+[ \t]+(\S+)",
        ),
    ]
    .into_iter()
    .map(|(cmd, re)| (cmd, Regex::new(re).expect("argv flag regex is valid")))
    .collect()
});

/// `.npmrc` registry credentials: `//host/:_authToken=V`, `:_auth=V`,
/// `:_password=V` — any value but a `${VAR}` reference.
static NPMRC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r":_(?:authToken|auth|password)[ 	]*=[ 	]*(\S+)").expect("npmrc regex is valid")
});

fn npmrc_spans(text: &str, spans: &mut Vec<Span>) {
    if !text.contains(":_") {
        return;
    }
    for caps in NPMRC.captures_iter(text) {
        if let Some(v) = caps.get(1)
            && maskable(v.as_str())
        {
            spans.push(named(v.start(), v.end()));
        }
    }
}

static ARGV_CMD_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    let patterns: Vec<String> = ARGV_FLAGS
        .iter()
        .map(|(cmd, _)| regex::escape(cmd))
        .collect();
    RegexSet::new(&patterns).expect("argv cmd regex set is valid")
});

/// Flag values judged per command line before the rest is masked whole.
const ARGV_FLAG_CAP: usize = 256;

fn argv_flag_spans(text: &str, spans: &mut Vec<Span>) {
    let matched = ARGV_CMD_SET.matches(text);
    if !matched.matched_any() {
        return;
    }
    for idx in matched {
        let (cmd, re) = &ARGV_FLAGS[idx];
        // Each word-bounded occurrence of the command, scanned to its line
        // end once (a later occurrence on an already-scanned line is skipped).
        let mut scanned_to = 0;
        for (at, _) in text.match_indices(cmd) {
            if at < scanned_to {
                continue;
            }
            // The rest of the word counts as the command (`mysqldump`,
            // `mysqladmin`); what follows must be a blank.
            let from = at
                + cmd.len()
                + text[at + cmd.len()..]
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
                    .count();
            let before_ok = text[..at]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                || cmd.starts_with(' ');
            let after_ok = text[from..]
                .chars()
                .next()
                .is_none_or(|c| c.is_whitespace());
            if !(before_ok && after_ok) {
                continue;
            }
            let eol = text[from..].find('\n').map_or(text.len(), |i| from + i);
            scanned_to = eol;
            for (k, caps) in re.captures_iter(&text[from..eol]).enumerate() {
                // A line carrying thousands of flag values is not a command
                // line; past the cap, mask the rest of it rather than pay a
                // capture per flag (fail toward masking, bounded time).
                if k >= ARGV_FLAG_CAP {
                    let at = caps.get(0).map_or(from, |m| from + m.start());
                    spans.push(named(at, eol));
                    break;
                }
                if let Some(v) = caps.get(1) {
                    let (vs, ve) = unquote(0, v.as_str());
                    if ve > vs && maskable(&v.as_str()[vs..ve]) {
                        spans.push(named(from + v.start() + vs, from + v.start() + ve));
                    }
                }
            }
        }
    }
}

/// End of the line containing `from` (exclusive of `\r\n`/`\n`), cached in
/// `cache` so a run of matches on one long line finds its end once — a fresh
/// search per match is quadratic on a 5 MB single line.
fn line_end(text: &str, from: usize, cache: &mut (usize, usize)) -> usize {
    if from < cache.0 || from > cache.1 {
        let raw = text[from..].find('\n').map_or(text.len(), |i| from + i);
        *cache = (from, raw);
    }
    let end = cache.1;
    if end > from && text.as_bytes()[end - 1] == b'\r' {
        end - 1
    } else {
        end
    }
}

/// One run of `name=` values inside a parenthesis that all end at the same
/// `,` or `)`. Each value runs from its own start to that delimiter, so the
/// values are suffixes of one stretch of text, and what the value tests read
/// near that delimiter is found once per run, not once per match. A fresh
/// search per match walks a long tail once per match (#1508, #1532).
struct ArgRun {
    /// Start of the search that found `at`.
    from: usize,
    /// The first `,` or `)` at or after `from` on its line, or the line's end.
    at: usize,
    /// `(to, end)`: the end of `text[from..to]` with its trailing blanks
    /// dropped, for `to` = `at` and for one other `to` (inside a quote).
    ends: [(usize, usize); 2],
    /// Start of the last [`PLACEHOLDER_MARKS`] entry in `text[from..at]`, in
    /// any case, once looked for.
    mark: Option<Option<usize>>,
}

impl ArgRun {
    fn new() -> Self {
        ArgRun {
            from: usize::MAX,
            at: 0,
            ends: [(usize::MAX, 0); 2],
            mark: None,
        }
    }

    /// Offset from `from` of the first `,` or `)` before `eol`, the end of
    /// `from`'s line. A match that starts inside the current run reuses its
    /// delimiter, or that there is none.
    fn delimiter(&mut self, text: &str, from: usize, eol: usize) -> Option<usize> {
        if from < self.from || from > self.at {
            let at = text[from..eol].find([',', ')']).map_or(eol, |i| from + i);
            *self = ArgRun {
                from,
                at,
                ..ArgRun::new()
            };
        }
        (self.at < eol).then(|| self.at - from)
    }

    /// The end of the run's text up to `to`, with its trailing blanks dropped.
    fn trimmed_end(&mut self, text: &str, to: usize) -> usize {
        let slot = usize::from(to != self.at);
        if self.ends[slot].0 != to {
            self.ends[slot] = (to, self.from + text[self.from..to].trim_end().len());
        }
        self.ends[slot].1
    }

    /// Start of the last placeholder mark in the run (see `mark`).
    fn mark(&mut self, text: &str) -> Option<usize> {
        let (from, at) = (self.from, self.at);
        *self
            .mark
            .get_or_insert_with(|| last_mark(&text.as_bytes()[from..at]).map(|p| from + p))
    }

    /// Is the value from `start` to the run's delimiter a variable passed
    /// along ([`is_arg_reference`]) or no secret at all ([`maskable`])? The
    /// answer is theirs for `text[start..at]`, read without walking the run's
    /// tail again. Past the trimmed end there are only blanks and at most one
    /// quote, so a mark that starts at or after a piece's start lies inside
    /// that piece. Keeping the mark's position is more than this caller
    /// needs: `inline_spans` uses it to tell a skip caused by a mark in
    /// this value's stretch from one caused by a variable passed along.
    fn skips(&mut self, text: &str, start: usize, name: &str) -> bool {
        let end = self.trimmed_end(text, self.at).max(start);
        if is_arg_reference(&text[start..end], name) {
            return true;
        }
        let at = self.at;
        let Some((a, b)) = value_bounds(text, start, at, &mut |to| self.trimmed_end(text, to))
        else {
            return true;
        };
        let mark = self.mark(text);
        !maskable_trimmed(&text[a..b], &mut |s: &str| {
            mark.is_some_and(|m| m >= b - s.len())
        })
    }
}

/// Start of the last [`PLACEHOLDER_MARKS`] entry in `hay`, in any case.
fn last_mark(hay: &[u8]) -> Option<usize> {
    PLACEHOLDER_MARKS
        .iter()
        .filter_map(|needle| {
            hay.windows(needle.len())
                .rposition(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
        })
        .max()
}

/// The last placeholder mark on the line ending at `eol`, found once per line.
fn line_mark(text: &str, eol: usize, cache: &mut (usize, Option<usize>)) -> Option<usize> {
    if cache.0 != eol {
        let ls = text[..eol].rfind('\n').map_or(0, |i| i + 1);
        *cache = (eol, last_mark(&text.as_bytes()[ls..eol]).map(|p| ls + p));
    }
    cache.1
}

/// The end of the line ending at `eol` with its trailing blanks dropped,
/// found once per line: a value after a placeholder is read again for each
/// field, and trimming from the end each time would walk a long blank tail
/// once per field. The line holds a name, so the trim stops on it.
fn trimmed_line_end(text: &str, eol: usize, cache: &mut (usize, usize)) -> usize {
    if cache.0 != eol {
        *cache = (eol, text[..eol].trim_end().len());
    }
    cache.1
}

/// Does `text[from..to]` hold a space? `cache` keeps the last search, from
/// `.0` to the space (or line end) found at `.1`, so a run of labelled fields
/// before one far space reads that stretch once, not once per field (#2009).
/// `eol` is the end of `from`'s line, and `to` is at most `eol`.
fn has_space(text: &str, from: usize, to: usize, eol: usize, cache: &mut (usize, usize)) -> bool {
    if !(cache.0 <= from && from <= cache.1) {
        *cache = (from, text[from..eol].find(' ').map_or(eol, |i| from + i));
    }
    cache.1 < to
}

fn at_line_start(text: &str, at: usize) -> bool {
    at == 0 || text.as_bytes()[at - 1] == b'\n'
}

/// Mid-line forms: `NAME=value`, `name: value`, `--name value`. Line-start
/// forms are [`line_spans`]' job. Each value is scanned only past the end of
/// the previous masked value, so an adversarial run of `token=token=…` stays
/// linear.
fn inline_spans(text: &str, names: &mut Names, spans: &mut Vec<Span>) {
    if text.contains('=') {
        let mut done = 0;
        let mut eol_cache = (usize::MAX, 0);
        let mut arg_run = ArgRun::new();
        let mut parens = Parens::default();
        let mut mark_cache = (usize::MAX, None);
        // End of the last parenthesis run skipped for a placeholder. A field
        // before it is read only because of that placeholder, so its value
        // stops at the next field: read to the end of the line, it could hide
        // a later field that a whole-run skip still read (`(sensitive value)`).
        let mut read_ahead = 0;
        // The next plain stop (blank, `&`, quote) at or after `.0`, found at
        // `.1`: a run of short values before one far stop (`,auth=a,auth=a…`
        // before a placeholder) reads that stretch once, not once per match.
        let mut stop_cache = (usize::MAX, 0usize);
        let mut it = INLINE_EQ.find_iter(text).peekable();
        while let Some(m) = it.next() {
            let head = m.as_str();
            let start = m.end();
            // The name starts after the lead separator, which may be the `\n`
            // ending the previous line: then this is a line-start form.
            let name_at =
                m.start() + head.len() - head.trim_start_matches(|c: char| !is_name_char(c)).len();
            if start < done || at_line_start(text, name_at) || text[start..].starts_with('=') {
                continue;
            }
            let Some(strength) = names.get(tail_name(&head[..head.len() - 1])) else {
                continue;
            };
            let lead = head.chars().next().filter(|c| !is_name_char(*c));
            let eol = line_end(text, start, &mut eol_cache);
            // Inside a call's argument list (`Client(api_key=api_key, …)`), a
            // value closed by `,`/`)` that is the name itself, an attribute path,
            // a call, or a lowercase snake identifier is a variable passed along.
            // Anything else — a mixed-case or digit-bearing word, or a value with
            // no closing `,`/`)` (`INFO (pid 12 token=…`) — takes the normal path.
            if parens.depth_at(text, name_at) > 0
                && !matches!(text[start..].chars().next(), Some('"' | '\''))
                && let Some(len) = arg_run.delimiter(text, start, eol)
                && arg_run.skips(text, start, tail_name(&head[..head.len() - 1]))
            {
                done = start + len;
                if arg_run.mark(text).is_some_and(|mk| mk >= start)
                    && let Some(next) = it.peek().map(|n| n.start()).filter(|&c| c < start + len)
                {
                    let end = start + text[start..next].trim_end().len();
                    let v = &text[start..end];
                    if !v.is_empty()
                        && !is_arg_reference(v, tail_name(&head[..head.len() - 1]))
                        && value_masks(strength, v, false)
                    {
                        spans.push(named(start, end));
                    }
                    done = next;
                    read_ahead = read_ahead.max(start + len);
                }
                continue;
            }
            let (vs, ve) = match text[start..eol].chars().next() {
                Some(q @ ('"' | '\'')) => {
                    let inner = &text[start + 1..eol];
                    (
                        start + 1,
                        start + 1 + closing_quote(inner, q).unwrap_or(inner.len()),
                    )
                }
                _ => {
                    // A strong name masks to the end of the line (a password
                    // with spaces is still one password); a weak one, or a
                    // value inside a quoted/query context, stops at its delimiter.
                    // A bare `webhook` name reads as strong; a plain setting
                    // is let through below (#1846).
                    let to_end = matches!(
                        strength,
                        Strength::Strong | Strength::Counter | Strength::Tally | Strength::Hook
                    );
                    let stop = |c: char| match lead {
                        Some(q @ ('"' | '\'')) => c == q,
                        Some('?' | '&') => c == '&' || c.is_whitespace(),
                        _ if to_end => false,
                        _ => c.is_whitespace() || matches!(c, '&' | '"' | '\''),
                    };
                    // A plain `… pass=5` (#1342): not a `--pass=` flag, not a
                    // query string's `&pass=`, not quoted or inside a `{…}`.
                    let plain = matches!(lead, Some(' ' | '\t' | ';' | '|' | '('))
                        && !head[1..].starts_with('-');
                    if strength == Strength::Tally
                        && plain
                        && let Some(n) = short_tally_len(&text[start..eol])
                    {
                        done = start + n;
                        continue;
                    }
                    let tally = (strength == Strength::Counter
                        && !matches!(lead, Some('"' | '\'' | '?' | '&')))
                    .then(|| tally_len(&text[start..eol]))
                    .flatten();
                    let to_eol = to_end && !matches!(lead, Some('"' | '\'' | '?' | '&'));
                    let len = tally.unwrap_or_else(|| {
                        if to_eol {
                            eol - start
                        } else if !to_end && !matches!(lead, Some('"' | '\'' | '?' | '&')) {
                            // The plain stop set: cached across matches.
                            if !(stop_cache.0 <= start && start <= stop_cache.1) {
                                let at = text[start..eol].find(stop).map_or(eol, |i| start + i);
                                stop_cache = (start, at);
                            }
                            stop_cache.1.min(eol) - start
                        } else {
                            text[start..eol].find(stop).unwrap_or(eol - start)
                        }
                    });
                    (start, start + len)
                }
            };
            // A bare `webhook` setting that ends its field (`webhook=enabled`)
            // masks nothing; spend only its word (#1846).
            if strength == Strength::Hook
                // A quote before the value or before the name
                // (`x 'webhook=enabled # …'`) makes `#` text, not a comment.
                && let Some(end) =
                    hook_field_word(&text[vs..ve], vs == start && !matches!(lead, Some('"' | '\'')))
            {
                done = vs + end;
                continue;
            }
            done = ve.max(start);
            // A quoted value read after a placeholder can run past the run's
            // end, over a field a whole-run skip still read.
            if start < read_ahead {
                done = done.min(read_ahead);
            }
            if ve == eol && vs == start {
                let own_mark = line_mark(text, eol, &mut mark_cache).is_some_and(|mk| mk >= vs);
                if own_mark || start < read_ahead {
                    if let Some(next) = it.peek().map(|n| n.start()).filter(|&c| c < ve) {
                        let end = vs + text[vs..next].trim_end().len();
                        if end > vs && value_masks(strength, &text[vs..end], false) {
                            spans.push(named(vs, end));
                        }
                        done = next;
                        continue;
                    }
                    if own_mark {
                        continue;
                    }
                }
            }
            if value_masks(strength, &text[vs..ve], false) {
                spans.push(named(vs, ve));
            }
        }
    }
    if text.contains(':') {
        let mut done = 0;
        let mut eol_cache = (usize::MAX, 0);
        let mut mark_cache = (usize::MAX, None);
        let mut trim_cache = (usize::MAX, 0);
        let mut space_cache = (usize::MAX, 0);
        let mut it = INLINE_COLON.find_iter(text).peekable();
        while let Some(m) = it.next() {
            let head = m.as_str();
            // `name::` is a path separator (`redact_secret_output::tests::x`
            // in a cargo test line, `std::env`), not a `name: value` field
            // (#1789).
            if text[m.end()..].starts_with(':') {
                continue;
            }
            // The blanks after `:` are skipped here, not matched, so the next
            // `name:` on the line can still use one as its leading separator
            // (`=> Send header: Authorization: Bearer …`).
            let start = m.end() + text[m.end()..].len()
                - text[m.end()..].trim_start_matches([' ', '\t']).len();
            let name_at =
                m.start() + head.len() - head.trim_start_matches(|c: char| !is_name_char(c)).len();
            if start < done || at_line_start(text, name_at) {
                continue;
            }
            let colon = head.rfind(':').unwrap_or(head.len());
            let Some(strength) = names.get(tail_name(&head[..colon])) else {
                continue;
            };
            // A bare `pass:` after another word on its line may be prose ("one
            // record per pass: x"). Its unquoted value keeps every rule of its
            // `Strength::Tally` (the short count skip, the value test) and, on top
            // of them, masks only when the value's first word looks like a
            // credential ("DB pass: <secret> (rotate)", #1449). A quoted value
            // keeps the rules alone.
            let weak_pass = strength == Strength::Tally && !pass_key_position(text, name_at);
            let eol = line_end(text, start, &mut eol_cache);
            let rest = &text[start..eol];
            if rest.starts_with("//") {
                continue;
            }
            let quote = head.chars().next().filter(|c| matches!(c, '"' | '\''));
            // After a label (`Error: token: …`, `main.go:5: token: …`) the value
            // is a message: several words there are prose, not a credential.
            let label = text[..name_at].trim_end_matches([' ', '\t']).ends_with(':');
            let (vs, ve, quoted) = match (quote, rest.chars().next()) {
                (Some(q), _) => (0, closing_quote(rest, q).unwrap_or(rest.len()), true),
                (None, Some(q @ ('"' | '\''))) => {
                    let inner = &rest[1..];
                    (1, 1 + closing_quote(inner, q).unwrap_or(inner.len()), true)
                }
                _ => {
                    if strength == Strength::Tally
                        && head.starts_with([' ', '\t'])
                        && let Some(n) = short_tally_len(rest)
                    {
                        done = start + n;
                        continue;
                    }
                    // The unquoted value runs to the end of the line, so a note or
                    // a next field after the secret is part of it: judge its first
                    // word (`first_word`). When that word is not credential-shaped,
                    // nothing masks and only that word is spent, so a secret-named
                    // field later on the line is still read ("Admin pass: hunter2,
                    // DB pass: <secret>"). This runs once per match, so it and the
                    // short count test above read the value from its front and
                    // stop early; a trim from the end would walk a long blank run
                    // once per match. The search reads to the end of the line only
                    // when no word there qualifies, and then no bare `pass:` that
                    // runs this search is left on it: such a `pass:` starts its own
                    // word, which qualifies, and a name inside a tag word
                    // (`</x(pass:>`) follows an opener, so it is in key position.
                    // When the word passes, the value starts at it: markup
                    // before it is kept, and a line that ends in a tag
                    // (`<p><b>DB pass:</b> <secret></p>`) is not read as a
                    // placeholder from `</b>` to `</p>`.
                    let mut from = 0;
                    if weak_pass {
                        match first_word(rest) {
                            Some((word, end)) if secret_like(word) => from = end - word.len(),
                            first => {
                                done = start + first.map_or(rest.len(), |(_, end)| end);
                                continue;
                            }
                        }
                    }
                    let tally = (strength == Strength::Counter).then(|| tally_len(rest));
                    // Trim only when no count ends the value: a run of counts
                    // (`lastpass: 5 lastpass: 5 …`) reaches here once per match.
                    (
                        from,
                        tally.flatten().unwrap_or_else(|| {
                            trimmed_line_end(text, eol, &mut trim_cache).saturating_sub(start)
                        }),
                        false,
                    )
                }
            };
            if strength == Strength::Hook
                && let Some(end) = hook_field_word(&rest[vs..ve], !quoted)
            {
                done = start + vs + end;
                continue;
            }
            done = start + ve;
            let mut ve = ve;
            if !quoted && line_mark(text, eol, &mut mark_cache).is_some_and(|mk| mk >= start + vs) {
                let Some(next) = it.peek().map(|n| n.start()).filter(|&c| c < start + ve) else {
                    continue;
                };
                done = next;
                // `start` sits past the blanks after the colon, and the next
                // `name:` may lead with one of them, so `next` can be below it.
                ve = next.saturating_sub(start).max(vs);
                ve = vs + rest[vs..ve].trim_end().len();
                if ve == vs {
                    continue;
                }
            }
            let value = &rest[vs..ve];
            let masks = if quoted {
                value_masks(strength, value, false)
            } else if label
                && {
                    let from = start + ve - value.trim_start().len();
                    has_space(text, from, from + value.trim().len(), eol, &mut space_cache)
                }
                && !is_header_name(tail_name(&head[..colon]))
            {
                // Nothing masks here, so a plain `webhook` setting word spends
                // only itself and the fields after it are still read
                // (`Error: webhook: enabled # see a/b password: V`, #1910).
                if strength == Strength::Hook
                    && let Some((word, end)) = first_word(value)
                    && hook_field_word(word, false).is_some()
                {
                    done = done.min(start + vs + end);
                }
                false
            } else {
                value_masks(strength, value, true)
            };
            if masks {
                spans.push(named(start + vs, start + ve));
            }
        }
    }
    if text.contains("--") {
        for caps in FLAG_SPACE.captures_iter(text) {
            let (Some(name), Some(value)) = (caps.get(1), caps.get(2)) else {
                continue;
            };
            if let Some(strength) = names.get(name.as_str())
                && value_masks(strength, value.as_str(), false)
            {
                spans.push(named(value.start(), value.end()));
            }
        }
    }
}

/// Is the bare `pass` starting at `name_at` in key position for the mid-line
/// colon form (#1449)? It is when:
///
/// - two or more blanks, or a tab, come right before it (indentation or a
///   column: `grep -n`'s `3:  pass:`, `cat -n`, `git blame`, a table row);
/// - only blanks, list, diff and quote markers (`- * > < +`, `"`, `'`) or
///   comment leaders (`#`, `/`) come before it on its line;
/// - it follows `{ , ; & ? ( [` or a quote (blanks between allowed), as in a
///   map, an argument list, a query or a quoted string;
/// - the word before it ends in `:` (a `file:line:` prefix or a label),
///   starts with `-` (a flag, `-passout pass:x`, or a dash, `x -- pass: y`),
///   or is a field's value (`user: admin pass: x`, `user=admin pass: x`,
///   Go's `{User:admin Pass:x}`).
///
/// After any other word it may be prose, as in "the second pass: done", and
/// the caller masks its unquoted value only when the value's first word
/// ([`first_word`]) looks like a credential, besides its usual rules. A quoted
/// value, every other name and the `pass=` form keep their rules.
///
/// Each scan stops at a newline, a blank or the first byte that does not
/// qualify, and reads at most two words back, so a long line stays linear.
fn pass_key_position(text: &str, name_at: usize) -> bool {
    let before = &text.as_bytes()[..name_at];
    let blank = |b: u8| matches!(b, b' ' | b'\t');
    let gap = before.iter().rev().take_while(|&&b| blank(b));
    if gap.clone().count() >= 2 || gap.clone().any(|&b| b == b'\t') {
        return true;
    }
    let opener = before.iter().rev().copied().find(|&b| !blank(b));
    if matches!(
        opener,
        Some(b'{' | b',' | b';' | b'&' | b'?' | b'(' | b'[' | b'"' | b'\'')
    ) {
        return true;
    }
    let markers_only = before.iter().rev().take_while(|&&b| b != b'\n').all(|&b| {
        blank(b)
            || matches!(
                b,
                b'-' | b'*' | b'>' | b'<' | b'+' | b'"' | b'\'' | b'#' | b'/'
            )
    });
    if markers_only {
        return true;
    }
    // The word before `pass`, and the one before that, with any opener glued
    // to its front (`{User:admin`, `&{User:admin`) dropped.
    let skip_blanks = |mut i: usize| {
        while i > 0 && blank(before[i - 1]) {
            i -= 1;
        }
        i
    };
    let word_start = |mut i: usize| {
        while i > 0 && !blank(before[i - 1]) && before[i - 1] != b'\n' {
            i -= 1;
        }
        i
    };
    let field = |word: &str| starts_key_field(word.trim_start_matches(['{', '(', '[', '&']));
    let end = skip_blanks(before.len());
    let start = word_start(end);
    let Ok(word) = std::str::from_utf8(&before[start..end]) else {
        return false;
    };
    if word.ends_with(':') || word.starts_with('-') || field(word) {
        return true;
    }
    let prev_end = skip_blanks(start);
    if prev_end == start || prev_end == 0 || before[prev_end - 1] == b'\n' {
        return false;
    }
    std::str::from_utf8(&before[word_start(prev_end)..prev_end])
        .is_ok_and(|prev| prev.ends_with([':', '=']) && field(prev))
}

/// The first blank-separated word of `value` that holds a letter or a digit
/// and is not an HTML tag, and the byte offset in `value` where it ends. A
/// markup mark, a cell border, an arrow, an emoji or a tag before a secret
/// (`**`, `|`, `->`, `🔑`, `<b>`, `</b>`) is not a word to judge. A tag word
/// is one or more tags back to back, each `<name>` or `</name>`: an opening
/// tag (`<b>`, `<span>`), a closing one, nested tags (`<b><i>`, `</i></b>`)
/// and a custom element (`</my-label>`) all count. A value wrapped in tags
/// (`<b>secret</b>`) does not, so it is still the word judged. The value
/// test reads a tag word as a
/// placeholder and never passes it, so skipping one only moves the test to
/// the next word. When no word qualifies, the first blank-separated word is
/// judged, so a value of symbols only is still read. The search stops at the
/// first word that qualifies, and only a line with no such word left is read
/// to its end, so the cost is bounded by the text up to that word.
fn first_word(value: &str) -> Option<(&str, usize)> {
    // Only tags, back to back: `<b>`, `</b>`, `</i></b>`; not `<b>secret</b>`.
    let tag = |w: &str| {
        w.strip_prefix('<')
            .and_then(|t| t.strip_suffix('>'))
            .is_some_and(|t| {
                t.split("><").all(|name| {
                    !name.contains(['<', '>']) && !name.strip_prefix('/').unwrap_or(name).is_empty()
                })
            })
    };
    let word = value
        .split_whitespace()
        .find(|w| w.chars().any(char::is_alphanumeric) && !tag(w))
        .or_else(|| value.split_whitespace().next())?;
    // `word` is a subslice of `value`, so the pointer difference is its offset.
    let end = word.as_ptr() as usize - value.as_ptr() as usize + word.len();
    Some((word, end))
}

/// Parenthesis depth on the current line at a byte offset, advanced
/// incrementally across increasing offsets so a long line is scanned once.
#[derive(Default)]
struct Parens {
    pos: usize,
    depth: i32,
}

impl Parens {
    fn depth_at(&mut self, text: &str, at: usize) -> i32 {
        if at < self.pos {
            *self = Parens::default();
        }
        for &b in &text.as_bytes()[self.pos..at] {
            match b {
                b'(' => self.depth += 1,
                b')' => self.depth = (self.depth - 1).max(0),
                b'\n' => self.depth = 0,
                _ => {}
            }
        }
        self.pos = at;
        self.depth
    }
}

/// An argument value that is code referring to something else: the name
/// itself (`api_key=api_key`), an attribute path (`token=self.token`), a call
/// (`password=get_password()`), or a lowercase snake identifier
/// (`password=password_default`). A mixed-case or digit-bearing bare word is
/// never exempt — that is what a secret literal looks like.
fn is_arg_reference(value: &str, name: &str) -> bool {
    let v = value.trim();
    if v.is_empty() || v == name {
        return !v.is_empty();
    }
    // `head` is `v` up to its first `(`, and must be an identifier path. So
    // the first character that cannot sit in one decides: a `(` ends `head`,
    // and anything else is inside it. Reading on to the end would walk a long
    // value once per match (#1532).
    let (head, call) =
        match v.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':'))) {
            Some(i) if v[i..].starts_with('(') => (&v[..i], true),
            Some(_) => return false,
            None => (v, false),
        };
    let ident = head.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    ident && (call || head.contains('.') || v.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
}

// ---------------------------------------------------------------------------
// Keys glued to a prefix
// ---------------------------------------------------------------------------

/// One change to a line: its bytes `start..end` (empty for an insert) become
/// the text given.
type Edit = (usize, usize, &'static str);

/// A secret-named key glued to a prefix: for an emphasized one, its opening
/// marker's length and its closing marker's span ([`emphasized_key`]), and
/// the name's strength.
type GluedKey = (Option<(usize, usize, usize)>, Strength);

/// What [`grep_prefix`] read after a prefix: where the text after it starts,
/// a context line's two dashes, and what its `key` found there.
type GrepKey<T> = (usize, Option<(usize, usize)>, T);

/// Mask the value of a secret-named key glued to what comes before it, which
/// no other detector reads: a mid-line name needs a blank, a quote or a
/// bracket before it, and a line-start name may follow only blanks and spaced
/// markers. The glues read here are a grep prefix (`config/db.yml:3:password:
/// x`, `path:3:5:`, a context line's `path-3-`), a diff marker (`+password: x`,
/// `-DB_PASSWORD=x`) and markdown emphasis around the key and its colon
/// (`**Password:** x`, `*Password*: x`). Each such line is rewritten so the
/// key follows a label, as in `config/db.yml:3: password: x`, and the mid-line
/// forms are read on that twin ([`glue_edits`]). After a label, a value of
/// one word masks by the name's usual test and a value of several words is a
/// message, kept. A bare `pass` set off by emphasis alone follows a plain word
/// instead, so its value masks only when its first word looks like a
/// credential (#1449). The twin's spans map back into its own line, so a line
/// with no glued secret-named key is never changed here. Every such line goes
/// into one twin, which [`inline_spans`] reads a line at a time, so a 5 MB
/// diff costs one more pass, not one per line. [`redact`] calls this after
/// the plain pass has chosen which escapes to decode, so a glued mask never
/// stops an escape from opening its window.
fn glued_spans(original: &str, view: &View<'_>, names: &mut Names, spans: &mut Vec<Span>) {
    let t: &str = &view.text;
    let mut edits = Vec::new();
    let mut twin = String::new();
    let mut map = Vec::new();
    let mut line_start = 0;
    for raw in t.split_inclusive('\n') {
        let start = line_start;
        line_start += raw.len();
        edits.clear();
        glue_edits(raw, names, &mut edits);
        if edits.is_empty() {
            continue;
        }
        let orig = |k: usize| view.orig(start + k).unwrap_or(original.len());
        // Each byte maps to the origin of the char it is part of, as in a
        // view's own map. In ASCII every byte is a char, so a run is copied
        // whole rather than a char at a time.
        let copy = |twin: &mut String, map: &mut Vec<usize>, from: usize, to: usize| {
            let part = &raw[from..to];
            twin.push_str(part);
            if part.is_ascii() {
                map.extend((from..to).map(orig));
            } else {
                for (k, c) in part.char_indices() {
                    map.extend(std::iter::repeat_n(orig(from + k), c.len_utf8()));
                }
            }
        };
        let mut at = 0;
        for &(s, e, with) in &edits {
            copy(&mut twin, &mut map, at, s);
            twin.push_str(with);
            map.extend(std::iter::repeat_n(orig(s), with.len()));
            at = e;
        }
        copy(&mut twin, &mut map, at, raw.len());
    }
    if !twin.is_empty() {
        let mut local = Vec::new();
        inline_spans(&twin, names, &mut local);
        map_spans(original, Some(&map), &local, spans);
    }
}

/// The edits that make each glued secret-named key on `line` follow a label
/// (see [`glued_spans`]), ascending and apart:
///
/// - a grep prefix glued to the key, `path:3:` or `path:3:5:`, gets a blank
///   after it; a context line's `path-3-` also has its dashes read as colons;
/// - a diff marker, a `+` or `-` that starts the line, gets `: ` after it.
///   When the line's first word reads as a grep prefix with no key after it
///   (`+DB_PASSWORD=Zq9v-2026-Kh7w`, `+DB_PASSWORD=Zq9v:12:Kh7w`), only a
///   plain `=` key is read there. A `:` key or an emphasized key is not: its
///   value would run to the end of the line, so a value of several words
///   would spend an emphasized key after it (`+password-1-x: **Token:** x`);
/// - emphasis that opens right after such a prefix is dropped; elsewhere, at
///   the line start or after a blank, it becomes `: `. Its close, right
///   before or after the colon, is dropped.
///
/// Emphasis alone does not make a bare `pass` a key (`**Pass:** 12/12`): it
/// reads as after an ordinary word (#1449), behind a prefix too
/// (`+**Pass:** 12/12`). So its opening marker becomes two plain words
/// instead of a label: after a field (`Status:`, a grep prefix's `3:`), one
/// word would be that field's value, and a bare `pass` after a value is a
/// key.
///
/// A key is a name ([`is_name_char`]) the redactor reads as secret
/// ([`Names::get`]), followed by `:` or `=` when it is plain and by `:` when
/// it is emphasized.
fn glue_edits(line: &str, names: &mut Names, edits: &mut Vec<Edit>) {
    let bytes = line.as_bytes();
    let mut done = 0;
    // What a key's opening emphasis, or the gap after its prefix, becomes:
    // the label given, or two plain words for an emphasized bare `pass`.
    let label = |(close, strength): GluedKey, label: &'static str, words| {
        let tally = close.is_some() && strength == Strength::Tally;
        (close, if tally { words } else { label })
    };
    let prefix = grep_prefix(line, |at| glued_key(line, at, names));
    if let Some(Some((at, dashes, key))) = prefix {
        if let Some((a, b)) = dashes {
            edits.push((a, a + 1, ":"));
            edits.push((b, b + 1, ":"));
        }
        let (close, with) = label(key, " ", " x x ");
        done = push_key(edits, at, close, with);
    } else if matches!(bytes.first(), Some(b'+' | b'-'))
        && let Some(key) = glued_key(line, 1, names)
        // Behind a grep prefix with no key, only a plain `=` key.
        && (prefix.is_none()
            || (key.0.is_none() && line[1..].trim_start_matches(is_name_char).starts_with('=')))
    {
        let (close, with) = label(key, ": ", " x x ");
        done = push_key(edits, 1, close, with);
    }
    for (p, _) in line.match_indices(['*', '_']) {
        if p < done || (p > 0 && !matches!(bytes[p - 1], b' ' | b'\t')) {
            continue;
        }
        if let Some((open, s, e, strength)) = emphasized_key(line, p, names) {
            let (close, with) = label((Some((open, s, e)), strength), ": ", "x x ");
            done = push_key(edits, p, close, with);
        }
    }
}

/// Push the edits for a key at `at`: its opening emphasis (when `close` is
/// given, the marker before the name) becomes `with`, and its close goes.
/// Returns where the edits end.
fn push_key(
    edits: &mut Vec<Edit>,
    at: usize,
    close: Option<(usize, usize, usize)>,
    with: &'static str,
) -> usize {
    match close {
        Some((open, s, e)) => {
            edits.push((at, at + open, with));
            edits.push((s, e, ""));
            e
        }
        None => {
            edits.push((at, at, with));
            at
        }
    }
}

/// A grep prefix that starts `line`, read by `key` at the text after it:
/// `None` when `line` has no such prefix, and otherwise where that text
/// starts, for a context line (`path-3-`) the two dashes, and what `key`
/// found there, when it found something. A match line is `path:3:` or
/// `path:3:5:`; the path holds no blank or colon. A context line's path ends
/// at a `-`, digits, `-` before any colon or blank. A path can hold such a
/// run itself (`logs/2026-10-24.log-12-`), so each is tried in turn until
/// `key` finds something after one, but only where the name after it holds
/// no later run: that name would run through the real separator
/// (`2026-07-09-pre-push-secret-scan-237.md-7-next` is not a key). A match
/// line with nothing found after it, or a line with such a run and nothing
/// found after any run, is `Some(None)`: a grep prefix with no key, after
/// which [`glue_edits`] reads a diff marker only for a plain `=` key.
fn grep_prefix<T>(
    line: &str,
    mut key: impl FnMut(usize) -> Option<T>,
) -> Option<Option<GrepKey<T>>> {
    let bytes = line.as_bytes();
    let path_end = bytes
        .iter()
        .position(|&b| matches!(b, b':' | b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(bytes.len());
    let digits = |from: usize| {
        bytes[from.min(bytes.len())..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let n = digits(path_end + 1);
    let end = path_end + 1 + n;
    if path_end > 0 && bytes.get(path_end) == Some(&b':') && n > 0 && bytes.get(end) == Some(&b':')
    {
        let col = digits(end + 1);
        let at = if col > 0 && bytes.get(end + 1 + col) == Some(&b':') {
            end + 2 + col
        } else {
            end + 1
        };
        return Some(key(at).map(|k| (at, None, k)));
    }
    let mut found = false;
    let mut pending: Option<(usize, usize)> = None;
    let mut from = 1;
    while let Some(i) = bytes[from.min(path_end)..path_end]
        .iter()
        .position(|&b| b == b'-')
    {
        let a = from + i;
        let n = digits(a + 1);
        if n > 0 && a + 1 + n < path_end && bytes[a + 1 + n] == b'-' {
            found = true;
            if let Some((pa, pb)) = pending
                && line
                    .get(pb + 1..a)
                    .is_some_and(|gap| gap.contains(|c: char| !is_name_char(c)))
                && let Some(k) = key(pb + 1)
            {
                return Some(Some((pb + 1, Some((pa, pb)), k)));
            }
            pending = Some((a, a + 1 + n));
        }
        from = a + 1 + n;
    }
    if let Some((pa, pb)) = pending
        && let Some(k) = key(pb + 1)
    {
        return Some(Some((pb + 1, Some((pa, pb)), k)));
    }
    found.then_some(None)
}

/// A secret-named key glued to a prefix at `at`, plain (followed by `:` or
/// `=`) or emphasized.
fn glued_key(line: &str, at: usize, names: &mut Names) -> Option<GluedKey> {
    if let Some((open, s, e, strength)) = emphasized_key(line, at, names) {
        return Some((Some((open, s, e)), strength));
    }
    let rest = &line[at..];
    if !rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return None;
    }
    let end = rest.find(|c: char| !is_name_char(c)).unwrap_or(rest.len());
    if !rest[end..].starts_with([':', '=']) {
        return None;
    }
    names.get(&rest[..end]).map(|strength| (None, strength))
}

/// A secret-named key wrapped, with its colon, in markdown emphasis (`**`,
/// `__`, `*`, `_`) that opens at `at`: `**Password:**` or `**Password**:`.
/// Returns the opening marker's length, the closing marker's span and the
/// name's strength. `_` is a name character, so `__Password__:` is the key
/// `__Password__` instead, and [`glued_key`] reads it as a plain key.
fn emphasized_key(
    line: &str,
    at: usize,
    names: &mut Names,
) -> Option<(usize, usize, usize, Strength)> {
    let rest = &line[at..];
    let mark = ["**", "__", "*", "_"]
        .into_iter()
        .find(|m| rest.starts_with(m))?;
    let m = mark.len();
    let body = &rest[m..];
    if !body.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return None;
    }
    let end = body.find(|c: char| !is_name_char(c)).unwrap_or(body.len());
    let after = &body[end..];
    let close = if after.starts_with(':') && after[1..].starts_with(mark) {
        (end + 1, end + 1 + m)
    } else if after.starts_with(mark) && after[m..].starts_with(':') {
        (end, end + m)
    } else {
        return None;
    };
    let strength = names.get(&body[..end])?;
    Some((m, at + m + close.0, at + m + close.1, strength))
}

fn leading_indent(line: &str) -> usize {
    line.len() - line.trim_start_matches([' ', '\t']).len()
}

fn is_block_indicator(value: &str) -> bool {
    let v = value.trim_end_matches(|c: char| c.is_ascii_digit());
    matches!(v, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

/// Line-start forms, YAML block-scalar bodies, k8s name/value pairs, table
/// rows and `.netrc` lines.
fn line_spans(text: &str, names: &mut Names, spans: &mut Vec<Span>) {
    // The key line's indent while inside a secret-named block scalar, and the
    // body masked so far: the whole body is ONE span (one mask, not a mask per
    // line — a 5 MB block would otherwise balloon the output).
    let mut block: Option<usize> = None;
    let mut body: Option<(usize, usize)> = None;
    // Lines left in which a `value:` belongs to a secret `name:` just seen,
    // and that name's strength.
    let mut pending_value = 0u8;
    let mut pending_strength = Strength::Strong;
    // A `.netrc` `machine`/`default` block or a vault `Key  Value` table has
    // been seen: bare `password x` rows there are credentials, not prose.
    let mut table_context = false;
    let mut line_start = 0;
    for raw in text.split_inclusive('\n') {
        let start = line_start;
        line_start += raw.len();
        let line = raw.trim_end_matches('\n').trim_end_matches('\r');
        if let Some(key_indent) = block {
            if line.trim().is_empty() {
                continue;
            }
            let indent = leading_indent(line);
            if indent > key_indent {
                let end = start + line.trim_end().len();
                body = Some(body.map_or((start + indent, end), |(s, _)| (s, end)));
                continue;
            }
            block = None;
            if let Some((s, e)) = body.take() {
                spans.push(named(s, e));
            }
        }
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let first_word = trimmed.split_whitespace().next().unwrap_or("");
        let netrc = matches!(first_word, "machine" | "default");
        if netrc || (first_word == "Key" && trimmed.contains("Value")) {
            table_context = true;
        }
        if pending_value > 0 {
            pending_value -= 1;
            if let Some(head) = K8S_VALUE.find(line) {
                let value = line[head.end()..].trim_end();
                let (vs, ve) = unquote(head.end(), value);
                if value_masks(pending_strength, &line[vs..ve], false) {
                    spans.push(named(start + vs, start + ve));
                }
                pending_value = 0;
                continue;
            }
        }
        if (trimmed.starts_with("name:") || trimmed.starts_with("- name:"))
            && let Some(caps) = K8S_NAME.captures(line)
        {
            match caps.get(1).and_then(|n| names.get(n.as_str())) {
                Some(strength) => {
                    pending_value = 3;
                    pending_strength = strength;
                }
                None => pending_value = 0,
            }
            continue;
        }
        if netrc
            && let Some(caps) = NETRC_PASSWORD.captures(line)
            && let Some(value) = caps.get(1)
        {
            spans.push(named(start + value.start(), start + value.end()));
        }
        let Some(head) = LINE_HEAD.find(line) else {
            row_span(line, start, table_context, names, spans);
            continue;
        };
        let sep = &line[head.end() - 1..head.end()];
        let rest = &line[head.end()..];
        if sep == "=" && rest.starts_with('=') {
            continue; // `a == b`
        }
        // `token.c:12:5: warning …`, `secrets.yaml:4: …` — a diagnostic's
        // `path:line:` prefix, not a name/value pair.
        if sep == ":" && rest.starts_with(|c: char| c.is_ascii_digit()) {
            let digits = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            if digits.starts_with(':') {
                continue;
            }
        }
        if rest.starts_with("//") {
            continue; // `https://…`
        }
        let Some(strength) = names.get(tail_name(&line[..head.end() - 1])) else {
            continue;
        };
        let lead = rest.len() - rest.trim_start_matches([' ', '\t']).len();
        let value_start = head.end() + lead;
        let value = line[value_start..].trim_end();
        if value.is_empty() {
            continue;
        }
        if sep == ":" && is_block_indicator(value) {
            block = Some(leading_indent(line));
            continue;
        }
        let (vs, ve) = unquote(value_start, value);
        let quoted = vs != value_start;
        let ve = match (quoted, strength) {
            (false, Strength::Counter) => tally_len(value).map_or(ve, |n| vs + n),
            _ => ve,
        };
        // A plain line-start `pass=5` / `pass: 5` (#1342); a quoted name
        // (`"pass": 5`) is a JSON or quoted form and keeps the mask.
        if strength == Strength::Tally
            && !quoted
            && !line[..head.end()].contains(['"', '\''])
            && short_tally_len(value).is_some()
        {
            continue;
        }
        // `token = get_token(request)` — a spaced `=` (source code, not an env
        // line) whose value is a call, attribute path or `await …` expression.
        let spaced = sep == "=" && line[..head.end() - 1].ends_with([' ', '\t']);
        let colon_unquoted = sep == ":" && !quoted;
        let mut end = ve;
        // #1784: a placeholder mark in a later field on the same line (e.g.
        // `api_key=V password=****` or `api_key: V note: redacted`) must not
        // hide the line-start value. Judge the prefix up to the next inline
        // `=`/`:` field, mirroring #1552 in `inline_spans`. Runs at most once
        // per line, so total work stays linear in input length.
        if !quoted && last_mark(&line.as_bytes()[vs..ve]).is_some() {
            let Some(next) = next_inline_field(&line[vs..ve]) else {
                continue;
            };
            end = vs + line[vs..vs + next].trim_end().len();
            if end <= vs {
                continue;
            }
        }
        let code = spaced && !quoted && is_code_expression(&line[vs..end]);
        // An unquoted bare-webhook setting may carry a `#` comment
        // (`WEBHOOK=enabled # note`); a quoted one may not.
        if strength == Strength::Hook && !quoted && hook_field_word(&line[vs..end], true).is_some()
        {
            continue;
        }
        if !code && value_masks(strength, &line[vs..end], colon_unquoted) {
            spans.push(named(start + vs, start + end));
        }
    }
    if let Some((s, e)) = body {
        spans.push(named(s, e));
    }
}

/// Byte offset within `tail` of the earliest inline `name=` (not `==`) or
/// `name:` (not `::`) field header, or `None` when none appears. Linear in
/// `tail.len()`.
fn next_inline_field(tail: &str) -> Option<usize> {
    let eq = INLINE_EQ
        .find_iter(tail)
        .find(|m| !tail[m.end()..].starts_with('='))
        .map(|m| m.start());
    let colon = INLINE_COLON
        .find_iter(tail)
        .find(|m| !tail[m.end()..].starts_with(':'))
        .map(|m| m.start());
    match (eq, colon) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// A `name  value` row: only for STRONG names, and only where it reads as a
/// table (indented, two+ spaces apart, or inside a `.netrc`/vault table) —
/// `Token expired` at the start of a line is prose.
fn row_span(line: &str, start: usize, table: bool, names: &mut Names, spans: &mut Vec<Span>) {
    // Classify the first word before running the row regex: almost every
    // line's first word is not a secret name, and the regex is the cost.
    let first = line
        .trim_start_matches([' ', '\t'])
        .split([' ', '\t'])
        .next()
        .unwrap_or("");
    if !matches!(
        names.get(first),
        Some(Strength::Strong | Strength::Counter | Strength::Tally | Strength::Hook)
    ) {
        return;
    }
    let Some(caps) = WS_ROW.captures(line) else {
        return;
    };
    let (Some(indent), Some(name), Some(gap), Some(value)) =
        (caps.get(1), caps.get(2), caps.get(3), caps.get(4))
    else {
        return;
    };
    // One word: an indented row counts too (`  password x` in a `.netrc`).
    // Several words: only a real table (two+ spaces apart, or a `.netrc`/vault
    // table seen above) — indented prose keeps its words.
    // A value holding its own two-space gap is more columns (`kubectl get`
    // output), not one value.
    if value.as_str().contains("  ") || value.as_str().contains('\t') {
        return;
    }
    // `requirepass x` (redis), `rootpw x` (slapd): directive names, not prose.
    let directive = matches!(name.as_str(), "requirepass" | "masterauth" | "rootpw");
    let wide = gap.as_str().len() >= 2 || table || directive;
    let tabular = if value.as_str().contains([' ', '\t']) {
        wide
    } else {
        wide || !indent.as_str().is_empty()
    };
    let strength = names.get(name.as_str());
    if tabular
        && matches!(
            strength,
            Some(Strength::Strong | Strength::Counter | Strength::Tally | Strength::Hook)
        )
        && !(strength == Some(Strength::Hook) && hook_field_word(value.as_str(), true).is_some())
        && !(strength == Some(Strength::Counter) && is_count(value.as_str()))
        && !(strength == Some(Strength::Tally) && short_tally_len(value.as_str()).is_some())
        && maskable(value.as_str())
        && !PROSE_VALUES.contains(&value.as_str().to_ascii_lowercase().as_str())
    {
        spans.push(named(start + value.start(), start + value.end()));
    }
}

/// Right-hand side of a spaced source-code assignment: a call
/// (`get_token(request)`, `std::env::var("X")?;`), an attribute or subscript
/// path (`request.form['password']`), or `await`/`new` expression.
fn is_code_expression(value: &str) -> bool {
    let v = value.trim().trim_end_matches(';');
    let ident_start = v.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    let call = ident_start
        && v.split_once('(').is_some_and(|(callee, _)| {
            callee
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':'))
        })
        && v.trim_end_matches(['?', '!']).ends_with(')');
    let path = ident_start
        && !v.contains(' ')
        && v.contains(['.', '['])
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '[' | ']' | '\'' | '"'));
    call || path || v.starts_with("await ") || v.starts_with("new ")
}

/// The span of `value` (which starts at `at`) to mask: inside its quotes when
/// quoted (to the end when the quote never closes), else the whole value.
fn unquote(at: usize, value: &str) -> (usize, usize) {
    match value.chars().next() {
        Some(q @ ('"' | '\'')) => {
            let inner = &value[1..];
            (
                at + 1,
                at + 1 + closing_quote(inner, q).unwrap_or(inner.len()),
            )
        }
        _ => (at, at + value.len()),
    }
}

/// Byte offset of the quote closing `inner` (the text after an opening `q`).
/// Backslash escapes inside double quotes; a doubled `''` inside single quotes
/// (YAML) is a literal quote, not the close.
fn closing_quote(inner: &str, q: char) -> Option<usize> {
    let mut chars = inner.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '\\' && q == '"' {
            chars.next();
        } else if c == q {
            if q == '\'' && chars.peek().is_some_and(|&(_, n)| n == '\'') {
                chars.next();
                continue;
            }
            return Some(i);
        }
    }
    None
}

/// A last segment that makes the name describe the secret rather than hold it.
const METADATA_SUFFIXES: &[&str] = &[
    "url",
    "uri",
    "urls",
    "domain",
    "sock",
    "socket",
    "helper",
    "header",
    "id",
    "ids",
    "name",
    "names",
    "type",
    "types",
    "kind",
    "endpoint",
    "host",
    "hostname",
    "port",
    "path",
    "file",
    "filename",
    "dir",
    "directory",
    "arn",
    "region",
    "env",
    "var",
    "ref",
    "source",
    "provider",
    "method",
    "mode",
    "scheme",
    "algorithm",
    "alg",
    "format",
    "length",
    "len",
    "size",
    "min",
    "max",
    "count",
    "ttl",
    "expiry",
    "expires",
    "expiration",
    "exp",
    "lifetime",
    "timeout",
    "rotation",
    "version",
    "enabled",
    "disabled",
    "required",
    "set",
    "present",
    "exists",
    "hint",
    "policy",
    "label",
    "description",
    "desc",
    "owner",
    "user",
    "username",
    "login",
    "email",
    "account",
    "created",
    "updated",
    "date",
    "time",
    "at",
    "scope",
    "scopes",
    "prefix",
    "suffix",
    "fingerprint",
    "field",
    "fields",
    "location",
    "store",
    "backend",
    "mount",
    "index",
    "pattern",
    "regex",
    "strength",
    "status",
    "state",
    "usage",
    "used",
    "limit",
    "budget",
    "rate",
    "manager",
    "vault",
];

/// Qualifiers that make a `…_key` name a non-secret key.
const NON_SECRET_KEY_QUALIFIERS: &[&str] = &[
    "primary",
    "foreign",
    "sort",
    "partition",
    "public",
    "pub",
    "hash",
    "range",
    "cache",
    "idempotency",
    "row",
    "unique",
    "composite",
    "lookup",
    "map",
    "dict",
    "group",
    "shard",
    "object",
    "i18n",
    "translation",
    "hot",
    "dedup",
    "dedupe",
    "routing",
    "index",
    "known",
    "host",
    "trusted",
];

/// Qualifiers that make a `…_token` name a counter, not a credential.
const TOKEN_COUNT_QUALIFIERS: &[&str] = &[
    "max",
    "min",
    "num",
    "input",
    "output",
    "total",
    "prompt",
    "completion",
    "cache",
    "cached",
    "reasoning",
    "context",
];

/// Most segments a name is split into; the rest are ignored (a name is at
/// most [`MAX_NAME`] bytes).
const MAX_SEGMENTS: usize = 32;

/// Byte ranges of `name`'s segments: split on `_`, `-`, `.` and every other
/// non-alphanumeric byte, and on camelCase / acronym / digit boundaries
/// (`APIKey` → `API`, `Key`). Returns how many ranges were written.
fn segment_ranges(name: &[u8], out: &mut [(usize, usize); MAX_SEGMENTS]) -> usize {
    let mut n = 0;
    let mut push = |a: usize, b: usize, n: &mut usize| {
        if *n < MAX_SEGMENTS && a < b {
            out[*n] = (a, b);
            *n += 1;
        }
    };
    let mut seg_start = 0;
    for i in 0..name.len() {
        let c = name[i];
        if !c.is_ascii_alphanumeric() {
            push(seg_start, i, &mut n);
            seg_start = i + 1;
            continue;
        }
        if i == seg_start {
            continue;
        }
        let p = name[i - 1];
        let next = name.get(i + 1).copied();
        let boundary = if c.is_ascii_uppercase() {
            p.is_ascii_lowercase()
                || p.is_ascii_digit()
                || (p.is_ascii_uppercase() && next.is_some_and(|x| x.is_ascii_lowercase()))
        } else if c.is_ascii_digit() {
            !p.is_ascii_digit()
        } else {
            p.is_ascii_digit()
        };
        if boundary {
            push(seg_start, i, &mut n);
            seg_start = i;
        }
    }
    push(seg_start, name.len(), &mut n);
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every fake credential is built by concatenation so no scanner (this
    // repo's own guards included) sees a whole token literal. None is real.
    fn alnum(n: usize) -> String {
        "aB3dE5gH7jK9mN1pQ2sT4vW6yZ8cF0hL"
            .chars()
            .cycle()
            .take(n)
            .collect()
    }
    fn ghp() -> String {
        ["gh", "p_"].concat() + &alnum(36)
    }
    fn akia() -> String {
        ["AK", "IA"].concat() + "QWERTYUIOP123456"
    }
    /// A made-up password canary.
    fn pw() -> String {
        ["Zq", "9vK", "hunter", "7Xw"].concat()
    }
    fn body() -> String {
        ["MIIEpAIBAAKC", "AQEA"].concat() + &alnum(48)
    }
    fn begin(kind: &str) -> String {
        format!("-----BEGIN {kind}-----")
    }
    fn end(kind: &str) -> String {
        format!("-----END {kind}-----")
    }
    const RSA: &str = "RSA PRIVATE KEY";

    fn masked(text: &str) -> String {
        redact(text).unwrap_or_else(|| text.to_string())
    }

    #[test]
    fn relayed_text_is_masked_and_carries_no_control_or_bidi_character() {
        let tok = ghp();
        let (head, tail) = tok.split_at(12);
        let text = format!(
            "\u{1b}[31mFAIL\u{1b}[0m a\tb\r\nplain {tok}\nsplit {head}\u{200b}{tail}\nbidi \u{202e}x\u{7}"
        );
        let out = redact_for_relay(&text);
        assert!(!out.contains(&tok), "{out}");
        assert_eq!(out.matches("[redacted: GitHub token]").count(), 2, "{out}");
        assert!(out.starts_with("FAIL a b\nplain "), "{out}");
        assert!(out.ends_with("bidi x"), "{out}");
        assert!(
            !out.chars().any(|c| c != '\n' && is_invisible_or_control(c)),
            "{out:?}"
        );
    }

    /// cameronsjo/cadence-hooks#1538: an escape inside a mask that ends
    /// mid-line opens its decoded window, so a pair only decoding reveals past
    /// the mask is masked. The issue's two rows, exactly, then other masks that
    /// stop at a blank (weak names, a query string) and other escapes.
    #[test]
    fn an_escape_inside_a_mid_line_mask_still_decodes() {
        let p = pw();
        let m = NAMED_MARK;
        for (input, want) in [
            (
                format!("x auth=abc\\npassword: {p}\n"),
                format!("x auth={m} {m}\n"),
            ),
            (
                format!("INFO auth=abc\\npassword: {p}\n"),
                format!("INFO auth={m} {m}\n"),
            ),
        ] {
            assert_eq!(masked(&input), want, "{input}");
        }
        for input in [
            format!("x basic_auth=abc\\npassword: {p}\n"),
            format!("x db_pass=abc\\npassword: {p}\n"),
            format!("x ssh_key=abc\\r\\npassword: {p}\r\n"),
            format!("x license_key=abc\\ntoken: {p}\n"),
            format!("GET /a?token=abc\\npassword: {p} HTTP/1.1\n"),
            format!("{{\"log\":\"x auth=abc\\npassword: {p}\"}}\n"),
            format!("\x1b[2mx auth=abc\\npassword: {p}\x1b[m\n"),
        ] {
            assert!(!masked(&input).contains(&p), "{input}");
        }
    }

    /// Each input carries one of the canaries; none may survive. Includes
    /// every Gate 2 (#776 review) repro that leaked on b58b283.
    #[test]
    fn no_canary_survives() {
        let (p, g, a, b) = (pw(), ghp(), akia(), body());
        let glpat = ["gl", "pat-"].concat() + &alnum(20);
        let npm = ["np", "m_"].concat() + &alnum(36);
        let jwt =
            ["ey", "JhbGciOiJIUzI1NiJ9."].concat() + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + &alnum(43);
        let cases: Vec<(String, Vec<String>)> = vec![
            // Critical 1 + Important 1: escapes, ANSI, %XX before a token.
            (format!(r#"{{"log":"line1\n{g}\n"}}"#), vec![g.clone()]),
            (format!(r#"{{"log":"k\t{a}"}}"#), vec![a.clone()]),
            (
                format!(
                    r#"{{"pem":"{}\n{}\n{b}\n{}\n"}}"#,
                    end("CERTIFICATE"),
                    begin(RSA),
                    end(RSA)
                ),
                vec![b.clone()],
            ),
            (
                format!("\x1b[01;31m\x1b[K{g}\x1b[m\x1b[K\n"),
                vec![g.clone()],
            ),
            (format!("\x1b[1;31m{a}\x1b[0m\n"), vec![a.clone()]),
            (format!("gh\x1b[1mp_{}\n", alnum(36)), vec![alnum(36)]),
            (format!("https://x/?q=token%3D{g}\n"), vec![g.clone()]),
            (format!("abc{g}\n"), vec![g.clone()]),
            // Critical 2: URL credentials.
            (
                format!("DATABASE_URL=postgres://app:{p}@db:5432/app\n"),
                vec![p.clone()],
            ),
            (
                format!("redis_url: redis://:{p}@cache:6379\n"),
                vec![p.clone()],
            ),
            (
                format!("remote.origin.url=https://u:{p}@github.com/x.git\n"),
                vec![p.clone()],
            ),
            (
                format!("Cloning https://oauth2:{p}@gitlab.com/x\n"),
                vec![p.clone()],
            ),
            // Critical 3: unquoted values with code-looking characters.
            (format!("DB_PASSWORD={p}(x\n"), vec![p.clone()]),
            (format!("DB_PASSWORD={p}{{\n"), vec![p.clone()]),
            (format!("API_TOKEN=ab]{p}\n"), vec![p.clone()]),
            (format!("DB_PASSWORD={p},\n"), vec![p.clone()]),
            (format!("DB_PASSWORD={p};\n"), vec![p.clone()]),
            (format!("DB_PASSWORD=${p}\n"), vec![p.clone()]),
            (
                "DB_PASSWORD=Horse.battery.staple\n".into(),
                vec!["Horse.battery".into()],
            ),
            ("PIN_PASSWORD=482913\n".into(), vec!["482913".into()]),
            (format!("DB_PASSWORD={p} tail\n"), vec![p.clone()]),
            // Critical 4: PEM/PGP shapes.
            (
                format!(
                    "{}\nVersion: GnuPG v2\nComment: my key\n\n{b}\n=abcd\n{}\n",
                    begin("PGP PRIVATE KEY BLOCK"),
                    end("PGP PRIVATE KEY BLOCK")
                ),
                vec![b.clone()],
            ),
            (
                format!("{}\n\n{b}\n{b}\n", begin("PGP PRIVATE KEY BLOCK")),
                vec![b.clone()],
            ),
            (format!("{}\n\n{b}\n", begin(RSA)), vec![b.clone()]),
            (
                format!("\x1b[32m{}\n{b}\n{}\x1b[0m\n", begin(RSA), end(RSA)),
                vec![b.clone()],
            ),
            (
                format!("{}\n\x1b[32m{b}\x1b[0m\n{}\n", begin(RSA), end(RSA)),
                vec![b.clone()],
            ),
            (format!("{b}\n{}\n", end(RSA)), vec![b.clone()]),
            (
                format!("key: |\n  {}\n  {b}\n  {}\n", begin(RSA), end(RSA)),
                vec![b.clone()],
            ),
            // Important 3: GitLab, npm, JWT.
            (format!("value: {glpat}\n"), vec![glpat.clone()]),
            (format!("value: {npm}\n"), vec![npm.clone()]),
            (format!("value: {jwt}\n"), vec![alnum(43)]),
            // Important 4: name/value pairs and other named forms.
            (
                format!("env:\n- name: DB_PASSWORD\n  value: {p}\n"),
                vec![p.clone()],
            ),
            (
                format!(r#"{{"name": "DB_PASSWORD", "value": "{p}"}}"#),
                vec![p.clone()],
            ),
            (
                format!(
                    "====== Data ======\nKey         Value\n---         -----\npassword    {p}\n"
                ),
                vec![p.clone()],
            ),
            (
                format!("data:\n  .dockerconfigjson: {p}\n  tls.key: {p}\n"),
                vec![p.clone()],
            ),
            (format!("machine h login u password {p}\n"), vec![p.clone()]),
            (
                format!("machine h\n  login u\n  password {p}\n"),
                vec![p.clone()],
            ),
            (format!("Cookie: session={p}\n"), vec![p.clone()]),
            (format!("Set-Cookie: sid={p}; Path=/\n"), vec![p.clone()]),
            (format!("mysql -u root --password={p}\n"), vec![p.clone()]),
            (format!("vault login --token {p}\n"), vec![p.clone()]),
            (
                format!("+ curl -H 'Authorization: token {p}' https://x\n"),
                vec![p.clone()],
            ),
            (format!("password:{p}\n"), vec![p.clone()]),
            (
                format!("[http]\n\textraheader = AUTHORIZATION: basic {p}\n"),
                vec![p.clone()],
            ),
            (
                format!("{}{} token={p} x\n", "x".repeat(1000), " "),
                vec![p.clone()],
            ),
            // Important 5: nested escapes and doubled quotes.
            (
                format!(r#"{{"cfg":"{{\"password\":\"{p}\"}}"}}"#),
                vec![p.clone()],
            ),
            (format!("password: 'it''s{p}'\n"), vec![p.clone()]),
            (
                r#"{"password": 12345678901}"#.into(),
                vec!["12345678901".into()],
            ),
            // The original incidents and basics.
            (format!("unifi:\n  unifi_api_key: {p}\n"), vec![p.clone()]),
            (format!("HOMEPAGE_VAR_UNIFI_KEY={p}\n"), vec![p.clone()]),
            (format!(r#"["HOME=/x","API_TOKEN={p}"]"#), vec![p.clone()]),
            (format!("> Authorization: Bearer {p}\n"), vec![p.clone()]),
            (format!("DB_PASSWORD={p}\r\nX=1\r\n"), vec![p.clone()]),
            (
                format!("data:\n  password: |\n    {p}\n    line2\n"),
                vec![p.clone()],
            ),
            (format!("      + token    = \"{p}\"\n"), vec![p.clone()]),
        ];
        // Round 2 (#776 review 2): strong names mask short, plain-word,
        // numeric, spaced and table-row values in every form.
        let pw = ["pass", "word"].concat();
        let round2: &[(&str, &str)] = &[
            ("{pw}: hunter2\n", "hunter2"),
            ("{pw}: correcthorse\n", "correcthorse"),
            ("{pw}: Hunter\n", "Hunter"),
            ("{pw}: correct horse battery staple\n", "horse"),
            ("{pw}: my_db_pass_x\n", "my_db_pass_x"),
            ("{pw}: Hunter.Twoz\n", "Hunter.Twoz"),
            ("api_key: abc123\n", "abc123"),
            ("secret: s3cr3t\n", "s3cr3t"),
            ("    POSTGRES_PASSWORD: postgres\n", "postgres"),
            ("      - POSTGRES_PASSWORD=postgres\n", "postgres"),
            ("  MYSQL_ROOT_PASSWORD: rootpass99\n", "rootpass99"),
            ("DB_PASSWORD=correct horse battery staple\n", "staple"),
            ("PASSWORD=short\n", "short"),
            ("x=1 DB_PASSWORD=correct horse battery\n", "horse"),
            ("run: DB_PASSWORD=hunter2 ./app\n", "hunter2"),
            ("machine h\n  login u\n  {pw} x\n", "{pw} x"),
            ("machine h\n  login u\n  {pw} hunter2\n", "hunter2"),
            ("Key      Value\n---      -----\n{pw} hunter2\n", "hunter2"),
            (
                "Key      Value\n---      -----\n{pw}    swordfishes\n",
                "swordfishes",
            ),
            ("{pw}    correct horse battery\n", "horse"),
            ("{pw}:hunter2\n", "hunter2"),
            ("{pw} = hunter2\n", "hunter2"),
            ("X-Api-Key: abc123\n", "abc123"),
            ("X-Auth-Token: abc123def\n", "abc123def"),
            ("user: bob, {pw}: hunter2\n", "hunter2"),
            ("- name: DB_PASSWORD\n  value: swordfish\n", "swordfish"),
            ("token: abcdefghijkl\n", "abcdefghijkl"),
            ("github.com:\n    oauth_token: abcdefgh12\n", "abcdefgh12"),
            ("{pw}: 12h30m5s\n", "12h30m5s"),
            ("{pw}: 12345678\n", "12345678"),
            ("db_{pw}: 123456\n", "123456"),
            ("client_secret: 20240101\n", "20240101"),
            ("secret_key_base: abcdef\n", "abcdef"),
            ("Set-Cookie: theme=dark; Path=/\n", "dark"),
            // Round 3 (#776 review 3): glued names, directives, Meta values,
            // `.netrc` variants.
            ("PGPASSWORD=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("+ PGPASSWORD=Zq9vKh7wR psql -h db\n", "Zq9vKh7wR"),
            ("[\"PGPASSWORD=Zq9vKh7wR\"]\n", "Zq9vKh7wR"),
            ("DBPASSWORD=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("GITHUBTOKEN=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("CLIENTSECRET=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("masterpassword: Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("MYSQL_PWD=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("requirepass Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("masterauth Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("rootpw Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("pass=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("pw=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("PW: Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("SECRET_TOKEN_URL=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("API_KEY_ENV=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("GITHUB_TOKEN_REF=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("DB_PASSWORD_USER=Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("password_source: Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("default login u password Zq9vKh7wR\n", "Zq9vKh7wR"),
            ("machine\th\tlogin\tu\tpassword\tZq9vKh7wR\n", "Zq9vKh7wR"),
            ("machine h password Zq9vKh7wR\\\n", "Zq9vKh7wR"),
            // Round 4 (#776 review 4).
            (
                "connect(host=db, password=Zq9vKh7wR3xPq)\n",
                "Zq9vKh7wR3xPq",
            ),
            (
                "sqlalchemy.url(postgresql, password=Zq9vKh7wR3xPq)\n",
                "Zq9vKh7wR3xPq",
            ),
            ("INFO (pid 12 token=Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            // An open paren with no `,` or `)` after the value: these
            // all-lowercase values mask only when the value takes the normal
            // path, which a mixed-case value cannot show.
            ("INFO (pid 12 token=abcdef\n", "abcdef"),
            ("(pid 1 secret=topsecret\n", "topsecret"),
            ("f(x, password=letmein\n", "letmein"),
            (
                "log: retrying (attempt 2 of 3 password=Zq9vKh7wR3xPq\n",
                "Zq9vKh7wR3xPq",
            ),
            ("DEBUG :( failed; token=Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("{'password': 'Zq9vKh7wR3xPq'}\n", "Zq9vKh7wR3xPq"),
            (
                "{'user': 'bob', 'password': 'Zq9vKh7wR3xPq'}\n",
                "Zq9vKh7wR3xPq",
            ),
            (
                "environ({'PATH': '/bin', 'GITHUB_TOKEN': 'Zq9vKh7wR3xPq'})\n",
                "Zq9vKh7wR3xPq",
            ),
            (
                "{'Authorization': 'Bearer Zq9vKh7wR3xPq'}\n",
                "Zq9vKh7wR3xPq",
            ),
            ("[('password', 'Zq9vKh7wR3xPq')]\n", "Zq9vKh7wR3xPq"),
            (
                "os.environ['API_TOKEN'] = 'Zq9vKh7wR3xPq'\n",
                "Zq9vKh7wR3xPq",
            ),
            (":password => \"Zq9vKh7wR3xPq\"\n", "Zq9vKh7wR3xPq"),
            ("{:password=>\"Zq9vKh7wR3xPq\"}\n", "Zq9vKh7wR3xPq"),
            ("+ mysql -uroot -pZq9vKh7wR3xPq -h db\n", "Zq9vKh7wR3xPq"),
            ("+ mysql -u root -p'Zq9vKh7wR3xPq' db\n", "Zq9vKh7wR3xPq"),
            (
                "  502  mysqldump -u root -pZq9vKh7wR3xPq app\n",
                "Zq9vKh7wR3xPq",
            ),
            ("+ curl -u user:Zq9vKh7wR3xPq https://h\n", "Zq9vKh7wR3xPq"),
            (
                "+ docker login -u u -p Zq9vKh7wR3xPq reg\n",
                "Zq9vKh7wR3xPq",
            ),
            ("+ sshpass -p Zq9vKh7wR3xPq ssh h\n", "Zq9vKh7wR3xPq"),
            ("+ redis-cli -h h -a Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("+ smbclient -U user%Zq9vKh7wR3xPq //h/s\n", "Zq9vKh7wR3xPq"),
            ("+ zip -P Zq9vKh7wR3xPq a.zip f\n", "Zq9vKh7wR3xPq"),
            ("+ 7z a -pZq9vKh7wR3xPq a.7z f\n", "Zq9vKh7wR3xPq"),
            (
                "001f: Authorization: Bearer Zq9vKh7wR3xPq\n",
                "Zq9vKh7wR3xPq",
            ),
            (
                "=> Send header: Authorization: Bearer Zq9vKh7wR3xPq\n",
                "Zq9vKh7wR3xPq",
            ),
            ("HFTOKEN=Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("VAULTTOKEN: Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("MYTOKEN=Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("XSRFTOKEN=Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("MASTERKEY=Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("SSHKEY: Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("DBPASS=Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            // Round 5 (#776 review 5).
            ("OPENAIAPIKEY=Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("{\"openaiapikey\": \"Zq9vKh7wR3xPq\"}\n", "Zq9vKh7wR3xPq"),
            ("AWSSECRETKEY: Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("GCPPRIVATEKEY=Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            (
                "ya29.a0AfB_byFAKEc9Zq9vKh7wR3xPqL8mN2abcdEFGH\n",
                "Zq9vKh7wR3xPq",
            ),
            ("ya29.c.b0AaekZq9vKh7wR3xPqL8mN2abcd\n", "Zq9vKh7wR3xPq"),
            (
                "{\"access_token\": \"ya29.a0Zq9vKh7wR3xPqL8mN2abcd\"}\n",
                "Zq9vKh7wR3xPq",
            ),
            (
                "//registry.npmjs.org/:_authToken=aaaa1111-Zq9vKh7wR3xPq\n",
                "Zq9vKh7wR3xPq",
            ),
            ("//reg.example.com/:_auth=Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            (
                "//reg.example.com/:_password=Zq9vKh7wR3xPq\n",
                "Zq9vKh7wR3xPq",
            ),
            ("+ curl -su user:Zq9vKh7wR3xPq x\n", "Zq9vKh7wR3xPq"),
            ("+ curl -fsSu user:Zq9vKh7wR3xPq x\n", "Zq9vKh7wR3xPq"),
            ("+ mongosh -u u -p Zq9vKh7wR3xPq db\n", "Zq9vKh7wR3xPq"),
            ("+ docker login -up Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("+ docker login -u u -p=Zq9vKh7wR3xPq r\n", "Zq9vKh7wR3xPq"),
            ("+ unzip -P Zq9vKh7wR3xPq a.zip\n", "Zq9vKh7wR3xPq"),
            ("+ keytool -storepass Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("+ lftp -u u,Zq9vKh7wR3xPq h\n", "Zq9vKh7wR3xPq"),
            ("ngrok authtoken Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("+ htpasswd -b f user Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            // A value that only opens like a placeholder is a secret: the
            // `(sensitive value)` form needs its `)`, the `<x>` form its `>`.
            ("DB_PASSWORD=(sensitive)Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
            ("DB_PASSWORD=<Zq9vKh7wR3xPq\n", "Zq9vKh7wR3xPq"),
        ];
        let mut cases = cases;
        for (input, canary) in round2 {
            cases.push((
                input.replace("{pw}", &pw),
                vec![canary.replace("{pw}", &pw)],
            ));
        }
        for (input, canaries) in &cases {
            let out = masked(input);
            for c in canaries {
                assert!(
                    !out.contains(c.as_str()),
                    "canary survived in {input:?}: {out:?}"
                );
            }
        }
    }

    #[test]
    fn exact_masking_keeps_every_other_byte() {
        let p = pw();
        let m = NAMED_MARK;
        let cases: Vec<(String, String)> = vec![
            (
                format!("unifi:\n  unifi_api_key: {p}\n  unifi_host: 10.0.0.1\n"),
                format!("unifi:\n  unifi_api_key: {m}\n  unifi_host: 10.0.0.1\n"),
            ),
            (
                format!("HOMEPAGE_ALLOWED_HOSTS=home.lan\nHOMEPAGE_VAR_UNIFI_KEY={p}\n"),
                format!("HOMEPAGE_ALLOWED_HOSTS=home.lan\nHOMEPAGE_VAR_UNIFI_KEY={m}\n"),
            ),
            (
                format!(r#"["HOMEPAGE_ALLOWED_HOSTS=home.lan","HOMEPAGE_VAR_UNIFI_KEY={p}"]"#),
                format!(r#"["HOMEPAGE_ALLOWED_HOSTS=home.lan","HOMEPAGE_VAR_UNIFI_KEY={m}"]"#),
            ),
            (
                format!("héllo ✓\nDB_PASSWORD=ü{p}✓\nfin ✓\n"),
                format!("héllo ✓\nDB_PASSWORD={m}\nfin ✓\n"),
            ),
            (
                format!("DATABASE_URL=postgres://app:{p}@db/app\n"),
                "DATABASE_URL=postgres://app:[redacted: URL password]@db/app\n".to_string(),
            ),
            (
                format!("before\n{}\n{}\n{}\nafter\n", begin(RSA), body(), end(RSA)),
                "before\n[redacted: private key]\nafter\n".to_string(),
            ),
            (
                format!("x\x1b[31m{}\x1b[0m y\n", ghp()),
                "x\x1b[31m[redacted: GitHub token]\x1b[0m y\n".to_string(),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(masked(&input), want, "{input:?}");
        }
    }

    /// Everyday output that must come through with ZERO masks: test runners
    /// (whose PASS/FAIL lines are the result the model needs), build tools,
    /// git over ordinary code that names `password`/`token`, cluster and file
    /// listings, and error prose.
    #[test]
    fn false_positive_corpus_is_untouched() {
        let corpus: &[&str] = &[
            // go test -v
            "=== RUN   TestFoo\n--- PASS: TestFoo (0.00s)\n=== RUN   TestTokenRefresh\n--- FAIL: TestTokenRefresh (0.01s)\n    auth_test.go:42: token expired\nPASS\nFAIL\nok  \tgithub.com/acme/pkg\t0.123s\nFAIL\tgithub.com/acme/auth\t0.456s\n",
            // cargo test
            "running 3 tests\ntest auth::tests::token_roundtrip ... ok\ntest auth::tests::password_hash ... FAILED\n\ntest result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n",
            // pytest -v
            "tests/test_auth.py::test_token_refresh PASSED                  [ 50%]\ntests/test_auth.py::test_password_reset FAILED                 [100%]\nE   AssertionError: password must be 8 characters\n=========== 1 failed, 1 passed in 0.12s ===========\n",
            // jest / vitest / npm test
            " PASS  src/auth.test.ts\n  ✓ refreshes the token (5 ms)\n FAIL  src/password.test.ts\n  ✕ rejects a short password (3 ms)\nTests:       1 failed, 1 passed, 2 total\nTime:        1.234 s\n",
            " ✓ src/token.test.ts (3 tests) 12ms\n Test Files  1 passed (1)\n      Tests  3 passed (3)\n   Duration  512ms\n",
            "> acme@1.0.0 test\n> vitest run\n\nnpm ERR! Test failed.  See above for more details.\n",
            // make
            "make: Entering directory '/src/app'\ncc -O2 -c token.c -o token.o\nmake: *** [Makefile:12: all] Error 1\n",
            // automake
            "PASS: test_foo\nFAIL: test_bar\nPASS: test_baz\n# PASS:  2\n# FAIL:  1\n",
            // git log / status / diff of ordinary code
            "commit 3f786850e387550fdab836ed7e6dc881de23001b\nAuthor: Dev <dev@example.com>\nDate:   Tue Sep 30 12:00:00 2026 +0000\n\n    fix: token refresh after password change\n\n    auth: handle expired token\n",
            "On branch main\nChanges not staged for commit:\n\tmodified:   src/auth/token.rs\n\tmodified:   src/auth/password.rs\n",
            "diff --git a/src/auth.rs b/src/auth.rs\n@@ -1,6 +1,8 @@\n-    let token = get_token();\n+    let token = get_token()?;\n+    if password.is_empty() {\n+        return Err(Error::InvalidPassword);\n+    }\n     max_tokens: 4096,\n+    token_count=12\n+    pub password: String,\n+    token: Option<String>,\n+    password: &str,\n+    auth: AuthConfig,\n",
            "max_tokens: 4096\ntoken_count=12\ntoken_type: bearer\npassword_min_length: 8\n",
            // docker ps / kubectl get pods / ls -l
            "CONTAINER ID   IMAGE          COMMAND       CREATED       STATUS       PORTS     NAMES\n3f786850e387   nginx:1.27     \"nginx -g…\"   2 hours ago   Up 2 hours   80/tcp    web\n",
            "NAME                    READY   STATUS    RESTARTS   AGE\ntoken-service-7d9f8     1/1     Running   0          3d\n",
            "-rw-r--r--  1 dev staff  1234 Sep 30 12:00 token.rs\ndrwxr-xr-x  3 dev staff    96 Sep 30 12:00 password\n",
            // error prose
            "Error: Token expired\nInvalid password\npassword must be 8 characters\nToken expired\nauth: permission denied\ntoken: expired\npassword: required\n",
            "PASS: hunter2x9\nFAIL: other\nOK: fine\n",
            // Round 2 (#776 review 2) false positives.
            "  + password              = (sensitive value)\n  + manage_master_user_password = true\ndb_password = <sensitive>\napi_token = (sensitive value)\n",
            "TOKEN_URL=https://auth.example.com/oauth/token\nAUTH_DOMAIN=auth.example.com\nSSH_AUTH_SOCK=/private/tmp/com.apple.launchd.abc/Listeners\nKEYCHAIN_PATH=/Users/dev/Library/Keychains/login.keychain-db\nPASSWORD_STORE_DIR=/Users/dev/.password-store\nKEY_FILE=/etc/ssl/key.pem\nSECRET_NAME=prod/api\nCREDENTIALS_FILE=/Users/dev/.aws/credentials\nKEY_ID=abcd1234\nTOKENIZERS_PARALLELISM=false\nGIT_ASKPASS=/usr/local/bin/askpass\n",
            "remote.origin.url=https://github.com/acme/app.git\ncredential.helper=osxkeychain\nuser.signingkey=ABCDEF1234567890\n",
            "Use header Authorization: Bearer <token>\nkey: value\n",
            "  - Token: gho_************************************\n  - Token scopes: 'gist', 'read:org', 'repo'\n",
            "Config { host: \"db\", port: 5432, password: \"<hidden>\", token_ttl: 3600 }\n",
            // Round 3 (#776 review 3) false positives.
            "jsonwebtoken  <=8.5.1\nSeverity: high\n",
            "make[1]: Entering directory '/src/tokens'\ntoken.c:12:5: warning: implicit declaration of function 'tokenize'\n",
            "secrets.yaml:4: bad indentation\npassword.py:3:import bcrypt\n./token.go:10:2: undefined: foo\n",
            "main.go:5: token: invalid character\nError: password: must be at least 8 characters\nerror: token: unexpected EOF while parsing\nValueError: secret_key: must be 32 bytes\n",
            "Client(api_key=api_key, token=self.token, password=None)\n",
            "def login(user, password=password_default):\n",
            "    token = get_token(request)\nconst token = await getToken();\n    password = request.form['password']\n",
            "src/config.ts:12:  password: process.env.DB_PASSWORD,\nsrc/config.ts:13:  token: config.get('token'),\n",
            "  password: string | undefined;\n",
            "auth:\n  existingSecret: pg-auth\n  secretKeys:\n    adminPasswordKey: postgres-password\n    userPasswordKey: password\n",
            "  -H 'Authorization: Bearer $TOKEN'\n  -H \"Authorization: Bearer ${TOKEN}\"\n",
            "PWD=/home/dev/app\nOLDPWD=/home/dev\n",
            "TOKEN_URL=https://auth.example.com/oauth/token\nSECRET_NAME=prod/api\n",
            "jsonwebtoken=9.0.2\ncancellationtoken: x\ntokenizer=fast\nmaxtokens: 4096\n",
            "hotkey=ctrl-k\nmonkey=banana\nbypass=true\ncompass=north\nsortkey=name\n",
            "GIT_ASKPASS=/usr/local/bin/askpass\nSSH_ASKPASS=/usr/bin/ssh-askpass\nuser.signingkey=ABCDEF1234567890\n",
            "mysql -uroot -P 3306 -p -h db\npsql -h db -p 5432 -U app\n",
            "curl -u admin:$ADMIN_PASSWORD https://x\n",
            "//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}\nmonkey=1\nturnkey=yes\n",
            "apiVersion: v1\nkind: ConfigMap\ndata:\n  token_ttl: 1h\n  auth_mode: oidc\n  key_rotation: enabled\n  password_policy: strong\n",
            "  with:\n    token: ***\n    persist-credentials: false\n",
            "properties:\n  password:\n    type: string\n    minLength: 8\n",
            "12 |     let token: String = get_token();\n   |              ------   ^^^^ expected `String`\n",
        ];
        for input in corpus {
            assert_eq!(redact(input), None, "masked something in {input:?}");
        }
    }

    /// cameronsjo/cadence-hooks#1342: a bare `pass` key is a test runner's
    /// tally (`pass=5 fail=0`), so a plain unquoted value of at most six
    /// digits passes. Any other value or form, and every longer pass name,
    /// masks.
    #[test]
    fn issue_1342_bare_pass_tally_passes_through() {
        let kept = [
            "stand-in rc=0 pass=5 fails=0\n",
            "pass=5 fail=0\n",
            "pass=5, fail=0\n",
            "pass=5; fail=0\n",
            "(pass=5)\n",
            "pass=12 fail=0 skip=3\n",
            "pass: 7\n",
            "Pass=0\n",
            "pass=123456\n",
            "PASS=5\n",
            "rc: 0 pass: 5 fail: 0\n",
            "pass=5,fail=0\n",
            "pass=5,fail=0,skip=1\n",
            "pass=5;fail=0\n",
            "lastpass=12 endpass=13\n",
        ];
        for input in kept {
            assert_eq!(redact(input), None, "{input:?}");
        }
        let p = pw();
        let masks = [
            "pass=hunter2\n".to_string(),
            "Pass=hunter2\n".to_string(),
            "pass: s3cret\n".to_string(),
            format!("pass={p}\n"),
            "pass=12ab34\n".to_string(),
            // Numbered names are not the bare tally name.
            "pass1=4821\n".to_string(),
            "pass_2=4821\n".to_string(),
            // A number followed by another word is not a complete count.
            "pass=5 hunter2\n".to_string(),
            "lastpass=5 hunter2\n".to_string(),
            "pass=4821\tsecretword\n".to_string(),
            "x pass=5 hunter2\n".to_string(),
            "pass: 5 hunter2\n".to_string(),
            // A closer glued to more text does not end the count.
            "pass=1234,hunter2\n".to_string(),
            "pass=1234;hunter2\n".to_string(),
            "pass=1234)hunter2\n".to_string(),
            "lastpass=1234,hunter2\n".to_string(),
            "pass=1234,hunter2=\n".to_string(),
            "pass=1234,a:b\n".to_string(),
            "pass=1234;abc=def\n".to_string(),
            "pass=123456,P4ss:word\n".to_string(),
            "lastpass=1234,s3cret:x\n".to_string(),
            // A tally ends the value; a secret after it is judged on its own.
            format!("pass=5 token={p}\n"),
            format!("x pass=5 token={p}\n"),
            "pass=hunter2 fail=0\n".to_string(),
            format!("{{\"pass\": \"{p}\"}}\n"),
            // Only a short, plain, unquoted tally passes: a longer number,
            // a quoted or JSON value, a flag and a query string all mask.
            "pass=48213907\n".to_string(),
            "pass=\"48213907\"\n".to_string(),
            "pass=\"5\"\n".to_string(),
            "{\"pass\": \"48213907\"}\n".to_string(),
            "{\"pass\": 42}\n".to_string(),
            // (A flag at the very start of a line is not read by any form,
            // for any name, on main either: `--password=x` stays as it is.)
            "run --pass=48213907\n".to_string(),
            "run --pass=4821\n".to_string(),
            "--pass 48213907\n".to_string(),
            "run --pass 4821\n".to_string(),
            "GET /login?user=bob&pass=48213907\n".to_string(),
            "GET /login?user=bob&pass=4821\n".to_string(),
            "user=bob pass=48213907 host=db\n".to_string(),
            // Longer names keep their strength: digits mask there.
            "DB_PASS=1234\n".to_string(),
            "PASSWORD=1234\n".to_string(),
            "mypass=1234\n".to_string(),
        ];
        for input in &masks {
            assert!(redact(input).is_some(), "{input:?} was not masked");
        }
    }

    /// cameronsjo/cadence-hooks#1449: a bare `pass:` after an ordinary word on
    /// its line may be prose (an iteration, a review round), so there its value
    /// masks only when it looks like a credential. In key position any value
    /// masks as before, and so does every longer name.
    #[test]
    fn issue_1449_pass_in_prose_passes_through() {
        let kept = [
            // The issue's three rows, as the `git diff` lines it reported.
            "+ // one record per pass: x\n",
            "+ // the second pass: done\n",
            "+ // one record per run: its seconds\n",
            "Second Pass: complete\n",
            "// MARK: one record per pass: x\n",
            "first pass: done, second pass: done\n",
            "The final pass: emit code.\n",
            "* Review pass: looks good to me\n",
            "lint pass: ok\n",
            "optimizer pass: inline (12 functions)\n",
        ];
        for input in kept {
            assert_eq!(redact(input), None, "{input:?}");
        }
        // Six characters, so not shaped like a credential even with a closing
        // `)` or `]` glued on: it masks only where `pass` is a key.
        let w = "hunt3r";
        let keys = [
            // Line start after blanks, markers, a quote or a comment leader.
            format!("pass: {w}\n"),
            format!("  pass: {w}\n"),
            format!("+ pass: {w}\n"),
            format!("- pass: {w}\n"),
            format!("\"pass: {w}\"\n"),
            format!("# pass: {w}\n"),
            format!("// pass: {w}\n"),
            // Glued markers, which the line-start pass does not read.
            format!("-- pass: {w}\n"),
            format!("** pass: {w}\n"),
            format!(">> pass: {w}\n"),
            format!("<< pass: {w}\n"),
            format!("++ pass: {w}\n"),
            format!("\"- pass: {w}\n"),
            format!("'- pass: {w}\n"),
            format!("+- pass: {w}\n"),
            // After a map, list, argument or query opener, or a quote.
            format!("{{ pass: {w} }}\n"),
            format!("{{pass: {w}}}\n"),
            format!("a, pass: {w}\n"),
            format!("a; pass: {w}\n"),
            format!("a & pass: {w}\n"),
            format!("a? pass: {w}\n"),
            format!("connect(pass: {w})\n"),
            format!("x [pass: {w}]\n"),
            format!("x' pass: {w}\n"),
            format!("x\" pass: {w}\n"),
            format!("echo \"pass: {w}\"\n"),
            format!("msg='pass: {w}'\n"),
            // After a field's value, Go's `%+v` included.
            format!("user: admin pass: {w}\n"),
            format!("user=admin pass: {w}\n"),
            format!("user= admin pass: {w}\n"),
            format!("login: root   pass: {w}\n"),
            format!("{{user: admin pass: {w}}}\n"),
            format!("{{User:admin Pass:{w}}}\n"),
            format!("&{{User:admin Pass:{w} Host:db}}\n"),
            format!("[User:admin Pass:{w}]\n"),
            format!("(user:admin pass:{w})\n"),
            // Indentation or a column: two blanks or a tab before it.
            format!("x  pass: {w}\n"),
            format!("x\tpass: {w}\n"),
            format!("host  db.internal  user  admin  pass: {w}\n"),
            format!("     3\t  pass: {w}\n"),
            format!("   3 │   pass: {w}\n"),
            format!("^abc1234 (Cam 2026-10-21 12:00:00 +0000 3)   pass: {w}\n"),
            // After a word ending in `:`: grep's `file:line:`, a label.
            format!("config/db.yml:3: pass: {w}\n"),
            format!("config/db.yml:3:  pass: {w}\n"),
            format!("config/db.yml:  pass: {w}\n"),
            format!("config/db.yml-3-  pass: {w}\n"),
            format!("3:  pass: {w}\n"),
            format!("src/mail.js:12:    pass: '{w}',\n"),
            // After a word starting with `-`: an `openssl` continuation line,
            // a dash, a mid-line SQL comment.
            format!("x - pass: {w}\n"),
            format!("SELECT 1; -- pass: {w}\n"),
            format!("x -passout pass:{w}\n"),
            format!("  -passout pass:{w} \\\n"),
            format!("scripts/cert.sh:14:  -passout pass:{w} \\\n"),
            format!("  -passin pass:{w} \\\n"),
            format!("x -pass pass:{w}\n"),
        ];
        for input in &keys {
            let out = redact(input).unwrap_or_else(|| panic!("{input:?} was not masked"));
            assert!(!out.contains(w), "{input:?} -> {out:?}");
        }
        let p = pw();
        let masks = [
            // After an ordinary word, a credential-shaped value masks.
            format!("DB pass: {p}\n"),
            format!("Admin pass: {p}\n"),
            format!("MySQL root pass: {p}\n"),
            format!("Generated pass: {p}\n"),
            format!("SMTP user: bob, SMTP pass: {p}\n"),
            format!("user: bob  db pass: {p}\n"),
            format!("DB user: app / DB pass: {p}\n"),
            format!("Credentials -> user: admin | pass: {p}\n"),
            format!("login=admin | pass: {p}\n"),
            format!("INFO  Using pass: {p}\n"),
            format!("[debug] pass: {p}\n"),
            format!("{{\"log\":\"DB pass: {p}\\n\"}}\n"),
            format!("{{\"msg\":\"user: bob pass: {p}\"}}\n"),
            format!("* WiFi pass: {p}\n"),
            format!("- Router pass: {p}\n"),
            format!("> Admin pass: {p}\n"),
            format!("+ echo pass: {p}\n"),
            format!("++ export pass: {p}\n"),
            format!("Host db1  User admin  pass: {p}\n"),
            format!("x pass:{p}\n"),
            format!("x Pass: {p}\n"),
            format!("Connecting as root with pass: {p}\n"),
            format!("2026-10-21T12:00:00Z pass: {p}\n"),
            format!("Enter pass: {p}\n"),
            // The `=` and JSON forms keep their rules.
            format!("pass={p}\n"),
            format!("x pass={p}\n"),
            format!("user=admin pass={p}\n"),
            format!("{{\"pass\": \"{p}\"}}\n"),
            // Longer names mask after any word, as before.
            format!("the password: {p}\n"),
            format!("one record per passwd: {p}\n"),
            format!("x db_pass: {p}\n"),
            format!("PASSWORD={p}\n"),
        ];
        for input in &masks {
            let out = redact(input).unwrap_or_else(|| panic!("{input:?} was not masked"));
            assert!(!out.contains(&p), "{input:?} -> {out:?}");
        }
    }

    /// cameronsjo/cadence-hooks#1449: out of key position the unquoted value
    /// of a bare `pass:` runs to the end of the line, so a note, a next field
    /// or a closing `|` after the secret is part of it. The value is judged by
    /// its first word that holds a letter or a digit and is not an HTML tag
    /// (with none, its first word), on top of every rule a bare `pass` has in
    /// key position. When that word is not a credential, only it is spent, so
    /// a secret-named field later on the line is read. A quoted value is not
    /// judged by its first word.
    #[test]
    fn issue_1449_pass_value_is_judged_by_its_first_word() {
        let p = pw();
        let masks = [
            // Paired fields: the next field follows the secret.
            format!("SMTP user: bob, SMTP pass: {p}, port: 587\n"),
            format!("DB user: app, DB pass: {p}, DB host: db1\n"),
            format!("user: bob db pass: {p} host: db1\n"),
            format!("redis pass: {p} db: 0\n"),
            format!("- Router pass: {p}, admin user: root\n"),
            // A note after the secret: parenthesis, dash, comment, more words.
            format!("Admin pass: {p} (change on first login)\n"),
            format!("Generated admin pass: {p} - store it safely\n"),
            format!("Created user bob with pass: {p} (expires in 24h)\n"),
            format!("DB pass: {p}  # rotate monthly\n"),
            format!("Root pass: {p} for host db1\n"),
            format!("Your new pass: {p} \u{2014} keep it secret\n"),
            format!("> Admin pass: {p} <- change this\n"),
            // Logs.
            format!("[INFO] admin pass: {p}, expires: 2026-10-22\n"),
            format!("INFO  Using pass: {p} for user admin\n"),
            format!("{{\"msg\": \"DB pass: {p}\", \"level\": \"info\"}}\n"),
            format!("{{\"event\": \"admin pass: {p}\", \"logger\": \"setup\"}}\n"),
            // Tables and prefixes.
            format!("| admin | pass: {p} |\n"),
            format!("| admin pass: {p} |\n"),
            format!("\u{2502} smtp \u{2502} bob \u{2502} pass: {p} \u{2502}\n"),
            format!("    12\tAdmin pass: {p} (rotate)\n"),
            format!("+Admin pass: {p} (rotate)\n"),
            // A tab ends the first word as a blank does.
            format!("Admin pass: {p}\t(rotate)\n"),
            format!("DB pass: {p}\t# rotate monthly\n"),
            // A first word that is not a credential spends only itself, so a
            // secret-named field later on the line is still read.
            format!("Admin pass: hunter2, DB pass: {p}\n"),
            format!("first pass: done, second pass: {p}\n"),
            format!("lint pass: ok, password: {p}\n"),
            format!("lint pass: ok password: {p}\n"),
            format!("build pass: yes, DB password: {p}\n"),
            format!("Admin pass: admin / DB pass: {p}\n"),
            format!("x pass: hunter2 and DB pass: {p}\n"),
            format!("a pass: x, b pass: y, c pass: {p}\n"),
            format!("{}DB pass: {p}\n", "x pass: y ".repeat(1_000)),
            // Marks, borders and arrows are not the first word: skip them.
            format!("**DB pass:** {p}\n"),
            format!("`DB pass:` {p}\n"),
            format!("| DB pass: | {p} |\n"),
            format!("| pass: | {p} |\n"),
            format!("Admin pass: -> {p}\n"),
            format!("Admin pass: - {p}\n"),
            format!("Admin pass: | {p}\n"),
            format!("Admin pass: \u{2192} {p}\n"),
            format!("Admin pass: \u{1F511} {p}\n"),
            // Nor is an HTML tag, opening or closing, whatever its name:
            // nested tags closed together, a custom element.
            format!("<b>DB pass:</b> {p}\n"),
            format!("<code>DB pass:</code> {p}\n"),
            format!("<b><i>DB pass:</i></b> {p}\n"),
            format!("<my-label>DB pass:</my-label> {p}\n"),
            format!("Admin pass: <b> {p}\n"),
            format!("<b>DB pass:</b> <i> {p}\n"),
            format!("Admin pass: <br> {p}\n"),
            format!("Admin pass: <i> {p} (rotate)\n"),
            // The value starts at the judged word, so a tag that ends the line
            // does not make it read as a placeholder.
            format!("<p><b>DB pass:</b> {p}</p>\n"),
            format!("<td><b>DB pass:</b> {p}</td>\n"),
            format!("<b>DB pass:</b> {p}<br>\n"),
            format!("<b>Admin pass:</b> {p} <i>(rotate)</i>\n"),
            // A quoted value keeps the rules of a bare `pass` alone.
            format!("Admin pass: \"{p}\"\n"),
        ];
        for input in &masks {
            let out = redact(input).unwrap_or_else(|| panic!("{input:?} was not masked"));
            assert!(!out.contains(&p), "{input:?} -> {out:?}");
        }
        // Passwords that are not `p`. With no word that holds a letter or a
        // digit, the first word is judged: a password of symbols only. A digit
        // counts as a letter does, and so does a letter outside ASCII; each row
        // with a note fails if its half is dropped, since the note would then
        // be judged in place of the password.
        let symbols = "~!@#$%^&*()_+";
        let digits = "8675309!";
        // `пароль_секрет`
        let cyrillic =
            "\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}_\u{441}\u{435}\u{43a}\u{440}\u{435}\u{442}";
        let others = [
            (format!("Admin pass: {symbols}\n"), symbols),
            (format!("WiFi pass: {digits}\n"), digits),
            (format!("WiFi pass: {digits} (guest)\n"), digits),
            (format!("Admin pass: {cyrillic}\n"), cyrillic),
            (format!("Admin pass: {cyrillic} (new)\n"), cyrillic),
        ];
        for (input, secret) in &others {
            let out = redact(input).unwrap_or_else(|| panic!("{input:?} was not masked"));
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
        }
        // A later field after a tag-wrapped secret is masked too: the mask
        // runs from the secret to the end of the line.
        let later = masked(&format!(
            "<p><b>Admin pass:</b> {p}, DB password: hunter22</p>\n"
        ));
        assert!(
            !later.contains(&p) && !later.contains("hunter22"),
            "{later:?}"
        );
        // A value wrapped in tags is the word judged, not a tag to skip: the
        // note after it must not be masked in its place, leaving the secret.
        let wrapped = redact(&format!("DB pass: <b>{p}</b> (rotate)\n"));
        assert!(
            wrapped.as_ref().is_none_or(|out| !out.contains(&p)),
            "{wrapped:?}"
        );
        // A rule of a symbol other than `=` is read like a password of symbols
        // only, and masks.
        assert_eq!(
            masked("Second pass: ##########\n"),
            format!("Second pass: {NAMED_MARK}\n")
        );
        // The mask runs to the end of the line, notes included, and starts at
        // the judged word, so markup before it is kept.
        assert_eq!(
            masked(&format!("DB pass: {p}\n")),
            format!("DB pass: {NAMED_MARK}\n")
        );
        assert_eq!(
            masked(&format!("Admin pass: {p} (change on first login)\n")),
            format!("Admin pass: {NAMED_MARK}\n")
        );
        assert_eq!(
            masked(&format!("**DB pass:** {p}\n")),
            format!("**DB pass:** {NAMED_MARK}\n")
        );
        assert_eq!(
            masked(&format!("<p><b>DB pass:</b> {p}</p>\n")),
            format!("<p><b>DB pass:</b> {NAMED_MARK}\n")
        );
        // A quoted value is not judged by its first word: this one is shorter
        // than a credential and still masks.
        let short = masked("Admin pass: \"hunt3\"\n");
        assert!(!short.contains("hunt3"), "{short:?}");
        let kept = [
            // The issue's prose rows, and a multi-word value.
            "+ // one record per pass: x\n",
            "+ // the second pass: done\n",
            "x pass: 5 hunter2\n",
            "lint pass: ok and the build is green\n",
            // No word holds a letter or a digit: the first word is judged. These
            // are shorter than a credential (`->`, `...`, `--`, `**`), a
            // placeholder (`********`), or a value that starts with `=`, which
            // the value test refuses (`========`).
            "Admin pass: ->\n",
            "the second pass: ...\n",
            "lint pass: --\n",
            "Second pass: ========\n",
            "x pass: ** **\n",
            "x pass: ********\n",
            // The first word is judged, not a later one: `->` is too short.
            "Admin pass: -> ~!@#$%^&*()_+\n",
            // Prose after tags of any name, opening or closing.
            "<b><i>Second pass:</i></b> done\n",
            "<my-label>Lint pass:</my-label> ok\n",
            "<b><i>Test pass:</i></b> 42/42\n",
            "Second pass: <b> done\n",
            "<b>Second pass:</b> <i> done\n",
            "Lint pass: <span> ok\n",
            // Code, which the value test refuses: a type, an expression closing
            // a field.
            "  private pass: string|null;\n",
            "  readonly pass: string|undefined;\n",
            "+  public pass: Buffer|null;\n",
            "src/a.ts:3:  declare pass: string|null;\n",
            "  static pass: getPass(),\n",
            "    mail pass: env.SMTP_PASS2,\n",
            "x pass: config.get('pass'),\n",
            // A test runner's tally: the short count is skipped before the value
            // is read.
            "x pass: 5,fail=0\n",
            "x pass: 123456,fail=0\n",
        ];
        for input in kept {
            assert_eq!(redact(input), None, "{input:?}");
        }
    }

    /// cameronsjo/cadence-hooks#1274's false-positive subset: pagination and
    /// idempotency handles, MySQL's 1045 message, and glued `…pass` words that
    /// are not credentials. The neighbouring credential shapes still mask.
    #[test]
    fn issue_1274_false_positives_pass_through() {
        let handle = alnum(40);
        let kept = [
            format!("{{\"NextToken\": \"{handle}\"}}\n"),
            format!("{{\"nextToken\": \"{handle}\"}}\n"),
            format!("NextToken: {handle}\n"),
            format!("{{\"next_page_token\": \"{handle}\"}}\n"),
            format!("{{\"nextPageToken\": \"{handle}\"}}\n"),
            format!("{{\"prev_page_token\": \"{handle}\"}}\n"),
            format!("{{\"ClientToken\": \"{handle}\"}}\n"),
            format!("{{\"IdempotencyToken\": \"{handle}\"}}\n"),
            "ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: YES)\n"
                .to_string(),
            "ERROR 1045 (28000): Access denied for user 'app'@'10.0.0.5' (using password: NO)\n"
                .to_string(),
            "lastpass=1696500000\nendpass=42\n".to_string(),
            "HASHPASS: 12\n".to_string(),
            "{\"lastpass\": 1696500000}\n".to_string(),
        ];
        for input in &kept {
            assert_eq!(redact(input), None, "{input:?}");
        }
        let p = pw();
        let masks = [
            format!("{{\"client_token\": \"{p}\"}}\n"),
            format!("{{\"SessionToken\": \"{p}\"}}\n"),
            format!("{{\"AccessToken\": \"{p}\"}}\n"),
            format!("{{\"ClientSecret\": \"{p}\"}}\n"),
            format!("ClientTokenSecret={p}\n"),
            format!("NEXT_TOKEN_SECRET={p}\n"),
            format!("password: {p}\n"),
            format!("password: NO{p}\n"),
            "{\"password\": \"yes\"}\n".to_string(),
            format!("mypass={p}\n"),
            format!("PGPASSWORD={p}\n"),
            // Only the issue's names and spellings are exempt.
            format!("KEY_TOKEN={p}\n"),
            format!("SYNC_TOKEN={p}\n"),
            format!("RESUME_TOKEN={p}\n"),
            format!("CONTINUATION_TOKEN={p}\n"),
            format!("{{\"keyToken\": \"{p}\"}}\n"),
            // A counter stem exempts only a value of digits.
            format!("LASTPASS={p}\n"),
            format!("HASHPASS={p}\n"),
            format!("lastpass: {p}\n"),
            format!("{{\"hashpass\": \"{p}\"}}\n"),
            format!("endpass={p}\n"),
            "LASTPASS=12ab34cd\n".to_string(),
            // A later strong segment still decides: the counter stem does not
            // cut the name short.
            "LASTPASS_PASSWORD=48213907\n".to_string(),
            "HASHPASS_SECRET=12345678\n".to_string(),
            "ENDPASS_TOKEN=12345678\n".to_string(),
            "LASTPASS_PIN=4821\n".to_string(),
            // A page token is a credential unless it is the next or
            // previous page's (Facebook Page access tokens).
            format!("FB_PAGE_TOKEN={}\n", alnum(32)),
            format!("FACEBOOK_PAGE_TOKEN={}\n", alnum(32)),
            format!("PAGE_TOKEN={}\n", alnum(32)),
            format!("page_token: {}\n", alnum(32)),
            format!("pageToken: {}\n", alnum(32)),
        ];
        for input in &masks {
            assert_ne!(redact(input), None, "{input:?} was not masked");
        }
    }

    #[test]
    fn values_that_cannot_be_secrets_pass_through() {
        let cases: &[&str] = &[
            "",
            "hello world\n",
            "HOMEPAGE_ALLOWED_HOSTS=home.lan\n",
            "GITHUB_TOKEN=\n",
            "password: '***'\n",
            "password: [REDACTED]\n",
            // A plan's value it cannot know yet, and a placeholder after an
            // auth scheme.
            "  + password = (known after apply)\n",
            "token=Bearer <token>\n",
            "password: token ***\n",
            "require_auth: true\n",
            "max_tokens: 4096\n",
            "token_type: bearer\n",
            "secretName: my-secret\n",
            r#"{"key": "value", "keys": "x"}"#,
            "commit 3f786850e387550fdab836ed7e6dc881de23001b\n",
            "uuid 123e4567-e89b-12d3-a456-426614174000\n",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI fake@host\n",
            "sk-learn is a library\n",
            "password:\n  nested: map\n",
            "see https://example.com/docs here\n",
            "a == b\n",
        ];
        for input in cases {
            assert_eq!(redact(input), None, "{input:?}");
        }
    }

    #[test]
    fn secret_name_classification() {
        let cases: &[(&str, bool)] = &[
            ("unifi_api_key", true),
            ("HOMEPAGE_VAR_UNIFI_KEY", true),
            ("GITHUB_TOKEN", true),
            ("DB_PASSWORD", true),
            ("password", true),
            ("auth", true),
            ("Authorization", true),
            ("clientSecret", true),
            ("APIKey", true),
            ("spring.datasource.password", true),
            ("API_KEY_2", true),
            ("SECRET_KEY_BASE", true),
            ("Cookie", true),
            ("Set-Cookie", true),
            (".dockerconfigjson", true),
            ("SENTRY_DSN", true),
            ("SECRET_URL", false),
            ("TOKEN_URL", false),
            ("AUTH_DOMAIN", false),
            ("SSH_AUTH_SOCK", false),
            ("credential.helper", false),
            ("HOMEPAGE_ALLOWED_HOSTS", false),
            ("key", false),
            ("primary_key", false),
            ("public_key", false),
            ("KEY_ID", false),
            ("secretName", false),
            ("PASSWORD_FILE", false),
            ("token_type", false),
            ("max_tokens", false),
            ("max_token", false),
            ("monkey", false),
            ("authoritative", false),
            ("", false),
        ];
        // `true`: the name alone makes its value secret (Strong or Weak).
        // `false`: not a secret name, or Meta (the value decides).
        for (name, want) in cases {
            let unconditional =
                matches!(name_strength(name), Some(Strength::Strong | Strength::Weak));
            assert_eq!(unconditional, *want, "{name}");
        }
        // Round 3: strong words glued to a prefix, and whole-name directives.
        for name in [
            "PGPASSWORD",
            "DBPASSWORD",
            "ADMINPASSWORD",
            "masterpassword",
            "GITHUBTOKEN",
            "APITOKEN",
            "AUTHTOKEN",
            "ACCESSTOKEN",
            "CLIENTSECRET",
            "MYSQL_PWD",
            "requirepass",
            "masterauth",
            "rootpw",
            "pw",
            "PW",
        ] {
            assert_eq!(name_strength(name), Some(Strength::Strong), "{name}");
        }
        // A bare `pass` is a test tally as often as a password (#1342).
        for name in ["lastpass", "HASHPASS"] {
            assert_eq!(name_strength(name), Some(Strength::Counter), "{name}");
        }
        for name in ["pass", "Pass"] {
            assert_eq!(name_strength(name), Some(Strength::Tally), "{name}");
        }
        // Strong name, metadata suffix: the value decides.
        for name in [
            "SECRET_URL",
            "SECRET_TOKEN_URL",
            "API_KEY_ENV",
            "GITHUB_TOKEN_REF",
            "DB_PASSWORD_USER",
            "TOKEN_VAULT",
            "password_source",
            "adminPasswordKey",
            "credential.helper",
        ] {
            assert_eq!(name_strength(name), Some(Strength::Meta), "{name}");
        }
        for name in [
            "PASS",
            "FAIL",
            "OK",
            "PWD",
            "OLDPWD",
            "maxtoken",
            "existingSecret",
        ] {
            assert_eq!(name_strength(name), None, "{name}");
        }
    }

    /// A key glued to a grep prefix, a diff marker or markdown emphasis is read
    /// as a key after a label ([`glued_spans`]): a value of one word masks by
    /// the name's usual test, and every other byte is kept.
    #[test]
    fn a_key_glued_to_a_prefix_is_read_after_a_label() {
        let p = pw();
        let m = NAMED_MARK;
        let masks = [
            // `grep -rn`: a match line, one with a column, a context line.
            (
                format!("config/db.yml:3:password: {p}\n"),
                format!("config/db.yml:3:password: {m}\n"),
            ),
            (
                format!(".env:1:DB_PASSWORD={p}\n"),
                format!(".env:1:DB_PASSWORD={m}\n"),
            ),
            (
                format!("config/db.yml:3:5:password: {p}\n"),
                format!("config/db.yml:3:5:password: {m}\n"),
            ),
            (
                format!("config/db.yml-4-password: {p}\n"),
                format!("config/db.yml-4-password: {m}\n"),
            ),
            (
                format!("src/app.py:7:pass: {p}\n"),
                format!("src/app.py:7:pass: {m}\n"),
            ),
            // A diff line.
            (format!("+password: {p}\n"), format!("+password: {m}\n")),
            (format!("-DB_PASSWORD={p}\n"), format!("-DB_PASSWORD={m}\n")),
            (format!("+pass: {p}\n"), format!("+pass: {m}\n")),
            // A plain glued bare `pass` is in key position, so a value that
            // is not credential-shaped masks too, as after `+ pass:`.
            ("+pass: hunter2\n".to_string(), format!("+pass: {m}\n")),
            // Emphasis around the key and its colon.
            (
                format!("**Password:** {p}\n"),
                format!("**Password:** {m}\n"),
            ),
            (
                format!("**Password**: {p}\n"),
                format!("**Password**: {m}\n"),
            ),
            (format!("*Password:* {p}\n"), format!("*Password:* {m}\n")),
            (format!("**Pass:** {p}\n"), format!("**Pass:** {m}\n")),
            (
                format!("- **Password:** {p}\n"),
                format!("- **Password:** {m}\n"),
            ),
            (
                format!("Login with **Password:** {p}\n"),
                format!("Login with **Password:** {m}\n"),
            ),
            (
                format!("Error: __Password:__ {p}\n"),
                format!("Error: __Password:__ {m}\n"),
            ),
            (
                format!("**Authorization:** Bearer {p}\n"),
                format!("**Authorization:** {m}\n"),
            ),
            // Emphasis after a diff marker or a grep prefix.
            (
                format!("+**Password:** {p}\n"),
                format!("+**Password:** {m}\n"),
            ),
            (
                format!("+__Password:__ {p}\n"),
                format!("+__Password:__ {m}\n"),
            ),
            (
                format!("docs/setup.md:12:**Password:** {p}\n"),
                format!("docs/setup.md:12:**Password:** {m}\n"),
            ),
            // Only the glued line changes.
            (
                format!("user: admin\n+password: {p}\n+host: db\n"),
                format!("user: admin\n+password: {m}\n+host: db\n"),
            ),
            // A colored line maps back through the colors, and a value that
            // ends in a multi-byte char is masked to its end, no further.
            (
                format!("\x1b[32m+password: {p}\x1b[m\n"),
                format!("\x1b[32m+password: {m}\x1b[m\n"),
            ),
            (
                format!("\x1b[35mconfig/db.yml\x1b[m:\x1b[32m3\x1b[m:password: {p}\n"),
                format!("\x1b[35mconfig/db.yml\x1b[m:\x1b[32m3\x1b[m:password: {m}\n"),
            ),
            (
                format!("+password: {p}é\nnext line\n"),
                format!("+password: {m}\nnext line\n"),
            ),
            (
                format!("Café **Password:** {p}\n"),
                format!("Café **Password:** {m}\n"),
            ),
            // An escape inside a glued weak key's mask still opens its
            // decoded window, so a secret that only decoding reveals masks.
            (
                format!("+auth=abc\\npassword: {p}\n"),
                format!("+auth={m} {m}\n"),
            ),
            (
                format!("src/a.env:3:db_pass=abc\\tPASSWORD: {p}\n"),
                format!("src/a.env:3:db_pass={m} {m}\n"),
            ),
            // A glued key on a later line of an escaped string is read in
            // that string's decoded window too.
            (
                format!("{{\"diff\":\"x\\n+password: {p}\\n\"}}\n"),
                format!("{{\"diff\":\"x\\n+password: {m}\\n\"}}\n"),
            ),
            // Behind a prefix, an emphasized bare `pass` is judged as in
            // prose, so a credential-shaped first word still masks.
            (format!("+**Pass:** {p}\n"), format!("+**Pass:** {m}\n")),
            (
                format!("docs/report.md:3:**Pass:** {p}\n"),
                format!("docs/report.md:3:**Pass:** {m}\n"),
            ),
            (
                format!("Status: **Pass:** {p}\n"),
                format!("Status: **Pass:** {m}\n"),
            ),
            // A context line whose path holds a `-digits-` run of its own.
            (
                format!("logs/2026-10-24.log-12-password: {p}\n"),
                format!("logs/2026-10-24.log-12-password: {m}\n"),
            ),
            (
                format!("_posts/2026-10-24-x.md-3-password: {p}\n"),
                format!("_posts/2026-10-24-x.md-3-password: {m}\n"),
            ),
            // ...and one with a later `-digits-` run in its value. The path
            // holds a `/`, so no line-start name runs over it.
            (
                "config/app.env-3-TOKEN=abc-2026-10-24\n".to_string(),
                format!("config/app.env-3-TOKEN={m}\n"),
            ),
            // A plain glued key may start with `_`.
            (format!("+_password={p}\n"), format!("+_password={m}\n")),
            // A diff line whose value holds a `-digits-` run is read as a
            // diff line when no key follows the run.
            (
                "+DB_PASSWORD=Zq9v-2026-Kh7w\n".to_string(),
                format!("+DB_PASSWORD={m}\n"),
            ),
            // There, a `:` key or an emphasized key whose name holds the run
            // is not read, so its value of several words does not spend an
            // emphasized key later on the line.
            (
                format!("+password-1-x: **Token:** {p}\n"),
                format!("+password-1-x: **Token:** {m}\n"),
            ),
            (
                format!("+token-2-v: see **Secret:** {p}\n"),
                format!("+token-2-v: see **Secret:** {m}\n"),
            ),
            (
                format!("+**password-1-x:** a **Token:** {p}\n"),
                format!("+**password-1-x:** a **Token:** {m}\n"),
            ),
            (
                format!("+db_pass-1-x: *Secret*: {p}\n"),
                format!("+db_pass-1-x: *Secret*: {m}\n"),
            ),
            (
                format!("-a.log-12-token-2026-10:\tsee-2-docs now *Secret*: {p}\n"),
                format!("-a.log-12-token-2026-10:\tsee-2-docs now *Secret*: {m}\n"),
            ),
            // A `:digits:` run makes the first word read as a match line's
            // path: a plain `=` key is read as on a diff line...
            (
                "+DB_PASSWORD=Zq9v:12:Kh7w\n".to_string(),
                format!("+DB_PASSWORD={m}\n"),
            ),
            ("+TOKEN=ab:1:cd\n".to_string(), format!("+TOKEN={m}\n")),
            ("-API_KEY=x:1:y\n".to_string(), format!("-API_KEY={m}\n")),
            // ...and a `:` key is not, so a later emphasized key is read.
            (
                format!("+password:12:x **Token:** {p}\n"),
                format!("+password:12:x **Token:** {m}\n"),
            ),
            // A real match line with a key after it is read as before.
            (
                "docs/a.md:12:password: x\n".to_string(),
                format!("docs/a.md:12:password: {m}\n"),
            ),
        ];
        for (input, want) in &masks {
            assert_eq!(masked(input), *want, "{input:?}");
        }
        let kept = [
            // After a label, a value of several words is a message.
            "src/auth.rs:12:password: see the vault docs\n",
            "src/auth.rs-12-password: see the vault docs\n",
            "+password: required field\n",
            "**Password:** see the vault docs\n",
            // The name's usual tests still apply.
            "+password: required\n",
            "config/db.yml:3:password: ${DB_PASSWORD}\n",
            "+pass: 5\n",
            "+PASS: TestFoo (0.00s)\n",
            "**Token:** none\n",
            // A bare `pass` set off by emphasis alone is judged as in prose.
            "**Pass:** 12/12\n",
            "**pass:** ok\n",
            "- **Pass:** ok\n",
            // ...behind a diff marker or a grep prefix too.
            "+**Pass:** 12/12\n",
            "-**Pass:** 12/12\n",
            "+**pass:** ok\n",
            "+**Pass:** ok\n",
            "+**Pass:** 42/42\n",
            "+**Pass:** 98%\n",
            "+**Pass:** \u{2705}\n",
            "+*Pass:* 12/12\n",
            "+__Pass:__ 12/12\n",
            "docs/report.md:3:**Pass:** 12/12\n",
            "docs/report.md-3-**Pass:** 12/12\n",
            "Status: **Pass:** 12/12\n",
            // No glued secret-named key.
            "token.c:12:5: warning: unused variable\n",
            "config/db.yml:3:user: admin\n",
            "+++ b/config/db.yml\n",
            "--- a/config/db.yml\n",
            "**Note:** rotate the password monthly\n",
            "+**Second pass:** done\n",
            // A glued name that is not secret leaves its line alone, so a
            // bare `pass:` after it is read as on that line.
            "+user=admin pass: hunter2\n",
            "+note: x pass: hunter2\n",
            "docs/a.md:3:user=admin pass: hunter2\n",
            "**Note:** pass: hunter2\n",
            "**Status:** pass: hunter2\n",
            "*Note:* pass: hunter2\n",
            // Not a grep prefix: an empty path, a dash that starts the line,
            // digits that no dash closes.
            ":3:password: x\n",
            "-1-password: x\n",
            "a-1/token: b\n",
            // An emphasized name starts with a letter.
            "**_token:** b\n",
            // A `-digits-` run is a context separator only when the name
            // after it holds no later one.
            "docs/plans/2026-07-09-pre-push-secret-scan-237.md-7-next: \"Task 0 built\"\n",
            // Emphasis opens only at the line start or after a blank.
            "KEYS user*token:* 0\n",
            // A name that is not secret leaves a `:digits:` line alone.
            "+TOKEN_EXPIRES=12:30:45\n",
        ];
        for input in kept {
            assert_eq!(redact(input), None, "{input:?}");
        }
    }

    fn response(stdout: &str, stderr: &str) -> ToolResponse {
        ToolResponse {
            stdout: Some(stdout.to_string()),
            stderr: Some(stderr.to_string()),
            interrupted: Some(false),
            is_image: Some(false),
            ..Default::default()
        }
    }

    #[test]
    fn a_key_split_across_stdout_and_stderr_is_masked_on_both_sides() {
        let b = body();
        let r = decide(
            &response(
                &format!("{}\n{b}\n", begin(RSA)),
                &format!("{b}\n{}\n", end(RSA)),
            ),
            false,
        );
        let out = r.updated_tool_output.expect("rewrite");
        let blob = format!("{}{}", out["stdout"], out["stderr"]);
        assert!(!blob.contains(&b), "{blob}");
    }

    #[test]
    fn decide_emits_full_bash_shape_only_when_masked() {
        let p = pw();
        let r = decide(&response(&format!("DB_PASSWORD={p}\n"), "warn\n"), false);
        let out = r.updated_tool_output.expect("masked output rewrites");
        assert_eq!(
            out,
            serde_json::json!({
                "stdout": format!("DB_PASSWORD={NAMED_MARK}\n"),
                "stderr": "warn\n",
                "interrupted": false,
                "isImage": false,
            })
        );
        assert_eq!(r.outcome, cadence_hooks_core::Outcome::Allow);
        let r = decide(&response("", &format!("password: \"{p}\"\n")), false);
        assert!(r.updated_tool_output.is_some());
        assert!(
            decide(&response("ok\n", ""), false)
                .updated_tool_output
                .is_none()
        );
        let mut img = response(&format!("DB_PASSWORD={p}"), "");
        img.is_image = Some(true);
        assert!(decide(&img, false).updated_tool_output.is_none());
        let r = decide(&response(&format!("DB_PASSWORD={p}\n"), ""), true);
        assert!(r.updated_tool_output.is_none());
        assert_eq!(r.bypass.map(|b| b.mechanism).as_deref(), Some(ESCAPE_ENV));
    }

    #[test]
    fn run_ignores_other_tools_and_missing_response() {
        let p = pw();
        let payload = format!(
            r#"{{"tool_name":"Read","tool_input":{{"command":"x"}},"tool_response":{{"stdout":"DB_PASSWORD={p}","stderr":"","interrupted":false,"isImage":false}}}}"#
        );
        let read = HookInput::from_json(&payload).unwrap();
        assert!(RedactSecretOutput.run(&read).updated_tool_output.is_none());
        let none =
            HookInput::from_json(r#"{"tool_name":"Bash","tool_input":{"command":"x"}}"#).unwrap();
        assert!(RedactSecretOutput.run(&none).updated_tool_output.is_none());
    }

    /// #1532: values in one parenthesis that share a far `,` or `)` each run
    /// to it. The run keeps their trimmed end (also inside a closing quote)
    /// and its last `redacted` or `****`, and each value is judged as a read
    /// of it up to that delimiter would judge it. Every expected output here
    /// is what the code before #1532 gave, except the rows #1552 changed: a
    /// placeholder in one value no longer hides a later value in the run.
    #[test]
    fn values_sharing_a_far_paren_delimiter_are_judged_one_by_one() {
        let tail = " ".repeat(64);
        let m = "[redacted: secret-named value]";
        let cases = [
            // A variable passed along skips the rest of the run. Its path
            // may hold `::`.
            (format!("Client(token=self.token{tail})\n"), None),
            (format!("f(x token=settings::defaults.token{tail})\n"), None),
            (
                format!("f(x auth=a token=self.token{tail})\n"),
                Some(format!("f(x auth={m} token=self.token{tail})\n")),
            ),
            (
                format!("f(x auth=x token=get_password(){tail})\n"),
                Some(format!("f(x auth={m} token=get_password(){tail})\n")),
            ),
            // A word after an attribute path makes it no variable.
            (
                format!("f(x token=a.b c{tail})\n"),
                Some(format!("f(x token={m}\n")),
            ),
            // A placeholder or a variable after an auth scheme is no secret.
            (format!("f(x token=Bearer [REDACTED]{tail},\n"), None),
            (format!("f(x token=Bearer ${{TOKEN}}{tail})\n"), None),
            // A placeholder hides only its own value (#1552): the value
            // after it is judged on its own and masks to the end of the line.
            (
                format!("f(x auth=redacted token=Zq9vKh7wR3xPq{tail})\n"),
                Some(format!("f(x auth=redacted token={m}\n")),
            ),
            (
                format!("f(x token=**** password=Zq9vKh7wR3xPq{tail})\n"),
                Some(format!("f(x token=**** password={m}\n")),
            ),
            (
                "f(x auth=**** token=Zq9vKh7wR3xPq     )\n".to_string(),
                Some(format!("f(x auth=**** token={m}\n")),
            ),
            // A placeholder inside the same value as the secret, after it,
            // still makes the whole value a placeholder. These rows keep a
            // value that masks on its own, so they pin a known gap, not
            // intended behavior: a trailing placeholder hides the secret
            // before it (tracked apart from #1552). `****` marks the value
            // as `redacted` does, and a mark flush against the delimiter is
            // inside the value.
            (
                format!("f(x auth=a token=Zq9vKh7wR3xPq <REDACTED>{tail})\n"),
                None,
            ),
            ("f(x auth=Zq9vKh7wR3xPq ****)\n".to_string(), None),
            ("f(x auth=a auth=****)\n".to_string(), None),
            // A new run, at another parenthesis or on the next line, looks
            // for its own mark: the first run holds none, so its value masks.
            // The second run's value holds a trailing placeholder, so it is
            // kept for the same known gap as the rows above.
            (
                "f(x auth=Zq9vKh7wR3xPq) g(y auth=Zq9vKh7wR3xPq ****)\n".to_string(),
                Some(format!("f(x auth={m} g(y auth=Zq9vKh7wR3xPq ****)\n")),
            ),
            (
                "f(x auth=Zq9vKh7wR3xPq)\nf(x auth=Zq9vKh7wR3xPq ****)\n".to_string(),
                Some(format!("f(x auth={m}\nf(x auth=Zq9vKh7wR3xPq ****)\n")),
            ),
            // Otherwise each value is judged in turn.
            (
                format!("f(x auth=a token=Zq9vKh7wR3xPq{tail})\n"),
                Some(format!("f(x auth={m} token={m}\n")),
            ),
            (
                format!("f(x auth=a{tail} token=Zq9vKh7wR3xPq{tail})\n"),
                Some(format!("f(x auth={m}{tail} token={m}\n")),
            ),
            // In quotes, the value ends before the blanks ahead of the
            // closing quote.
            (
                format!("f(x auth= \"a\" token= \"Zq9vKh7wR3xPq{tail}\" )\n"),
                Some(format!("f(x auth= \"a\" token={m}\n")),
            ),
            (format!("f(x auth= \"a\" token= \"{tail}\" )\n"), None),
            // The value ends before its trailing blanks, in quotes or not:
            // `<x>`, `true` and an empty pair of quotes are no secret.
            (format!("f(x token=true{tail})\n"), None),
            (
                format!("f(x auth=a token=<x>{tail})\n"),
                Some(format!("f(x auth={m} token=<x>{tail})\n")),
            ),
            (
                format!("f(x auth=a token= \"<x>{tail}\" )\n"),
                Some(format!("f(x auth={m} token= \"<x>{tail}\" )\n")),
            ),
            (
                format!("f(x auth=a token= \"\"{tail})\n"),
                Some(format!("f(x auth={m} token= \"\"{tail})\n")),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(redact(&input), want, "{input:?}");
        }
    }

    /// #1789: a `name::` path is not a field, so a cargo test line whose
    /// module path holds a secret-shaped word prints as is. A real field
    /// after it on the line is still read.
    #[test]
    fn a_double_colon_path_is_not_a_field() {
        for line in [
            "test redact_secret_output::tests::masks_rows ... ok",
            "test core::secret::tests::reads_env ... ok",
            "error[E0425]: cannot find `token` in module `auth::token::store`",
        ] {
            assert_eq!(redact(line), None, "{line}");
        }
        let v = "Zq9vKh7wR3xPq";
        assert_eq!(
            redact(&format!("at auth_token::load token: {v}")),
            Some("at auth_token::load token: [redacted: secret-named value]".to_string())
        );
    }

    /// #1552: a placeholder (`redacted`, `****`) makes its own value no
    /// secret, and only that value. A later or earlier secret-named value on
    /// the same line, in or out of a parenthesis, is still judged on its own.
    #[test]
    fn a_placeholder_hides_only_its_own_value() {
        let m = "[redacted: secret-named value]";
        let v = "Zq9vKh7wR3xPq";
        let cases = [
            (
                format!("INFO (user=bob auth=redacted token={v})"),
                Some(format!("INFO (user=bob auth=redacted token={m}")),
            ),
            (
                format!("ERROR req=1 password=**** api_key={v}"),
                Some(format!("ERROR req=1 password=**** api_key={m}")),
            ),
            (
                format!("x password=<redacted> token={v}"),
                Some(format!("x password=<redacted> token={m}")),
            ),
            (
                format!("x password=redacted, token={v}"),
                Some(format!("x password=redacted, token={m}")),
            ),
            (
                format!("x password: **** token: {v}"),
                Some(format!("x password: **** token: {m}")),
            ),
            (
                format!("Error: password: **** token: {v}"),
                Some(format!("Error: password: **** token: {m}")),
            ),
            (
                format!("x api_key={v} password=****"),
                Some(format!("x api_key={m} password=****")),
            ),
            (
                format!("f(x auth={v} token=redacted)"),
                Some(format!("f(x auth={m} token=redacted)")),
            ),
            (
                format!("x token={v} user=bob note=redacted"),
                Some(format!("x token={m} user=bob note=redacted")),
            ),
            // An empty colon value: the next `name:` starts inside the blanks
            // after this colon, before where the value would start. The field
            // after it is still read, and nothing panics.
            (
                format!("x password: token: {v} auth: ****"),
                Some(format!("x password: token: {m} auth: ****")),
            ),
            (
                format!("x token: password: {v} note: redacted"),
                Some(format!("x token: password: {m} note: redacted")),
            ),
            ("x password: token: redacted".to_string(), None),
            ("x token: password: a ****".to_string(), None),
            ("x lastpass: password: foo redacted".to_string(), None),
            // A placeholder at the end of the secret's own value still hides
            // it: the trailing-placeholder gap tracked apart from #1552.
            (format!("x password: token: {v} ****"), None),
            // A field read after a placeholder stops at the next field, so a
            // placeholder that is not a mark (`(sensitive value)`, `<…>`)
            // does not hide the field after it.
            (
                format!("INFO (user=bob auth=redacted api_key=(sensitive value) token={v})"),
                Some(format!(
                    "INFO (user=bob auth=redacted api_key=(sensitive value) token={m}"
                )),
            ),
            (
                format!("INFO (user=bob password=**** api_key=(sensitive value) token={v})"),
                Some(format!(
                    "INFO (user=bob password=**** api_key=(sensitive value) token={m}"
                )),
            ),
            (
                format!("INFO (user=bob auth=redacted api_key=(known after apply) password={v})"),
                Some(format!(
                    "INFO (user=bob auth=redacted api_key=(known after apply) password={m}"
                )),
            ),
            // A quoted value read after a placeholder runs past the run's end;
            // the field after the run is still read, as a whole-run skip did.
            (
                format!("f(x pass=****\tpwd=\"a), password={v}\",session='{v}'     )"),
                Some(format!("f(x pass=****\tpwd=\"{m}")),
            ),
            // A placeholder or a variable stays unmasked.
            ("x secret=foo redacted bar token=$TOKEN".to_string(), None),
            (
                "ERROR req=1 password=**** api_key=$API_KEY".to_string(),
                None,
            ),
            ("f(x token=self.token note=redacted)".to_string(), None),
        ];
        for (input, want) in cases {
            assert_eq!(redact(&input), want, "{input:?}");
        }
    }

    /// #1784: `line_spans` mirrors #1552 at line start — a placeholder in a
    /// later field on the same line must not hide a line-start secret value.
    #[test]
    fn line_start_value_before_later_placeholder_is_still_masked() {
        let m = "[redacted: secret-named value]";
        let v = "Zq9vKh7wR3xPq";
        let cases = [
            // Exact reproductions from #1784.
            (
                format!("api_key={v} password=****"),
                Some(format!("api_key={m} password=****")),
            ),
            (
                format!("api_key: {v} note: redacted"),
                Some(format!("api_key: {m} note: redacted")),
            ),
            // Cross-separator fields (`=` followed by `:` and `:` followed by `=`).
            (
                format!("api_key={v} note: redacted"),
                Some(format!("api_key={m} note: redacted")),
            ),
            (
                format!("api_key: {v} password=****"),
                Some(format!("api_key: {m} password=****")),
            ),
            // Intermediate field before the placeholder.
            (
                format!("api_key={v} user=bob note=redacted"),
                Some(format!("api_key={m} user=bob note=redacted")),
            ),
            // `::` path separator is not treated as a field header.
            (
                format!("api_key: {v} std::env note: redacted"),
                Some(format!("api_key: {m} note: redacted")),
            ),
            // Line-start value that is itself a placeholder stays unmasked; a
            // later secret on the same line is still masked by `inline_spans`.
            (
                format!("api_key=**** password={v}"),
                Some(format!("api_key=**** password={m}")),
            ),
            ("api_key: **** note: redacted".to_string(), None),
            // No later field: trailing placeholder still skips the single field.
            (format!("api_key={v} ****"), None),
            // Code expression at line start with a later placeholder stays unmasked.
            ("token = get_token(request) password=****".to_string(), None),
        ];
        for (input, want) in cases {
            assert_eq!(redact(&input), want, "{input:?}");
        }
    }

    /// Gate 2's perf corpus at 5 MB. The release bound (0.5 s) is what the hook
    /// deadline needs; debug builds get a loose bound so the test still catches
    /// a quadratic blow-up (which took 27 s in release before the fix).
    #[test]
    fn adversarial_5mb_inputs_stay_linear() {
        const MB: usize = 1_000_000;
        let p = pw();
        let hdr = begin(RSA);
        let bound = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(20)
        } else {
            std::time::Duration::from_millis(500)
        };
        let inputs = [
            format!("{hdr} ").repeat(5 * MB / 32),
            format!("{hdr}\n").repeat(5 * MB / 32),
            format!(
                "{hdr}\n{}",
                format!("{}\n", "A".repeat(63)).repeat(5 * MB / 64)
            ),
            format!("\"password\":\"{p}\",").repeat(5 * MB / 28),
            format!("\"password\":\"{}", "\\a".repeat(5 * MB / 2)),
            format!("DB_PASSWORD={p}\n").repeat(5 * MB / 26),
            format!("\"DB_PASSWORD={p}\",").repeat(5 * MB / 28),
            // Round 2: one trailing backslash must not double the whole scan.
            format!("{}\\", "\"PASSWORD=x".repeat(5 * MB / 11)),
            format!("{}\\", format!("DB_PASSWORD={p}\n").repeat(5 * MB / 26)),
            format!("{}\\", "\"password\":\"x".repeat(5 * MB / 13)),
            format!(
                "{}\\",
                "abcdefghijklmnopqrstuvwxyz_passwor=x\n".repeat(5 * MB / 37)
            ),
            "\"PASSWORD=x\\n".repeat(5 * MB / 13),
            // Round 3: `.netrc` lines ending in a line-continuation backslash.
            "machine h password x\\\n".repeat(5 * MB / 22),
            "machine password x\\\n".repeat(5 * MB / 20),
            "DB_PASSWORD=Zq9vKx7Wm3\\\n".repeat(5 * MB / 22),
            // Round 4: distinct names defeat any per-name memo.
            (0..5 * MB / 14)
                .map(|i| format!("{:06x}token=v\n", i * 2_654_435_761usize % 0xFF_FFFF))
                .collect::<String>(),
            "{'password': 'hunter2x', ".repeat(5 * MB / 26),
            format!("mysql {}", "-px ".repeat(5 * MB / 4)),
            "f(g(h(password=x, ".repeat(5 * MB / 20),
            format!("'Authorization: {p}' ").repeat(5 * MB / 32),
            "token=".repeat(5 * MB / 6),
            "password: ".repeat(5 * MB / 10),
            "--token ".repeat(5 * MB / 8),
            "\"".repeat(5 * MB),
            "\x1b[1m".repeat(5 * MB / 4),
            "\\n".repeat(5 * MB / 2),
            format!(
                "password: |\n{}",
                format!("  {}\n", "x".repeat(60)).repeat(5 * MB / 63)
            ),
            "a:".repeat(5 * MB / 2),
            // #1449: every bare `pass:` here looks back for its key position.
            "one more pass: x ".repeat(5 * MB / 17),
            format!(" {} pass:", "w".repeat(4096)).repeat(5 * MB / 4103),
            format!(" {}u:a pass:", "{".repeat(4096)).repeat(5 * MB / 4106),
            "x \t pass: ".repeat(5 * MB / 10),
            // #1449: a first word that is no credential spends only itself. A
            // blank run after the last of these matches must not be walked
            // once per match.
            format!("{}{}", "x pass: y ".repeat(1_000), " ".repeat(4 * MB)),
            // A value that starts with a digit is first tried as a count, once
            // per match; neither that test nor a count that ends the value may
            // walk back over the blank run at the end of the line.
            format!("{}{}", "x pass: 5 ".repeat(1_000), " ".repeat(4 * MB)),
            format!("x{}{}", " pass: 5".repeat(1_000), " ".repeat(4 * MB)),
            format!("x{}{}", " lastpass: 5".repeat(1_000), " ".repeat(4 * MB)),
            // #1508: inside an open paren, each `=` match looks for the `,` or
            // `)` that ends its value. With none on the line, that search may
            // not walk the blank run once per match.
            format!("f(x{}{}", " auth=a".repeat(1_000), " ".repeat(4 * MB)),
            // Keys glued to a prefix: every such line goes into one twin, and
            // a context line's path is read once. A glued key costs about what
            // its spaced form (`a:1: password: x`) does, so these are as dense
            // as a diff, a grep or a markdown note, like the rows above.
            format!("+password: {p}\n{}\n", " context".repeat(8)).repeat(5 * MB / 91),
            format!("config/db.yml:3:password: {p}\nconfig/db.yml-4-  host: db\n")
                .repeat(5 * MB / 68),
            format!(
                "- **Password:** {p}\n{}\n",
                "Some prose about the setup. ".repeat(3)
            )
            .repeat(5 * MB / 116),
            "**Pass:** ok, see the notes ".repeat(5 * MB / 28),
            format!("{}:", "a-1-".repeat(5 * MB / 4)),
            // #1532: with the `,` or `)` far away, every value runs to it, and
            // the value tests may not read that long value once per match.
            format!("f(x{}{})", " auth=a".repeat(1_000), " ".repeat(4 * MB)),
            format!("f(x{}{},", " auth=a".repeat(1_000), " ".repeat(4 * MB)),
            format!("f(x{})", " auth=a".repeat(140_000)),
            // #1552: a placeholder no longer skips the rest of the line or
            // run, and finding the next field must not walk the line again.
            format!("x{}", " password=**** token=x".repeat(5 * MB / 22)),
            format!("x{}", " token=x password=****".repeat(5 * MB / 22)),
            format!("x{}", " password: **** token: x".repeat(5 * MB / 24)),
            format!("f(x{})", " auth=redacted token=x".repeat(5 * MB / 22)),
            format!("x{}{} ****", " token=a".repeat(1_000), " ".repeat(4 * MB)),
            format!("x{}{} ****", " token: a".repeat(1_000), " ".repeat(4 * MB)),
            format!("f(x{}{} ****)", " auth=a".repeat(1_000), " ".repeat(4 * MB)),
            // Blanks after the placeholder: each field read again after it
            // must not trim the line's blank tail again (Gate 2, #1552).
            format!("x{} ****{}", " token: ab".repeat(1_000), " ".repeat(4 * MB)),
            format!("x{} ****{}", " token: ab".repeat(10_000), " ".repeat(MB)),
            format!("x{} ****{}", " token=ab".repeat(1_000), " ".repeat(4 * MB)),
            // Fields after a placeholder in a parenthesis run are each read
            // only up to the next field.
            format!(
                "f(x auth=redacted{}{})",
                " api_key=(sensitive value".repeat(1_000),
                " ".repeat(4 * MB)
            ),
            // A quoted value ends before the blanks ahead of its closing
            // quote, and that end is also found once per run.
            format!(
                "f(x{}{}\" )",
                " auth= \"a".repeat(1_000),
                " ".repeat(4 * MB)
            ),
        ];
        let inputs = inputs.into_iter().chain([
            // #1759: signature query parameters, webhook URLs, XML and the
            // `\r`/ESC boundaries.
            "&sig=".repeat(5 * MB / 5),
            format!("?{}", "a".repeat(5 * MB)),
            "?".repeat(5 * MB),
            format!("&sig={}", "x".repeat(5 * MB)),
            "hooks.slack.com/services/T/B/".repeat(5 * MB / 29),
            "discord.com/api/webhooks/1/".repeat(5 * MB / 27),
            "<password>".repeat(5 * MB / 10),
            "<password>x</passwor".repeat(5 * MB / 20),
            "<a ".repeat(5 * MB / 3),
            format!("<a {}", "k=\"v\" ".repeat(5 * MB / 6)),
            "<add key=\"password\" value=\"x\" ".repeat(5 * MB / 32),
            format!("<password>{}", " ".repeat(5 * MB)),
            format!("<password>x</password{}", " ".repeat(5 * MB)),
            "\r".repeat(5 * MB),
            "\x1b".repeat(5 * MB),
            "\x1bpassword=x ".repeat(5 * MB / 13),
            // #1845 review: split name/value XML, CDATA, quoted `>`, `\u0026`
            // and the wider webhook shapes.
            "<property name=\"password\">".repeat(5 * MB / 26),
            "<setting name=\"ApiKey\">".repeat(5 * MB / 24),
            "<key>password</key>".repeat(5 * MB / 19),
            format!("<key>password</key>{}", " ".repeat(5 * MB)),
            format!("<key>password</key></a>{}<b>x</b>", " ".repeat(5 * MB)),
            "<password><![CDATA[".repeat(5 * MB / 19),
            format!(
                "{}]]></password>",
                "<password><![CDATA[".repeat(5 * MB / 19)
            ),
            format!("{}]]>", "<a><![CDATA[".repeat(5 * MB / 12)),
            format!("<password>{}<![CDATA[x]]></password>", " ".repeat(5 * MB)),
            "<a b=\"".repeat(5 * MB / 6),
            format!("<a b=\"{}", ">".repeat(5 * MB)),
            "\\u0026sig=".repeat(5 * MB / 10),
            "\\u002".repeat(5 * MB / 6),
            "hooks.slack.com/triggers/a/".repeat(5 * MB / 27),
            "webhook.office.com/webhookb2/a/IncomingWebhook/".repeat(5 * MB / 47),
            // #1910 security review: short bare-webhook values on one line,
            // and nested CDATA openings sharing one end.
            "&webhook=a".repeat(5 * MB / 10),
            "\"webhook=a\" ".repeat(5 * MB / 12),
            "+webhook=a".repeat(5 * MB / 10),
            format!("{}]]></webhook>", "<webhook><![CDATA[".repeat(5 * MB / 18)),
            format!("{}]]></name>", "<name><![CDATA[".repeat(5 * MB / 15)),
            format!("{}]]></key>", "<key><![CDATA[password".repeat(5 * MB / 22)),
            format!(
                "{}{}]]></x>",
                "<x><![CDATA[".repeat(MB / 12),
                " ".repeat(4 * MB)
            ),
            format!("{},password=****", ",webhook=a".repeat(5 * MB / 10)),
            format!("{},password=****", ",auth=a".repeat(5 * MB / 7)),
            "webhook:a,".repeat(5 * MB / 10),
            format!("{}****", "(webhook=a".repeat(5 * MB / 10)),
            "x webhook:a;".repeat(5 * MB / 12),
            "webhook: a\n".repeat(5 * MB / 11),
            // #2009: labelled webhook fields, first with a space in each, then
            // with the only space at the far end of the line, which the label
            // test may not walk to once per match.
            "Error: webhook: enabled\t".repeat(5 * MB / 24),
            format!("{}x y", "a:\twebhook:\tenabled\t".repeat(5 * MB / 20)),
            // A comment within its size cap is split into words once per match.
            "x webhook=a # b c d\n".repeat(5 * MB / 20),
            // #2010: comments and descriptions between a name and its value,
            // encoded separators, and the Mattermost hook shape.
            "<!--".repeat(5 * MB / 4),
            "<name>password</name><!--".repeat(5 * MB / 25),
            "<name>password</name><!-- -->".repeat(5 * MB / 29),
            format!("<name>password</name>{}", "<!---->".repeat(5 * MB / 7)),
            "<name>password</name><description><![CDATA[".repeat(5 * MB / 43),
            format!(
                "<name>password</name>{}",
                "<description>x</description>".repeat(5 * MB / 28)
            ),
            "<name>password</name><description>".repeat(5 * MB / 34),
            "?sig=\"a?".repeat(5 * MB / 8),
            "<a b=' ".repeat(5 * MB / 7),
            "%26sig%3D".repeat(5 * MB / 9),
            format!("%26sig%3D{}", "%25".repeat(5 * MB / 3)),
            "&sig=\"a1".repeat(5 * MB / 8),
            "https://a/hooks/".repeat(5 * MB / 16),
            format!("https://a{}", "/hooks".repeat(5 * MB / 6)),
            "hooks.zapier.com/hooks/catch/1/".repeat(5 * MB / 31),
        ]);
        let check = |input: &String| {
            let started = std::time::Instant::now();
            let _ = redact(input);
            let took = started.elapsed();
            cadence_hooks_core::test_builders::assert_elapsed_under(
                &format!("{} bytes took {took:?}", input.len()),
                took,
                bound,
            );
        };
        // A debug build needs seconds per input: one after another, they held up
        // the Windows tests for almost 8 minutes, so there they run side by side.
        // A release build, the one CI times, still gives each input the machine
        // to itself.
        let inputs: Vec<String> = inputs.collect();
        let workers = if cfg!(debug_assertions) {
            std::thread::available_parallelism().map_or(1, usize::from)
        } else {
            1
        };
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    while let Some(input) =
                        inputs.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
                    {
                        check(input);
                    }
                });
            }
        });
    }

    /// #1783: non-CSI escapes (`ESC ( B`, OSC, 2-byte) and `%0A`/`%0D`/`%09`
    /// glue are stripped/decoded through the shared `text_view` engine, so
    /// secrets right after them are masked without breaking linearity.
    #[test]
    fn non_csi_escapes_and_percent_line_breaks_do_not_hide_secrets() {
        let m = "[redacted: secret-named value]";
        let v = "Zq9vKh7wR3xPq";
        let cases = [
            (
                // The CSI-only pass reads the ESC of the trailing `ESC(B` as a
                // blank (#1759), so the value ends there and the escape is kept.
                format!("x\x1b(Bapi_key={v}\x1b(B"),
                Some(format!("x\x1b(Bapi_key={m}\x1b(B")),
            ),
            (
                format!("\x1b]8;;https://example.com\x07api_key={v}\x1b]8;;\x07"),
                Some(format!(
                    "\x1b]8;;https://example.com\x07api_key={m}\x1b]8;;\x07"
                )),
            ),
            (
                format!("foo%0Aapi_key={v}%0Abar"),
                Some(format!("foo%0Aapi_key={m}%0Abar")),
            ),
            (
                format!("foo%0aapi_key: {v}%0d%0abar"),
                Some(format!("foo%0aapi_key: {m}%0d%0abar")),
            ),
            (
                format!("foo%09password={v}"),
                Some(format!("foo%09password={m}")),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(redact(&input), want, "{input:?}");
        }
        // Unterminated OSC sequences stay linear and do not swallow secrets.
        let osc_flood = format!("{} api_key={v}", "\x1b]".repeat(10_000));
        let masked = redact(&osc_flood).expect("secret after unterminated OSC must still mask");
        assert!(!masked.contains(v), "secret survived: {masked}");
    }

    /// #1843 review: the full strip deletes OSC payloads and can read a token's
    /// first byte as an escape's final byte, so a secret inside or right after
    /// an escape must still be masked whole (the CSI-only pass catches it).
    #[test]
    fn secrets_inside_escape_sequences_are_masked_whole() {
        let tok = "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5";
        let pw = "Zq9vKh7wR3xPq";
        let cases = [
            (
                "OSC 8 URL password",
                format!("\x1b]8;;https://deploy:{pw}@example.com/x\x07link\x1b]8;;\x07"),
                pw,
            ),
            (
                "OSC 8 query token",
                format!("\x1b]8;;https://github.com/?t={tok}\x07x\x1b]8;;\x07"),
                tok,
            ),
            (
                "OSC 52 clipboard token",
                format!("\x1b]52;c;{tok}\x07"),
                tok,
            ),
            (
                "OSC 0 title password",
                format!("\x1b]0;password={pw}\x07rest"),
                pw,
            ),
            ("charset select before token", format!("\x1b({tok}"), tok),
            (
                "stray ESC and space before password",
                format!("\x1b password={pw}"),
                pw,
            ),
            (
                "non-ASCII letter, charset select, password",
                format!("caf\u{e9}\x1b(Bpassword={pw}"),
                pw,
            ),
        ];
        let mut leaks = Vec::new();
        for (what, input, secret) in cases {
            // No partial secret survives: neither the whole value nor its tail.
            let tail = &secret[secret.len() - 8..];
            match redact(&input) {
                Some(masked) if !masked.contains(tail) => {}
                other => leaks.push(format!("{what}: {other:?}")),
            }
        }
        assert!(leaks.is_empty(), "secrets survived:\n{}", leaks.join("\n"));
    }

    /// cameronsjo/cadence-hooks#1759 I1: signature query parameters and
    /// webhook URLs. Only the secret part is masked where the URL shape names
    /// it; a `*WEBHOOK_URL` name masks its whole value. Ordinary URLs and the
    /// word `signature` in prose pass through.
    #[test]
    fn url_signatures_and_webhook_urls_are_masked() {
        let v = pw();
        let m = NAMED_MARK;
        let w = "[redacted: webhook secret]";
        let masked_rows = [
            (
                format!("https://acct.blob.core.windows.net/c/f?sv=2022&sig={v}"),
                format!("https://acct.blob.core.windows.net/c/f?sv=2022&sig={m}"),
            ),
            (
                format!("https://b.s3.amazonaws.com/k?X-Amz-Date=1&X-Amz-Signature={v}&x=1"),
                format!("https://b.s3.amazonaws.com/k?X-Amz-Date=1&X-Amz-Signature={m}&x=1"),
            ),
            (
                format!("https://storage.googleapis.com/b/o?X-Goog-Signature={v}"),
                format!("https://storage.googleapis.com/b/o?X-Goog-Signature={m}"),
            ),
            (
                format!("https://x.example/y?signature={v}"),
                format!("https://x.example/y?signature={m}"),
            ),
            (
                format!("GET /x?Signature={v}&Expires=1&Key-Pair-Id=K"),
                format!("GET /x?Signature={m}&Expires=1&Key-Pair-Id=K"),
            ),
            (format!("a=1&amp;sig={v}"), format!("a=1&amp;sig={m}")),
            (
                format!("\"se=2024&sp=r&sig={v}\""),
                format!("\"se=2024&sp=r&sig={m}\""),
            ),
            (
                format!("https://hooks.slack.com/services/T0001/B0002/{v}"),
                format!("https://hooks.slack.com/services/T0001/B0002/{w}"),
            ),
            (
                format!("https://discord.com/api/webhooks/123456789/{v}"),
                format!("https://discord.com/api/webhooks/123456789/{w}"),
            ),
            (
                format!("https://discordapp.com/api/v10/webhooks/1/{v}?wait=true"),
                format!("https://discordapp.com/api/v10/webhooks/1/{w}?wait=true"),
            ),
            (
                format!("SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T0001/B0002/{v}"),
                format!("SLACK_WEBHOOK_URL={w}"),
            ),
            (
                format!("WEBHOOK_URL=https://example.com/hook/{v}"),
                format!("WEBHOOK_URL={m}"),
            ),
            (
                format!("webhookUrl: https://example.com/hook/{v}"),
                format!("webhookUrl: {m}"),
            ),
        ];
        for (input, want) in masked_rows {
            assert_eq!(masked(&input), want, "{input:?}");
        }
        // The X-Amz-Credential access-key id and the issue's other controls
        // stay masked; the signature beside the credential is masked too.
        for input in [
            format!(
                "https://b/k?X-Amz-Credential={}%2F2024&X-Amz-Signature={v}",
                akia()
            ),
            format!("https://x/y?access_token={v}"),
            format!("https://x/y?X-Amz-Security-Token={v}"),
            format!("AZURE_STORAGE_SAS_TOKEN=sv=2022&sig={v}"),
            format!("sasToken: sv=2022&sig={v}"),
        ] {
            let out = masked(&input);
            assert!(!out.contains(&v), "{input:?} -> {out:?}");
        }
        for plain in [
            "see https://x/y?page=2&sort=asc",
            "https://example.com/search?q=signature&page=2",
            "the signature is valid",
            "gpg: Good signature from \"A <a@example.com>\"",
            "?signature=",
            "https://x/y?sign=up&design=a",
            "https://hooks.slack.com/services/",
            "https://discord.com/api/webhooks/",
            "webhook_id: 12345",
            "WEBHOOK_NAME=deploys",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
        assert_eq!(name_strength("SLACK_WEBHOOK_URL"), Some(Strength::Strong));
        assert_eq!(name_strength("WEBHOOK_URL"), Some(Strength::Strong));
        assert_eq!(name_strength("WEBHOOK_ID"), None);
        assert_eq!(name_strength("SITE_URL"), None);
    }

    /// cameronsjo/cadence-hooks#1759 I2: XML element bodies and key/value
    /// attribute pairs whose name is a secret name. Ordinary elements,
    /// metadata-named elements and placeholders pass through.
    #[test]
    fn xml_shaped_secrets_are_masked() {
        let v = pw();
        let m = NAMED_MARK;
        for (input, want) in [
            (
                format!("<password>{v}</password>"),
                format!("<password>{m}</password>"),
            ),
            (
                format!("<Password>{v}</Password>"),
                format!("<Password>{m}</Password>"),
            ),
            (
                format!("<server><id>x</id><password>{v}</password></server>"),
                format!("<server><id>x</id><password>{m}</password></server>"),
            ),
            (
                format!("<server>\n  <password>\n    {v}\n  </password>\n</server>"),
                format!("<server>\n  <password>\n    {m}\n  </password>\n</server>"),
            ),
            (
                format!("<ns:apiToken attr=\"1\">{v}</ns:apiToken >"),
                format!("<ns:apiToken attr=\"1\">{m}</ns:apiToken >"),
            ),
            (
                format!("<add key=\"ClearTextPassword\" value=\"{v}\" />"),
                format!("<add key=\"ClearTextPassword\" value=\"{m}\" />"),
            ),
            (
                format!("<property name=\"password\" value=\"{v}\"/>"),
                format!("<property name=\"password\" value=\"{m}\"/>"),
            ),
            (
                format!("<property value='{v}' name='db.password'/>"),
                format!("<property value='{m}' name='db.password'/>"),
            ),
        ] {
            assert_eq!(masked(&input), want, "{input:?}");
        }
        for plain in [
            "<user>name</user>",
            "<label>Password</label>",
            "<Key>photos/a.jpg</Key>",
            "<maxTokens>100</maxTokens>",
            "<passwordFile>/etc/secret</passwordFile>",
            "<password>true</password>",
            "<password>${env.PASS}</password>",
            "<password></password>",
            "<password>a</other>",
            "<add key=\"Username\" value=\"bob\" />",
            "<property name=\"password\" value=\"${db.password}\"/>",
            "<input type=\"password\" value=\"\">",
            "if a <password && b > c",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
    }

    /// cameronsjo/cadence-hooks#1759 M2 remainder: a lone `\r` starts a line
    /// (a progress line redraws from column 0), and a bare ESC before a name
    /// is a boundary, as a blank is. A `\r\n` and ESC-only text are unchanged.
    #[test]
    fn carriage_return_and_lone_escape_start_a_name() {
        let v = pw();
        let m = NAMED_MARK;
        for (input, want) in [
            (
                format!("downloading...\rpassword: {v}"),
                format!("downloading...\rpassword: {m}"),
            ),
            (
                format!("50%\r100%\rtoken: {v}\r\n"),
                format!("50%\r100%\rtoken: {m}\r\n"),
            ),
            (format!("\x1btoken: {v}"), format!("\x1btoken: {m}")),
            (format!("\x1b token: {v}"), format!("\x1b token: {m}")),
            (format!("x \x1bpassword={v}"), format!("x \x1bpassword={m}")),
            (
                format!("\x1b\x1bpassword={v}"),
                format!("\x1b\x1bpassword={m}"),
            ),
        ] {
            assert_eq!(masked(&input), want, "{input:?}");
        }
        for plain in [
            "progress 10%\rprogress 20%\r",
            "a\r\nb\r\n",
            "Token expired\r\n",
            "\x1b\x1b\x1b",
            "name\x1b(0x\x1b(B ok",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
    }

    /// #1845 review: a secret-named `key`/`name` attribute with no `value`
    /// attribute masks the element's body or its `<value>` child, and a
    /// `<name>`/`<key>` element naming a secret masks the `<value>`/`<string>`
    /// sibling right after it. A `>` inside a quoted attribute and a CDATA body
    /// are read too.
    #[test]
    fn xml_name_value_split_forms_are_masked() {
        let v = pw();
        let m = NAMED_MARK;
        for (input, want) in [
            (
                format!("<property name=\"password\">{v}</property>"),
                format!("<property name=\"password\">{m}</property>"),
            ),
            (
                format!("<property name=\"hibernate.connection.password\">{v}</property>"),
                format!("<property name=\"hibernate.connection.password\">{m}</property>"),
            ),
            (
                format!("<entry key=\"db.password\">{v}</entry>"),
                format!("<entry key=\"db.password\">{m}</entry>"),
            ),
            (
                format!("<string name=\"api_key\">{v}</string>"),
                format!("<string name=\"api_key\">{m}</string>"),
            ),
            (
                format!(
                    "<setting name=\"ApiKey\" serializeAs=\"String\">\n  <value>{v}</value>\n</setting>"
                ),
                format!(
                    "<setting name=\"ApiKey\" serializeAs=\"String\">\n  <value>{m}</value>\n</setting>"
                ),
            ),
            (
                format!("<property><name>fs.s3a.secret.key</name><value>{v}</value></property>"),
                format!("<property><name>fs.s3a.secret.key</name><value>{m}</value></property>"),
            ),
            (
                format!(
                    "<property>\n  <name>fs.s3a.secret.key</name>\n  <value>{v}</value>\n</property>"
                ),
                format!(
                    "<property>\n  <name>fs.s3a.secret.key</name>\n  <value>{m}</value>\n</property>"
                ),
            ),
            (
                format!("<key>password</key>\n\t<string>{v}</string>"),
                format!("<key>password</key>\n\t<string>{m}</string>"),
            ),
            (
                format!("<add key=\"ClearTextPassword\" value=\"ab>{v}\" />"),
                format!("<add key=\"ClearTextPassword\" value=\"{m}\" />"),
            ),
            (
                format!("<password><![CDATA[{v}]]></password>"),
                format!("<password><![CDATA[{m}]]></password>"),
            ),
            (
                format!("<password> <![CDATA[a<b{v}]]> </password><token>{v}</token>"),
                format!("<password> <![CDATA[{m}]]> </password><token>{m}</token>"),
            ),
        ] {
            assert_eq!(masked(&input), want, "{input:?}");
        }
        for plain in [
            "<property name=\"url\">x</property>",
            "<key>CFBundleName</key><string>App</string>",
            "<key>password</key></dict><string>App</string>",
            "<key>password</key> note <string>App</string>",
            "<name>password</name><description>The pw</description>",
            "<property name=\"password\">${db.password}</property>",
            "<setting name=\"Theme\"><value>dark</value></setting>",
            "<user><![CDATA[bob]]></user>",
            "<password><![CDATA[x]]>",
            "<a title=\"x > y\">text</a>",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
    }

    /// #1845 review: a JSON-escaped `\u0026` separates query parameters, flag
    /// values stay readable, bare `*WEBHOOK` names are strong, and Slack
    /// Workflow Builder and Teams webhook URLs mask their secret segment.
    #[test]
    fn escaped_separators_flag_values_and_more_webhooks() {
        let v = pw();
        let m = NAMED_MARK;
        let w = "[redacted: webhook secret]";
        for (input, want) in [
            (
                format!("{{\"url\":\"https://a.blob.core.windows.net/c/f?sv=1\\u0026sig={v}\"}}"),
                format!("{{\"url\":\"https://a.blob.core.windows.net/c/f?sv=1\\u0026sig={m}\"}}"),
            ),
            (
                format!("?X-Amz-Date=1\\U0026X-Amz-Signature={v}\\u0026x=1"),
                format!("?X-Amz-Date=1\\U0026X-Amz-Signature={m}\\u0026x=1"),
            ),
            (format!("x=1;sig={v}"), format!("x=1;sig={m}")),
            ("?sig=12345".to_string(), format!("?sig={m}")),
            (
                format!("SLACK_WEBHOOK=https://example.com/x/{v}"),
                format!("SLACK_WEBHOOK={m}"),
            ),
            (
                format!("TEAMS_WEBHOOK=https://x/{v}"),
                format!("TEAMS_WEBHOOK={m}"),
            ),
            (
                format!("WEBHOOK=https://example.com/hook/{v}"),
                format!("WEBHOOK={m}"),
            ),
            (
                format!("https://hooks.slack.com/workflows/T0001/A0002/123456/{v}"),
                format!("https://hooks.slack.com/workflows/T0001/A0002/123456/{w}"),
            ),
            (
                format!("https://hooks.slack.com/triggers/T0001/123456/{v}"),
                format!("https://hooks.slack.com/triggers/T0001/123456/{w}"),
            ),
            (
                format!(
                    "https://acme.webhook.office.com/webhookb2/a-b@c/IncomingWebhook/{v}/d/V2x \n"
                ),
                format!("https://acme.webhook.office.com/webhookb2/a-b@c/IncomingWebhook/{w} \n"),
            ),
        ] {
            assert_eq!(masked(&input), want, "{input:?}");
        }
        for plain in [
            "https://example.com/api?signature=true",
            "?q=rust&sig=1",
            "?sig=off&x=2",
            "a\\u0026page=2",
            "webhook_id: 12345",
            "WEBHOOK_NAME=deploys",
            "https://hooks.slack.com/services/T0001",
            "https://hooks.slack.com/triggers/T0001",
            "https://acme.webhook.office.com/webhookb2/a-b@c/IncomingWebhook/",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
        // A webhook value that is not a lone plain setting masks to the end
        // of the line, as on main, so no field after it can be hidden
        // (#1910 review).
        let v = pw();
        for sep in [",", ";", "|"] {
            for input in [
                format!("{{\"msg\":\"webhook: enabled{sep} password: {v}\"}}"),
                format!("{{'msg':'webhook: enabled{sep} password: {v}'}}"),
                format!("helm --set webhook=enabled{sep}adminPassword={v}"),
                format!("x webhook:enabled{sep}password:{v}"),
                format!("webhook:enabled{sep}password:{v}"),
                format!("webhook: enabled{sep}password: {v}"),
                format!("x webhook:enabled{sep}mode:fast{sep}password:{v}"),
            ] {
                let out = masked(&input);
                assert!(!out.contains(&v), "{input:?} -> {out:?}");
            }
        }
        for input in [
            format!("INFO webhook: enabled password: {v}"),
            format!("INFO webhook: cert-manager-webhook token: {v}"),
            format!("webhook: enabled (see {v})"),
            // #1910 review: inside quotes a `#` is text, not a comment.
            format!("{{\"webhook\":\"enabled # https://example.com/h/{v}\"}}"),
            format!("webhook: \"enabled # https://example.com/h/{v}\""),
            format!("x webhook='enabled # https://example.com/h/{v}'"),
            format!("WEBHOOK=\"enabled # https://example.com/h/{v}\""),
            format!("x 'webhook=enabled # https://example.com/h/{v}'"),
            format!("x 'webhook=enabled # {v}'"),
            format!("{{\"webhook\":\"enabled # {v}\"}}"),
        ] {
            let out = masked(&input);
            assert!(!out.contains(&v), "{input:?} -> {out:?}");
        }
        assert_eq!(name_strength("SLACK_WEBHOOK"), Some(Strength::Hook));
        assert_eq!(name_strength("WEBHOOK"), Some(Strength::Hook));
        assert_eq!(name_strength("WEBHOOK_NAME"), None);
    }

    /// #1846: a bare `webhook` name (`WEBHOOK`, `SLACK_WEBHOOK`) masks as a
    /// strong name does, except a lone plain setting word that ends its field
    /// (`webhook: enabled`, `webhook: cert-manager-webhook`). `*WEBHOOK_URL`
    /// and `SECRET_WEBHOOK` names mask any value, as before.
    #[test]
    fn bare_webhook_name_leaves_only_a_lone_setting_readable() {
        let v = pw();
        let m = NAMED_MARK;
        for (input, want) in [
            (
                format!("webhook: https://example.com/hook/{v}"),
                format!("webhook: {m}"),
            ),
            (
                format!("{{\"webhook\": \"https://example.com/hook/{v}\"}}"),
                format!("{{\"webhook\": \"{m}\"}}"),
            ),
            (
                format!("export SLACK_WEBHOOK='https://example.com/x/{v}'"),
                format!("export SLACK_WEBHOOK='{m}'"),
            ),
            (
                format!("WEBHOOK  https://example.com/hook/{v}"),
                format!("WEBHOOK  {m}"),
            ),
            (format!("WEBHOOK_URL={v}"), format!("WEBHOOK_URL={m}")),
            // A strong word before `webhook` keeps the name strong (#1910).
            (format!("SECRET_WEBHOOK={v}"), format!("SECRET_WEBHOOK={m}")),
            (
                format!("STRIPE_SECRET_WEBHOOK: {v}"),
                format!("STRIPE_SECRET_WEBHOOK: {m}"),
            ),
            (
                format!("GITHUB_TOKEN_WEBHOOK={v}"),
                format!("GITHUB_TOKEN_WEBHOOK={m}"),
            ),
            // Mid-line, a URL value masks to the end of the line as a strong
            // name's does, past a blank or `&` in it.
            (
                format!("env WEBHOOK=https://example.com/a b/{v}"),
                format!("env WEBHOOK={m}"),
            ),
            (
                format!("env SLACK_WEBHOOK=https://example.com/h?a=1&t={v}"),
                format!("env SLACK_WEBHOOK={m}"),
            ),
        ] {
            assert_eq!(masked(&input), want, "{input:?}");
        }
        // A wrapper or a YAML tag/anchor before the URL (#1910 security
        // review): the secret is masked; the span may take in the wrapper.
        for input in [
            format!("webhook = [\"https://example.com/h/{v}\"]"),
            format!("webhook: [\"https://example.com/h/{v}\"]"),
            format!("SLACK_WEBHOOK=$'https://example.com/h/{v}'"),
            format!("webhook: `https://example.com/h/{v}`"),
            format!("webhook: !secret https://example.com/h/{v}"),
            format!("webhook: &hook https://example.com/h/{v}"),
            format!("x WEBHOOK=(https://example.com/h/{v})"),
            // #1910 review: a spaced bracket (Node), `Some(…)` (Rust Debug),
            // and either inside `**…**`.
            format!("webhook: [ \"https://example.com/h/{v}\" ]"),
            format!("webhook: Some(\"https://example.com/h/{v}\")"),
            format!("Config {{ webhook: Some(\"https://example.com/h/{v}\"), id: 1 }}"),
            format!("webhook: **[ \"https://example.com/h/{v}\" ]**"),
            format!("webhook: **Some(\"https://example.com/h/{v}\")**"),
            format!("**webhook**: https://example.com/h/{v}"),
            format!("x webhook=[ \"https://example.com/h/{v}\" ]"),
            format!("webhook: -> https://example.com/h/{v}"),
            // #1910 security review at 4e48670: more printed wrappers, and a
            // webhook secret without its URL. Only a plain setting word
            // stays readable, so all of these mask as on main.
            format!("webhook: b'https://example.com/h/{v}'"),
            format!("webhook: Optional[https://example.com/h/{v}]"),
            format!("webhook: Url::parse(\"https://example.com/h/{v}\")"),
            format!("webhook: &hook !secret https://example.com/h/{v}"),
            format!("SLACK_WEBHOOK=123456789/{v}"),
            format!("AUTH_WEBHOOK={v}"),
            format!("x webhook: {v}"),
            // #1910 review: id- and token-shaped words are credentials, and a
            // URL left in a `#` comment masks.
            "webhook: 3f2b8c1e-9a4d-4c7e-b2a1-5d6e7f8a9b0c".to_string(),
            "WEBHOOK=3f2b8c1e-9a4d-4c7e-b2a1-5d6e7f8a9b0c".to_string(),
            "{\"webhook\": \"3f2b8c1e-9a4d-4c7e-b2a1-5d6e7f8a9b0c\"}".to_string(),
            "webhook: 123456789012".to_string(),
            "WEBHOOK=a1b2c3d4e5f6".to_string(),
            "webhook: 1234567".to_string(),
            "WEBHOOK=disabled # was hooks.example.com/h/abc".to_string(),
            "WEBHOOK=disabled # old id a1b2c3d4e5f6".to_string(),
            // Accepted extra masking (#1910 review), as on main: an 8+ byte
            // letter-digit group, or a comment with a `/`.
            "webhook: v1alpha1".to_string(),
            "webhook: deploy2024".to_string(),
            "webhook: enabled  # see charts/values.yaml".to_string(),
            format!("Error: webhook: enabled # see a/b password: {v}"),
            // A tab after the setting word is not the label rule's space, so
            // the whole value still masks (#1910 review).
            format!("Error: webhook: enabled\thttps://example.com/h/{v}"),
            "webhook: abcdefghijklmnopqrstuvwx".to_string(),
            format!("WEBHOOK=disabled # was https://example.com/h/{v}"),
            format!("- webhook: - https://example.com/h/{v}"),
        ] {
            let out = masked(&input);
            assert!(!out.contains(&v) && out.contains(m), "{input:?} -> {out:?}");
        }
        // A `name=value` or `name:value` field glued into a setting's comment
        // masks even when its value is not credential-shaped (#1910 review).
        for input in [
            "WEBHOOK=enabled #password=hunter2",
            "webhook: enabled #token=hunter2",
            "WEBHOOK=enabled #token:hunter2",
            // #2009: so does a comment that names a secret in plain words.
            "WEBHOOK=enabled # password hunter2",
            "webhook: enabled  # Password is hunter2",
            "env WEBHOOK=enabled # the token is hunter2",
            "x webhook: enabled # old secret, hunter2",
            "WEBHOOK  enabled # db_password hunter2",
            // Accepted extra masking: prose that names a secret.
            "WEBHOOK=enabled # token hunter2 is rotated by hand",
        ] {
            let out = masked(input);
            assert!(!out.contains("hunter2"), "{input:?} -> {out:?}");
        }
        for plain in [
            "webhook: enabled",
            "webhook: cert-manager-webhook",
            "  webhook: true",
            "WEBHOOK=enabled",
            "SLACK_WEBHOOK=deploys",
            "{\"webhook\": \"cert-manager-webhook\"}",
            "--webhook=enabled",
            "WEBHOOK  enabled",
            "env WEBHOOK=enabled # set by helm",
            "webhook: enabled  # set by helm",
            "WEBHOOK=enabled # see the runbook",
            // #2009: only a strong secret name in the comment masks.
            "WEBHOOK=enabled # webhook for deploys",
            "WEBHOOK=enabled # ask the auth team",
            "webhook: enabled # all tests pass",
            "webhook: enabled # set token_url first",
            "x 'webhook=enabled'",
            // #1910 review: code-typed and literal values keep main's
            // exemptions once they are not a lone setting.
            "  \"webhook\": true,",
            "  \"webhook\": false,",
            "  \"webhook\": null,",
            "    webhook: Option<String>,",
            "    webhook: String,",
            "  webhook: string;",
            "        webhook: config.webhook,",
            "webhook: deploy-2024",
            "{\"webhook\": \"enabled\"}",
            "webhook: \"enabled\"",
            "WEBHOOK=enabled\nPASSWORD=",
            "name: webhook\nvalue: cert-manager-webhook",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
    }

    /// #1846: XML held inside an unmasked CDATA body is read by the same
    /// rules, and ordinary XML or text in a CDATA body still passes through.
    #[test]
    fn xml_inside_cdata_is_scanned() {
        let v = pw();
        let m = NAMED_MARK;
        for (input, want) in [
            (
                format!("<config><![CDATA[<password>{v}</password>]]></config>"),
                format!("<config><![CDATA[<password>{m}</password>]]></config>"),
            ),
            (
                format!(
                    "<system-out><![CDATA[<add key=\"ClearTextPassword\" value=\"{v}\" />]]></system-out>"
                ),
                format!(
                    "<system-out><![CDATA[<add key=\"ClearTextPassword\" value=\"{m}\" />]]></system-out>"
                ),
            ),
            (
                format!("<password><![CDATA[<token>{v}</token>]]></password>"),
                format!("<password><![CDATA[<token>{m}</token>]]></password>"),
            ),
        ] {
            assert_eq!(masked(&input), want, "{input:?}");
        }
        // #1910 security review: a secret name in a CDATA `<name>`/`<key>`
        // body still points at the next sibling's value.
        for (input, want) in [
            (
                format!("<name><![CDATA[db.password]]></name><value>{v}</value>"),
                format!("<name><![CDATA[db.password]]></name><value>{m}</value>"),
            ),
            (
                format!("<name><![CDATA[db.password]]></name><value><![CDATA[{v}]]></value>"),
                format!("<name><![CDATA[db.password]]></name><value><![CDATA[{m}]]></value>"),
            ),
            (
                format!("<key><![CDATA[password]]></key><string>{v}</string>"),
                format!("<key><![CDATA[password]]></key><string>{m}</string>"),
            ),
        ] {
            assert_eq!(masked(&input), want, "{input:?}");
        }
        // A secret-named attribute points at a `<string>` child as it does
        // at a `<value>` one (spec scenario "Name and value split across
        // elements").
        assert_eq!(
            masked(&format!(
                "<setting name=\"ApiKey\"><string>{v}</string></setting>"
            )),
            format!("<setting name=\"ApiKey\"><string>{m}</string></setting>")
        );
        for plain in [
            "<config><![CDATA[<user>bob</user>]]></config>",
            "<system-out><![CDATA[if a < b then ok]]></system-out>",
            "<config><![CDATA[<password>${db.password}</password>]]></config>",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
    }

    /// Each `(before, after)` pair wraps the canary: it must be masked there and
    /// every other byte kept.
    fn assert_canary_masked(rows: &[(&str, &str)], mark: &str) {
        let v = pw();
        for (before, after) in rows {
            let input = format!("{before}{v}{after}");
            assert_eq!(
                masked(&input),
                format!("{before}{mark}{after}"),
                "{input:?}"
            );
        }
    }

    /// #2010: a comment or a `<description>` between a secret's name and its
    /// value does not hide the value, and plist's `<data>` holds one.
    #[test]
    fn xml_name_reaches_a_value_past_comments_and_descriptions() {
        assert_canary_masked(
            &[
                (
                    "<setting name=\"ApiKey\"><!-- c --><value>",
                    "</value></setting>",
                ),
                (
                    "<setting name=\"ApiKey\">\n <!-- a > b -->\n <!-- <x> -->\n <value>",
                    "</value></setting>",
                ),
                ("<name>db.password</name><!-- c --><value>", "</value>"),
                ("<key>password</key><!----><string>", "</string>"),
                (
                    "<name>fs.s3a.secret.key</name><description>The key</description><value>",
                    "</value>",
                ),
                (
                    "<name>fs.s3a.secret.key</name>\n  <description>\n  The\n  key</description>\n  <value>",
                    "</value>",
                ),
                ("<name>db.password</name><description/><value>", "</value>"),
                (
                    "<name>db.password</name><description></description><value>",
                    "</value>",
                ),
                (
                    "<name>db.password</name><description><![CDATA[a <b>key</b>]]></description><value>",
                    "</value>",
                ),
                (
                    "<name>db.password</name><!-- c --><description>d</description><!-- c --><value>",
                    "</value>",
                ),
                (
                    "<setting name=\"ApiKey\"><description>d</description><value>",
                    "</value></setting>",
                ),
                ("<key>password</key><data>", "</data>"),
                ("<key>password</key>\n\t<data>\n\t", "\n\t</data>"),
            ],
            NAMED_MARK,
        );
    }

    /// #2010: a secret inside the comment or description that is stepped over
    /// is still masked, beside the value after it.
    #[test]
    fn xml_inside_a_stepped_over_comment_is_still_scanned() {
        let v = pw();
        let m = NAMED_MARK;
        for input in [
            "<setting name=\"ApiKey\"><!-- <value>V</value> --><value>V</value></setting>",
            "<name>db.password</name><!-- <token>V</token> --><value>V</value>",
            "<name>db.password</name><description><![CDATA[<token>V</token>]]></description><value>V</value>",
            "<name>db.password</name><!-- <key>token</key><string>V</string> --><value>V</value>",
        ] {
            assert_eq!(
                masked(&input.replace('V', &v)),
                input.replace('V', m),
                "{input:?}"
            );
        }
    }

    /// #2010: what a carried name must not reach.
    #[test]
    fn xml_name_does_not_reach_past_other_content() {
        for plain in [
            "<name>db.password</name><!-- c --> note <value>App</value>",
            "<name>db.password</name><!-- c <value>App</value>",
            "<name>db.password</name></property><!-- c --></x><value>App</value>",
            "<name>db.password</name></property><description>d</description><other>App</other>",
            "<name>db.password</name><description>d</description></property><value>App</value>",
            "<name>db.password</name><description>d</description> x <value>App</value>",
            "<name>theme</name><description>The password</description><value>dark</value>",
            "<!-- <name>db.password</name> --><value>App</value>",
            "<key>CFBundleIcon</key><data>aGVsbG8gd29ybGQ=</data>",
            "<key>password</key><data>${DB_PASSWORD}</data>",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
    }

    /// #2010 review: markup in a description, names nested in a stepped-over
    /// section, and a signature inside a quoted URL.
    #[test]
    fn review_rows_for_2010_are_masked() {
        let v = pw();
        let m = NAMED_MARK;
        for input in [
            "<name>db.password</name><description>The <b>key</b></description><value>V</value>",
            "<name>db.password</name><description><p>a<br/></p></description><value>V</value>",
            "<name>db.password</name><description>a <!-- c --> b</description><value>V</value>",
            "<name>db.password</name><!-- <name>old.password</name><description>d</description><value>V</value> --><value>V</value>",
            "<name>db.password</name><description><![CDATA[<name>token</name><!-- c --><value>V</value>]]></description><value>V</value>",
            "<setting title=it's name=\"ApiKey\"><value>V</value></setting>",
            "<add title=it's key=\"password\" value=\"V\"/>",
            "<x name=\"password\" a=b key=\"theme\">V</x>",
            "a?sig=\"https://y.example/c?sig=V\"",
            "a?sig=\"$BASE?sig=V\"",
            "open?signature='https://y.example/c?signature=V'",
            "/l?to=d%3FSignature%3DV%26Key-Pair-Id%3DK",
        ] {
            assert_eq!(
                masked(&input.replace('V', &v)),
                input.replace('V', m),
                "{input:?}"
            );
        }
        // CloudFront's `~`, encoded, plain and quoted.
        for (before, after) in [
            ("/l?to=d%3FSignature%3D", "%26Key-Pair-Id%3DK"),
            ("https://d.example/f?Signature=\"", "\""),
        ] {
            for tilde in ["%7E", "~"] {
                let input = format!("{before}abCD12{tilde}{v}{tilde}qq__{after}");
                assert_eq!(masked(&input), format!("{before}{m}{after}"), "{input:?}");
            }
        }
        let id = alnum(26).to_ascii_lowercase();
        let w = "[redacted: webhook secret]";
        assert_eq!(
            masked(&format!("https://example.com/a%20b/hooks/{id}")),
            format!("https://example.com/a%20b/hooks/{w}")
        );
        assert!(!masked(&format!("https://u:pw12345678@c.example/hooks/{id}")).contains(&id));
        for plain in [
            "#sig=SHA256",
            "x = 1\n  #signature=default",
            "##sig=enabled",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
    }

    /// #2010: an apostrophe in an unquoted attribute value opens no quote.
    #[test]
    fn xml_unquoted_apostrophe_does_not_hide_the_tag() {
        assert_canary_masked(
            &[
                ("<password hint=it's>", "</password>"),
                (
                    "<setting name=\"ApiKey\" title=it's><value>",
                    "</value></setting>",
                ),
                ("<password hint = 'a>b'>", "</password>"),
            ],
            NAMED_MARK,
        );
    }

    /// #2010: signatures in a URL fragment, in a URL percent-encoded inside
    /// another one, and right after a quote.
    #[test]
    fn url_signatures_in_fragments_and_redirects_are_masked() {
        assert_canary_masked(
            &[
                ("https://x.example/share#sig=", "&x=1"),
                ("https://x.example/share?a=1#v=2&sig=", ""),
                (
                    "https://l.example/?to=https%3A%2F%2Fa.example%2Fc%3Fsig%3D",
                    "&state=x",
                ),
                (
                    "/l?to=https%3A%2F%2Fa.example%2Fc%3Fsv%3D1%26sig%3D",
                    "%26se%3D2 ok",
                ),
                ("/l?to=a%3fX-Amz-Date%3d1%26X-Amz-Signature%3d", "%23top"),
                ("curl https://x.example/c?sv=1&sig=\"", "\" -o f"),
                ("{\"cmd\":\"curl https://x.example/c?sig=\\\"", "\\\"\"}"),
            ],
            NAMED_MARK,
        );
        // The signature's own escapes are part of it.
        assert_eq!(
            masked("/l?to=c%3Fsig%3Dab%252Fcd%2Bef%3D%26se%3D2"),
            format!("/l?to=c%3Fsig%3D{NAMED_MARK}%26se%3D2")
        );
        for plain in [
            "https://x.example/docs#signature",
            "https://x.example/docs#sig=1",
            "/l?to=c%3Fpage%3D2%26sort%3Dasc",
            "/l?to=c%3Fsignature%3Dtrue%26a%3D1",
            "/l?to=c%3Fsig%3D",
            "url = base + \"?sig=\" + sign(path, key1)",
            "url = base + \"?sig=\"+sign2(path)+\"&se=1\"",
            "$url . '&signature='.hash256($path)",
            "curl \"$URL?sig=\"$SIG_2024",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
    }

    /// #2010: the secret segment of a Zapier or Mattermost incoming hook.
    #[test]
    fn zapier_and_mattermost_hook_urls_are_masked() {
        let w = "[redacted: webhook secret]";
        assert_canary_masked(
            &[
                ("https://hooks.zapier.com/hooks/catch/123456/", "/"),
                ("https://hooks.zapier.com/hooks/standard/123456/", "?a=1"),
            ],
            w,
        );
        let id = alnum(26).to_ascii_lowercase();
        for (before, after) in [
            ("https://chat.example.com/hooks/", ""),
            ("curl http://localhost:8065/hooks/", " -d @f"),
            ("\"https://example.com/mattermost/hooks/", "\""),
        ] {
            assert_eq!(
                masked(&format!("{before}{id}{after}")),
                format!("{before}{w}{after}")
            );
        }
        for plain in [
            "https://hooks.zapier.com/hooks/catch/",
            "https://zapier.com/apps/hooks/integrations",
            "https://api.github.com/repos/o/r/hooks/12345678",
            "https://example.com/hooks/useisomorphiclayouteffects",
            "https://react.dev/reference/react/hooks/abcdefghijklmnopqrstuvwxyz",
            "https://example.com/hooks/0123456789abcdef0123456789abcdef01234567",
            ".git/hooks/pre-commit",
        ] {
            assert_eq!(redact(plain), None, "{plain:?}");
        }
    }
}
