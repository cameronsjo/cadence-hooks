## Why

The identity tier matches a term with word boundaries on the raw text. A term written right after a terminal colour code (`ESC[31m`) or a literal JSON escape (`\n`, `\t`) has a word character in front of it in the raw text (`m`, `n`), so it is missed, though the rendered text shows the term as its own word. Every identity path shares that scan, so all four miss it: Bash posts, Write/Edit, MCP, and `redact-scan` (cameronsjo/cadence-hooks#1637).

## What Changes

- `scan_identity` scans the text as written and then its rendered view: CSI colour codes removed, `\n \r \t \" \\ \/` decoded. A view hit reports the original offset; a hit both passes find counts once.
- The view lives in a new `text_view` module so the credential tier can reuse it later. The view is built only when a text holds ESC or a backslash.
- A multi-word term matches across any run of whitespace, hyphens and underscores (`acme  widget`, `acme\nwidget`, `acme - widget`), not one space, hyphen or underscore. Word boundaries at each end are unchanged, so `acmecorp` still does not match `acme`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `external-content`: "Identity tier blocks work-identifiable terms" gains scenarios for a term after a colour code or a JSON escape, and a multi-word term split by a newline.

## Impact

- `crates/cadence/src/text_view.rs` (new), `crates/cadence/src/lib.rs`, `crates/cadence/src/redact_external_content/identity.rs`.
- The block gets wider, not looser. A Write/Edit whose new text holds `"\nTERM"` now blocks too.
- The credential tier keeps its current behavior; it is a separate change.
