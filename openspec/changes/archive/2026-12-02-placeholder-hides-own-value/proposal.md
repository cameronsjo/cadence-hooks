## Why

`redact-secret-output` treats a value that holds a placeholder mark (`redacted`, `****`) as no secret. On an inline line it then skipped the rest of the line, or the rest of a parenthesis run, so one placeholder hid every later secret-named value: `INFO (user=bob auth=redacted token=<secret>)` kept the token (cameronsjo/cadence-hooks#1552).

## What Changes

- A placeholder mark makes only its own value no secret. When the mark lies past the start of the next `name=` or `name:` field, the value before that field is judged on its own and the next field is read.
- Strong, counter and tally values that run to the end of the line no longer search the line again for a stop character that cannot end them, so the hook stays linear on long single-line output.
- A field read only because a placeholder no longer skips its parenthesis run is judged up to the next field, and the field after the run is still read. A placeholder that is not a mark (`(sensitive value)`, `<…>`) or a quoted value there therefore does not hide a later secret.
- The `:` arm finds each line's trimmed end once, so reading every field after a placeholder stays linear when blanks follow it.
- A placeholder inside the same value as the secret, after it, still hides that value; that class is tracked apart from this change.

## Impact

- `crates/cadence/src/redact_secret_output.rs` (`inline_spans` only; `line_spans` is unchanged).
- Meant as more masking only. A differential fuzz against `origin/main` (seven seeds, about 45,000 planted secrets) found no value masked before that is now left unmasked, and no panic; Gate 2 round 1 found three such cases at an earlier head, now fixed and pinned by tests.
