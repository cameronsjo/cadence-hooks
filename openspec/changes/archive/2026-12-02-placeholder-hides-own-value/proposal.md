## Why

`redact-secret-output` treats a value that holds a placeholder mark (`redacted`, `****`) as no secret. On an inline line it then skipped the rest of the line, or the rest of a parenthesis run, so one placeholder hid every later secret-named value: `INFO (user=bob auth=redacted token=<secret>)` kept the token (cameronsjo/cadence-hooks#1552).

## What Changes

- A placeholder mark makes only its own value no secret. When the mark lies past the start of the next `name=` or `name:` field, the value before that field is judged on its own and the next field is read.
- Strong, counter and tally values that run to the end of the line no longer search the line again for a stop character that cannot end them, so the hook stays linear on long single-line output.
- A placeholder inside the same value as the secret, after it, still hides that value; that class is tracked apart from this change.

## Impact

- `crates/cadence/src/redact_secret_output.rs` (`inline_spans` only; `line_spans` is unchanged).
- More masking only: no value masked before is left unmasked.
