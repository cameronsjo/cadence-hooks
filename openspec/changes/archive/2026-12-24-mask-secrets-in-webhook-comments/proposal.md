## Why

`redact-secret-output` leaves a plain webhook setting readable with its `#` comment, so `WEBHOOK=enabled # password hunter2` prints a password too plain to look like a credential. The spec also leaves out that `=` or `:` in the comment masks, and one line shape makes the filter's time grow with the square of the line length (cameronsjo/cadence-hooks#2009).

## What Changes

- A comment that holds a strong secret name (`password`, `token`, `secret`) masks the setting and the comment.
- The spec states the whole comment rule.
- A long line of tab-separated, labelled webhook fields is read in linear time. No verdict changes there.

## Capabilities

### Modified Capabilities
- `secret-reads`: which `#` comment may follow a readable webhook setting.

## Impact

`crates/cadence/src/redact_secret_output.rs`. The filter masks more, not less. A comment such as `WEBHOOK=enabled # token rotation is manual` now masks too. A bare `pass` does not count, because it is an ordinary verb.
