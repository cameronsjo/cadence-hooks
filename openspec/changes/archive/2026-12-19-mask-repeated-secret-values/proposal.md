## Why

cameronsjo/cadence-hooks#1666, gap 2: when a Bash output carries the same secret under two keys, `redact-secret-output` masks only the occurrence whose key is secret-shaped (`{"api_token": "V", "config": "V"}` leaves the `config` copy in the clear). `guard-secret-dump` keeps an ask on structured output it expects the redactor to mask, so an operator approving that ask sees the copy the redactor missed.

Gap 1 of the same issue (a value under an ordinary key name with no secret-named twin) needs a decision between masking by value shape and treating a Secret's whole `data` map as secret, and is out of scope here.

## What Changes

- After the detectors run on stdout and stderr, every distinct masked value (trimmed, out of one pair of matching quotes, single-line, no control byte or backslash, 6 to 4096 bytes, and not a placeholder, boolean or variable reference; at most 512 distinct values and 64 KiB of them, in output order) is looked up across both streams, and every other whole-word occurrence is masked with the same marker.
- ADD "Output masking covers repeated values" to `secret-reads`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-reads`: one requirement added.

## Impact

- `cadence-hooks cadence redact-secret-output`: more of an output can be masked, never less. A masked value shorter than 6 bytes is not echo-masked, so short values keep the old behavior.
- No `hooks.json` change in cameronsjo/cadence.
