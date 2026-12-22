## Why

cameronsjo/cadence-hooks#1666, gap 2: when a Bash output carries the same secret under two keys, `redact-secret-output` masks only the occurrence whose key is secret-shaped (`{"api_token": "V", "config": "V"}` leaves the `config` copy in the clear). `guard-secret-dump` keeps an ask on structured output it expects the redactor to mask, so an operator approving that ask sees the copy the redactor missed.

Gap 1 of the same issue (a value under an ordinary key name with no secret-named twin) needs a decision between masking by value shape and treating a Secret's whole `data` map as secret, and is out of scope here.

## What Changes

- After the detectors run on stdout and stderr, every distinct masked value that itself looks like a credential (`secret_like`: one word of 8+ characters, not a plain word, number, duration or identifier; not a type or call shape, path or lowercase resource name; an auth scheme, trailing comment, `;` or `,` dropped; trimmed, out of one pair of matching quotes, single-line, at most 4096 bytes; at most 512 distinct values and 64 KiB of them, in output order) is looked up across both streams, and every other whole-word occurrence is masked with the same marker. An ordinary-word password is masked only where its name gives it away (maintainer decision on #1908).
- ADD "Output masking covers repeated values" to `secret-reads`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-reads`: one requirement added.

## Impact

- `cadence-hooks cadence redact-secret-output`: more of an output can be masked, never less. A masked value that does not look like a credential (short, a plain word, a number or an identifier) is not echo-masked, so it keeps the old behavior.
- No `hooks.json` change in cameronsjo/cadence.
