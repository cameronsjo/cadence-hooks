## Why

A post whose body file is over 1 MiB went out with none of it scanned (cameronsjo/cadence-hooks#1876). The other routes that issue names (`< F`, `cat F |`, `$(cat F)`) are already read.

## What Changes

- `redact-external-content` scans the first 1 MiB of such a file for credentials and identity terms, and blocks on a match there.
- Size alone never blocks (ADR-0046 rule 3). Stderr names the file and says only its start was read.

## Capabilities

### Modified Capabilities
- `external-content`: files a post reads.

## Impact

`crates/cadence/src/redact_external_content.rs`, `crates/core/src/gh_bodies.rs` and `crates/core/src/paths.rs`. A term past the first 1 MiB still posts.
