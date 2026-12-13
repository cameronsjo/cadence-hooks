## Why

Linear CAM-2973. The metrics loggers open a transcript path taken from the hook payload and read it with no bound and, in some places, no check that it is a regular file:

- `log-session` streamed the whole transcript with `File::open` after a path-level `is_file()`, so a path swapped for a FIFO between the check and the open blocked the hook, and a runaway file was read to the end.
- `log-commit` opened with a blocking `File::open` in `scan_tokens_file` and scanned from byte 0 to the end when it had no verified offset.
- `log-polish-nudge` read the parent transcript and every `subagents/agent-*.jsonl` child with `read_to_string`; the children were never checked to be regular files, so a FIFO child blocked the hook forever and a large child was read whole into memory.
- `log-subagent` already read through `core::paths::read_capped` (regular file, 256 MiB), but an agent transcript over the cap logged `null` cost instead of what it could read.

## What Changes

- One transcript opener, `core::transcript::open_transcript`: the path must resolve to a regular file (a symlink to a regular file is fine; a FIFO, a device, a directory or a symlink to one is refused), checked before a non-blocking open and again on the opened handle.
- One bounded line reader, `core::transcript::CappedLines`: it yields whole lines up to a byte cap and reports when it stopped at the cap. The cap for `log-session`, `log-commit` and `log-polish-nudge` is `TRANSCRIPT_SCAN_MAX_BYTES`, 512 MiB, the bound `metrics price` already uses. `log-subagent` keeps its 256 MiB in-memory cap.
- A transcript over the cap degrades to a partial result: the row is written from the whole lines read before the cap and carries `"transcriptPartial": true`. Rows from transcripts read whole are unchanged (no new key).
- `log-polish-nudge` streams each file line by line and stops at the first polish run.
- Hooks still fail quietly: a refused path is the same silent no-op (or `null` cost, or `polished: false`) as a missing one.

## Capabilities

### Modified Capabilities

- `metrics`: transcript reads are bounded and refuse non-regular files; an over-cap agent transcript is priced in part instead of `null`.

## Impact

- `crates/core/src/transcript.rs`: `open_transcript`, `CappedLines`, `read_transcript_capped`, `TRANSCRIPT_SCAN_MAX_BYTES`, `PolishScan`, `polish_run_in_transcripts`.
- `crates/metrics/src/scan_tokens.rs`, `transcript.rs`, `log_commit.rs`, `log_session.rs`, `log_subagent.rs`, `log_polish_nudge.rs`, `common.rs` (`mark_partial`).
- Ledger consumers see an optional `transcriptPartial` key on `commits`, `sessions`, `subagents` and `polish_nudges` rows; `schemaVersion` is unchanged because the key is additive.
