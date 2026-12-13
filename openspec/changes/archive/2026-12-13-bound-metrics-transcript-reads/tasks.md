## 1. Core

- [x] 1.1 `open_transcript`: regular-file check before a non-blocking open, re-checked on the handle.
- [x] 1.2 `CappedLines`: whole lines up to a cap, `truncated()` when it stopped there; `read_transcript_capped`.
- [x] 1.3 `polish_run_in_transcripts`: stream the parent and each child with the cap; report partial.
- [x] 1.4 Tests: directory, FIFO and symlink-to-FIFO refused; over-cap cut at a line and flagged; normal file whole.

## 2. Metrics loggers

- [x] 2.1 `scan_tokens_file_capped` and `scan_transcript_file` report partial; `log-commit` marks the row.
- [x] 2.2 `log-session` scans through `scan_session_transcript` with the cap and marks the row.
- [x] 2.3 `log-subagent` prices an over-cap agent transcript in part and marks the row.
- [x] 2.4 `log-polish-nudge` uses the streamed scan and marks the row.
- [x] 2.5 Tests for each: FIFO or directory, over-limit, normal file; each seen failing once against a broken build.

## 3. Docs

- [x] 3.1 CHANGELOG bullet under `[Unreleased]`.
