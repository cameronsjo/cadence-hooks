## Why

CAM-2420: each fail-open `version_mismatch` writes one `state/failopen-version-mismatch-<16 hex>` marker per (binary version, namespace, subcommand) pair, and nothing ever deletes one, so they pile up with every upgrade. Separately, `doctor`'s skew warning calls its count "failopen(s)", but the writer has kept one row per pair per UTC day since the rate limit landed, so the number is rows, not calls.

## What Changes

- `metrics rotate` (and the daily SessionStart run, which calls the same routine) removes `state/failopen-version-mismatch-<16 hex>` markers whose mtime is more than 7 days old. A marker only limits rows on the UTC day it names, so an older one limits nothing. Only regular files directly in `state/` whose name is the exact prefix plus 16 lowercase hex digits; never a symlink or a directory. The CLI summary line names how many it pruned.
- The marker name is a digest of the pair, so the binary version cannot be read back from it. Age is the only test, and a marker for a pair still firing is rewritten each day it fires.
- `doctor`'s `version_mismatch` diagnosis reads `N version_mismatch failopen row(s) … (one row per pair per UTC day, not per call)`.
- ADD "Stale version-mismatch markers are pruned" to `metrics`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `metrics`: one requirement added.

## Impact

- `cadence-hooks metrics rotate`: one more step after the session-state sweep; its summary line gains `pruned N stale version-mismatch markers`. A removal error fails the run like a sweep error.
- `cadence-hooks doctor`: wording of one diagnosis. The snippet, and so the daily blocker gate, is unchanged.
- No `hooks.json` change in cameronsjo/cadence.
