## Why

Linear CAM-2494. Two plans-folder checks read the wrong thing.

- `rules validate-frontmatter` folded `..` out of a path before resolving it, so `<repo>/link/../plans/x.md` with `link` a symlink was judged by the folder that holds `link`, not the folder the write lands in. A plan could skip validation, or a non-plan be judged as one.
- The `session start` pointer asked git about one plan per configured folder. When a force-added, tracked plan sorted first in an ignored folder, the folder read as tracked and the ignored plan beside it got the commit advice.

Related: cameronsjo/cadence-hooks#1842, which added both checks.

## What Changes

- `rules validate-frontmatter` resolves the written path's real parent folder first and then compares it with `CADENCE_PLANS_DIR`.
- `session start` puts every matching plan in a configured folder into its one `git check-ignore` call, and its tick advice follows each plan: a folder whose listed plans are all ignored is named as before, and an ignored plan beside a tracked one is named by path.
- MODIFY "Session-start tick advice follows git". The `content-checks` requirement already says "a direct child `.md` of `CADENCE_PLANS_DIR`"; the first fix makes the hook do what it says, so that spec is unchanged.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `plan-lifecycle`: one requirement modified.

## Impact

- `cadence-hooks rules validate-frontmatter`: same verdicts, on the folder the filesystem names.
- `cadence-hooks session start`: no extra git process; the one `check-ignore` call reads more paths (at most the scan's file cap).
- No `hooks.json` change in cameronsjo/cadence.
