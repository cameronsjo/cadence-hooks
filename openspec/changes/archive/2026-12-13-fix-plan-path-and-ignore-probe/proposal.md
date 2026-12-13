## Why

Linear CAM-2494 named two plans-folder bugs. One was real:

- The `session start` pointer asked git about one plan per configured folder. When a force-added, tracked plan sorted first in an ignored folder, the folder read as tracked and the ignored plan beside it got the commit advice.

The other, `rules validate-frontmatter` folding `link/..` lexically before resolving a symlinked `link`, is what the tools do: a real Claude Code Write to `Meta/away/../plans/p.md`, with `away` a symlink elsewhere, landed in `Meta/plans/`, and Read folds the same way. The lexical fold stays, now documented and pinned by a test.

Related: cameronsjo/cadence-hooks#1842, which added both checks.

## What Changes

- `session start` puts every matching plan in a configured folder into its one `git check-ignore` call, and its tick advice follows each plan: a folder whose listed plans are all ignored is named as before, and an ignored plan beside a tracked one is named by path.
- MODIFY "Session-start tick advice follows git".

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `plan-lifecycle`: one requirement modified.

## Impact

- `cadence-hooks rules validate-frontmatter`: unchanged; a test pins the lexical `..` fold.
- `cadence-hooks session start`: no extra git process; the one `check-ignore` call reads more paths (at most the scan's file cap).
- No `hooks.json` change in cameronsjo/cadence.
