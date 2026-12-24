## Why

Two hooks read the `cadence-review` markers on a PR, and both said "reviewed" too early. `warn-unreviewed-ready-flip` accepted any one clean marker at the head, whatever another reviewer's marker there had found and whichever account posted it. `guard-gh-merge` ignored important findings. There is no issue; the operator asked for the fix directly.

## What Changes

- `warn-unreviewed-ready-flip` counts only markers written by the account `gh` is signed in as, and nudges while any reviewer's newest marker reports critical or important findings, at this head or an earlier one.
- `guard-gh-merge` also blocks (confirm tier) on important findings. Its delta is in `forgectl-merge-gate`, the open change that adds the guard.

Not changed: neither hook knows which reviewers a PR needs. No code here decides when a PR needs a security review, so a clean `pr-reviewer` marker alone still clears a head. A non-author human approval is still its own signal.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `pr-workflow`: one requirement modified, two added.

## Impact

- `warn-unreviewed-ready-flip` makes no extra request: `viewerDidAuthor` joins its one GraphQL query.
- `guard-gh-merge` makes one GraphQL request, only when more than one marker sits at the head and they sum to important but no critical findings.
