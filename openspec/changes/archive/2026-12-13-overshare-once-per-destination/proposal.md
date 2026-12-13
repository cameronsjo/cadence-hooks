## Why

CAM-2688: `warn-overshare` repeats the same reminder on every push and every `gh` write in a session. After the first one the text adds context and no information. Related: cameronsjo/cadence-hooks#1636.

Two earlier quiet periods failed because a reminder for one repository silenced a later post to another: cameronsjo/cadence-hooks#1629 was pulled before merge, and cameronsjo/cadence-hooks#1701 was reverted (cameronsjo/cadence-hooks#1753). Both keyed on the current directory or tried to resolve every command form. This change keys on the destination itself, reads it only from an allowlist of plain shapes, and reminds whenever it cannot read one exactly.

## What Changes

- `cadence warn-overshare` reminds once per session per destination. For a push, or a commit whose command text spells `push`, the destination is the repository the remote names. For `gh pr|issue comment|edit|review|reopen|merge` with a URL, or a number plus `-R`, right after the verb, it is that thread. A bare number reminds every time: gh picks its repository from `gh repo set-default` or an upstream remote, which can change between calls.
- What a thread write sends is part of what was reminded about: its arguments (title, subject, inline body) and each body file's content. The same text stays quiet; new text reminds again.
- Everything else reminds every time, as before: a create (no thread number yet), `gh api`, a release, a wrapper, a variable, a body from standard input or another command, and a `docs/field-reports/` edit.
- With no session id, no working directory, or markers that cannot be read or written, the hook reminds every time.
- State is the existing per-session marker family (`CADENCE_MARKER_DIR` or the per-user temp directory). No new location.
- MODIFY "Overshare audit triggers" and ADD "Overshare reminder once per destination", "Overshare reminder per agent" and "Overshare reminder without a readable destination".

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `external-content`: one requirement modified, three added.

## Impact

- `cadence-hooks cadence warn-overshare` (PreToolUse on Bash): exit 0 always, same message, fewer repeats. It now runs up to five short `git` reads when a command would remind for a push or a commit.
- A subagent shares its parent's session id, so the record is also keyed on `agent_id`: a reminder a subagent saw does not silence the main thread.
- No `hooks.json` change in cameronsjo/cadence.
