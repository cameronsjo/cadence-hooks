## 1. Check

- [x] 1.1 `desk_watch`: parse `forgectl desk add FILE|ask|watch` per segment (value-taking flags consumed), join each main-thread Bash call to its output, track scripts by printed `NN-` name (stem fallback) and asks by printed `ask-` id, nudge once per item with per-session state.
- [x] 1.2 Unit tests from forgectl's real shapes: add with no watch nudges once; add then watch of the printed name (with `--deadline`) is silent; same-call add and watch silent; watch for another name nudges; stem fallback; watch before add; ask nudges by id; ask then `--responses <id>` or `--notify self` silent; `--responses` does not cover a script; no forgectl silent; unreadable state does not block; failed add untracked; an unreadable watch operand (`"$name"`, alone or after `name=$(forgectl desk add …)`) covers; a bare `desk watch` covers nothing. Fixtures are forgectl 03441d9 output verbatim.

## 2. Registration

- [x] 2.1 clap variant, `HOOKS` entry, `docs/hooks.md` row, README counts.
- [x] 2.2 `PENDING_WIRING_HOOKS` entry.

## 3. Later

- [ ] 3.1 Wire `session nudge-desk-watch` on UserPromptSubmit in the cadence plugin `hooks.json`; refresh the fixture; drop the pending entry.
