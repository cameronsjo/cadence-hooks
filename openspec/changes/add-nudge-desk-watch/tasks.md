## 1. Check

- [x] 1.1 `desk_watch`: parse `forgectl desk add|ask|watch` per segment, read main-thread Bash commands from the transcript tail, compute pending names, nudge once per name with per-session state.
- [x] 1.2 Unit tests: add with no watch nudges once; ask nudges; add then watch is silent (separate calls and one call); watch for another name nudges; watch before the add does not cover it; no forgectl is silent; unreadable state does not block; nameless watch covers; sidechain rows skipped; unsafe names not rendered.

## 2. Registration

- [x] 2.1 clap variant, `HOOKS` entry, `docs/hooks.md` row, README counts.
- [x] 2.2 `PENDING_WIRING_HOOKS` entry.

## 3. Later

- [ ] 3.1 Wire `session nudge-desk-watch` on UserPromptSubmit in the cadence plugin `hooks.json`; refresh the fixture; drop the pending entry.
