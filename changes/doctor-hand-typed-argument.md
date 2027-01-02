---
section: Fixed
---

- **`doctor` no longer blames a plugin for an argument someone typed by hand.** One run of a hook with a wrong argument, such as `cadence-hooks cadence platform-drift --typo`, read as a broken plugin that needed an upgrade, even in the session-start check. It is now a note, unless a `hooks.json` or `settings.json` makes that same direct call, and the message says the argument was refused instead of "does not recognize" (#2063).
