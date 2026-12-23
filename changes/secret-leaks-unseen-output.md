---
section: Fixed
---

- **`prevent-secret-leaks` allows a print nobody sees.** A plain printer such as `cat` or `grep` whose output goes only to `/dev/null`, or is piped into `wc`, puts no secret in the conversation, so `grep FOO .env >/dev/null && echo yes` and `grep FOO .env | wc -l` now pass. Output that is shown, saved to a file, or passed through `tee`, `sed` or a sender still blocks, and so do `source .env >/dev/null` and a search that takes its patterns from the file (`rg -f .env`), because its error can print the file.
