---
section: Fixed
---

- **`prevent-secret-leaks` allows a print nobody sees.** A plain printer such as `cat` or `grep` whose output goes only to `/dev/null`, or is piped into `wc`, puts no secret in the conversation, so `grep FOO .env >/dev/null && echo yes` and `grep FOO .env | wc -l` now pass. Output that is shown, saved to a file, or passed through `tee`, `sed` or a sender still blocks, and so does `source .env >/dev/null`. So do `rg -f .env` and `sort -c .env`, because their errors can print lines of the file.
