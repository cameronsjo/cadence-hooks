---
section: Changed
---

- **Metrics rows from hand-piped payloads stay out of the live ledgers.** A row whose `sessionId` is present but not a UUID now goes to `<ledger>.testrows.jsonl`, and `metrics cat <ledger> --include-test-rows` prints it. Rows with no session id stay where they were. A harness whose session ids are not UUIDs has its rows in the side file too (#1751).
