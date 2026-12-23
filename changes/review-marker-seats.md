---
section: Fixed
---

- **`warn-unreviewed-ready-flip` counts only a code or security review.** A clean `cadence-review` marker from any reviewer used to silence the warning, even a specialist who never looks for bugs. Now the marker must name a `pr-reviewer` or `security-reviewer` seat, alone or `+`-joined, which is the rule the review loop's poller already uses. A marker naming only `code-reviewer`, the older name, no longer counts (#1961).
