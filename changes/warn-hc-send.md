---
section: Added
---

- **`guardrails warn-hc-send` nudges on herdr's `hc send`, which presses Enter after it pastes.** An empty text runs whatever is typed at that prompt, and a slash command arrives as chat and never runs, so those two nudge every time. Any other text nudges once a session: it is submitted at once, so it cannot leave a step for a person to start. The nudge names `hc read` and `hc keys`, and never blocks. The hook runs once the plugin wires it.
