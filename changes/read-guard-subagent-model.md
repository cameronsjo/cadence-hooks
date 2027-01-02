---
section: Fixed
---

- **`guard-read-model` judges a subagent by its own model.** It looked only at the transcript, which inside a subagent belongs to the main session, so it could block the wrong model or miss the right one. It now reads the model from the hook payload first, which Claude Code sends since 2.1.345. On Antigravity, where it could find no model before, it now judges by `modelName`. The guard is still off unless `CADENCE_READ_MODEL_GUARD_MODELS` is set (#2055).
