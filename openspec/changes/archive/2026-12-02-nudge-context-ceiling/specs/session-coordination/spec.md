## ADDED Requirements

### Requirement: Context and grind nudge
`session nudge-context` SHALL, on UserPromptSubmit, read the transcript tail and nudge once per session when the last main-thread assistant turn's context reached `CADENCE_CONTEXT_NUDGE_TOKENS` (default 450000), and once per session when the previous prompt ran `CADENCE_GRIND_NUDGE_TURNS` (default 30) distinct assistant turns. It MUST NOT block. With `CADENCE_NO_CONTEXT_NUDGE` non-empty it MUST read and write no file.

#### Scenario: Context crosses the threshold
- **WHEN** the last main-thread turn carried 470000 tokens of context and the session has not had this nudge
- **THEN** the hook nudges with `Context is at 470k tokens.` and a checkpoint suggestion, and says it no more that session

#### Scenario: Turned off
- **WHEN** `CADENCE_NO_CONTEXT_NUDGE` is `1`
- **THEN** the hook allows silently and reads no transcript
