## MODIFIED Requirements

### Requirement: Feedback footer
Every hard block's stderr message SHALL end with `If this fired in error: /cadence:file-issue feedback` unless `CADENCE_NO_FEEDBACK_FOOTER` is set to any non-empty value or the repo's `cadence.json` sets `feedbackFooter` to `false`. The environment variable MUST win without reading the config. Nudges and allows MUST NOT carry the footer.

#### Scenario: Env suppression
- **WHEN** `CADENCE_NO_FEEDBACK_FOOTER=1` is set and a guard blocks
- **THEN** the block message has no feedback footer
