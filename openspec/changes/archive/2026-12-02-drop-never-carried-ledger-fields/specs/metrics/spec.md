## MODIFIED Requirements

### Requirement: AskUserQuestion stance and answers
`log-ask-user-question` SHALL append to `askuserquestion.jsonl` an `asked` row on PreToolUse with `stance` (`recommended`, `declared_no_rec`, or `silent`, classified as `warn-recommended-option` classifies it), `multiSelect`, `nQuestions`, `nOptions`, and `sessionId`, and an `answered` row on PostToolUse holding each answer verbatim with its `header` and `matchedRecommended`. A call with no questions, or no answers, MUST write nothing.

#### Scenario: Silent question asked
- **WHEN** an AskUserQuestion with two unlabeled options is about to run
- **THEN** an `asked` row with `stance` `silent` and `nOptions` 2 is appended

#### Scenario: Recommended option picked
- **WHEN** the user selects the option labeled `Use X (Recommended)`
- **THEN** the `answered` entry has `matchedRecommended` true

#### Scenario: Free-text answer mentions the marker
- **WHEN** the answer is the Other text `not the (Recommended) one`
- **THEN** the entry records that text verbatim with `matchedRecommended` false
