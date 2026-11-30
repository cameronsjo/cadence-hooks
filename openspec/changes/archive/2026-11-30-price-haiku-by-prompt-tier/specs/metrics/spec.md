## ADDED Requirements

### Requirement: A request over a prompt-size bound bills at its tier
For a model whose price table row carries `overPrompt`, the token scan SHALL put each assistant message whose prompt (input plus cache-write plus cache-read tokens) is over `overPrompt.tokens` in a `byModel` bucket named `<model>@over-<tokens>`, priced at the `overPrompt` rates. A message at or under the bound MUST stay in the `<model>` bucket, and the row's `model` MUST carry no tier suffix.

#### Scenario: Haiku 5.5 long prompt
- **WHEN** a transcript holds a `claude-haiku-5-5` message with a 100,001-token prompt
- **THEN** the row's `byModel` holds a `claude-haiku-5-5@over-100000` bucket for it, priced at the over-100,000 rates

#### Scenario: Price table without that tier
- **WHEN** an override price table has no `overPrompt` for the model, or a different bound
- **THEN** the tier bucket is listed in `unpricedModels`, never billed at the lower tier
