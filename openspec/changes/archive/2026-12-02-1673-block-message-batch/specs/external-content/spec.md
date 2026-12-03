## ADDED Requirements

### Requirement: Identity block names the rest of the batch
When the identity tier blocks, its message SHALL say that this call did not run and that other tool calls sent in the same message were not stopped by the block and may already have run. A message that does not block (warn mode, or the `CADENCE_ALLOW_SENSITIVE_TERMS` bypass) MUST NOT carry that line.

#### Scenario: Enforce mode block
- **WHEN** the identity tier is in enforce mode and a post or a Write/Edit carries a listed term
- **THEN** the hook exits 2 and stderr says other tool calls sent in the same message were not stopped

#### Scenario: Warn mode
- **WHEN** the identity tier is in warn mode and a post carries a listed term
- **THEN** the hook does not block and stderr carries no line about other tool calls in the same message
