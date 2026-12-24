## ADDED Requirements

### Requirement: An underscore does not hide a token from the push scan
`prevent-secret-push` SHALL find a credential token written directly after an underscore. A body there that reads as the rest of an identifier or as a placeholder MUST NOT count.

#### Scenario: Token after an underscore in a pushed file
- **WHEN** an outbound commit adds a line with `X_` directly followed by a GitHub token
- **THEN** the push blocks
