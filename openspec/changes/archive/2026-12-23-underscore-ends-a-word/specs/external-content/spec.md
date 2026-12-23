## ADDED Requirements

### Requirement: An underscore ends a word beside an identity term
`redact-external-content` and `redact-scan` SHALL match an identity term that has an underscore directly before or after it as they match one beside a space. A letter or digit there MUST still prevent the match. A term whose own first or last character is an underscore MUST NOT match when another word character is beside that underscore.

#### Scenario: Term inside an identifier
- **WHEN** the term source lists `acme` and a posted text carries `ACME_TOKEN` or `my_acme`
- **THEN** the hook exits 2 and stderr names the term's id and the term without the underscore

#### Scenario: Term that is part of a longer word
- **WHEN** the term source lists `acme` and a posted text carries `acmecorp_token`
- **THEN** the hook allows it

### Requirement: An underscore does not hide a credential token
`redact-external-content` and `redact-scan` SHALL match a credential token that has an underscore directly before it. A body there that reads as the rest of an identifier or as a placeholder (no digit in an AWS key id; no unbroken random-looking run in a GitHub, Stripe or `sk-` token) MUST NOT match.

#### Scenario: Token after an underscore
- **WHEN** a posted text carries `X_` directly followed by a credential token
- **THEN** the hook exits 2

#### Scenario: Identifier that holds a token prefix
- **WHEN** a posted text carries `test_github_pat_rejects_expired_tokens` or `REGION_ASIAPACIFICSOUTHEAST1`
- **THEN** the hook allows it
