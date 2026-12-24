## ADDED Requirements

### Requirement: An unreadable diff header warns
When a `diff --git` header in the outbound patches cannot be read, `prevent-secret-push` SHALL let the push go ahead with the unscanned-push warning, naming the commit and saying that the file's name was not checked. The content added under that header SHALL still be scanned, and a secret found there, or anywhere else in the push, MUST block.

#### Scenario: Header alone
- **WHEN** an outbound commit's patch carries a `diff --git` header the guard cannot read, over ordinary content
- **THEN** the hook warns and exits 0

#### Scenario: Secret under the header
- **WHEN** the content added under that header holds a credential token
- **THEN** the hook blocks
