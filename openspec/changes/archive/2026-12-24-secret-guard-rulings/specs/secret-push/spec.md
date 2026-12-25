## ADDED Requirements

### Requirement: An unreadable diff header warns
When a `diff --git` header in the outbound patches cannot be read, `prevent-secret-push` SHALL let the push go ahead with the unscanned-push warning, naming the commit and saying that the file's name was not checked. The content added under that header SHALL still be scanned, and a secret found there, or anywhere else in the push, MUST block. When the push also carries a listed file the operator has to confirm, the question SHALL name the commit and the unchecked name too.

#### Scenario: Header alone
- **WHEN** an outbound commit's patch carries a `diff --git` header the guard cannot read, over ordinary content
- **THEN** the hook warns and exits 0

#### Scenario: Secret under the header
- **WHEN** the content added under that header holds a credential token
- **THEN** the hook blocks

#### Scenario: A file to confirm beside the header
- **WHEN** a push has such a header over ordinary content and also a listed file that asks
- **THEN** the question names the file and the commit with the unreadable header
