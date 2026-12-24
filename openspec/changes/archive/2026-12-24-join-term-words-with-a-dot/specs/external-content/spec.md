## ADDED Requirements

### Requirement: A dot joins the words of an identity term
`redact-external-content` and `redact-scan` SHALL match a multi-word identity term whose words are joined by exactly one dot with nothing else beside it, as they match one joined by a space, `-` or `_`. A dot with a space, a newline or another dot beside it MUST NOT join two words, and neither MUST words with nothing between them. On an edit, a dotted spelling in the replaced text SHALL cover only a dotted one in the new text, while any other spelling covers either.

#### Scenario: Term as a hostname or package name
- **WHEN** the term source lists `acme widget` and a posted text carries `com.acme.widget`
- **THEN** the hook exits 2 and stderr names the term's id and `acme.widget`

#### Scenario: Sentence break or camelCase
- **WHEN** the term source lists `acme widget` and a posted text carries `Acme. Widget` or `AcmeWidget`
- **THEN** the hook allows it

#### Scenario: Edit that respells a dotted term
- **WHEN** the term source lists `acme widget` and an Edit to a repo file replaces `acme.widget` with `acme widget`
- **THEN** the hook exits 2, while an Edit that keeps `acme.widget` is allowed
