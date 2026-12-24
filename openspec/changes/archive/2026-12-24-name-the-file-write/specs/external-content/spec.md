## ADDED Requirements

### Requirement: File write block names the file write
When the identity tier blocks a Write or Edit, `redact-external-content` SHALL say the terms are in a file write, that the call posts nothing, and that the text can leave the machine later without another scan. It MUST NOT call the text outgoing content.

#### Scenario: Edit of a tracked settings file
- **WHEN** an Edit of a `settings.json` inside a repo introduces an identity term
- **THEN** the hook exits 2 and stderr says the term is in a file write and that the call posts nothing
