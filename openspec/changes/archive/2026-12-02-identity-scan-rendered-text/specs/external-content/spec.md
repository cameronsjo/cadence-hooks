## MODIFIED Requirements

### Requirement: Identity tier blocks work-identifiable terms
`redact-external-content` SHALL load work-identifiable terms from `<account home>/.config/cadence/redaction.toml` only (the account database home, never `HOME` or `USERPROFILE`) and block (exit 2) a post carrying one, with stderr headed `redact-external-content: BLOCKED` and each term named verbatim as `[<id>] <snippet>`. No repo file MUST be able to add, remove or soften a term; only an `allow` entry in the term source (by `path`, `pattern` or `destinations`) MAY excuse a match.

#### Scenario: Term in an issue body
- **WHEN** the term source lists a term and `gh issue create --body` contains it
- **THEN** the hook exits 2 and stderr names the term's id and the matched text

#### Scenario: Repo allowlist cannot excuse it
- **WHEN** `.claude/cadence.json` `redaction.allowlist` names the same term
- **THEN** the hook still exits 2

#### Scenario: HOME set by a repo env block
- **WHEN** the hook's environment sets `HOME` to a directory with no term source and the account home has one
- **THEN** the term source in the account home is loaded and a post carrying one of its terms exits 2

#### Scenario: Term written right after a colour code or a JSON escape
- **WHEN** the term source lists a term and a posted text carries it right after `ESC[31m` or a literal `\n`
- **THEN** the hook exits 2 and stderr names the term's id

#### Scenario: Multi-word term split by a newline
- **WHEN** the term source lists a two-word term and a posted text carries the two words separated by a newline or several spaces
- **THEN** the hook exits 2

#### Scenario: Allow pattern is written against the text as posted
- **WHEN** a term-source allow `pattern` matches the posted text as written but not its rendered form (`temp.acme` over `C:\temp\acme`, where `\t` renders as a tab)
- **THEN** the match stays excused and the hook allows it
