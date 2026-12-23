## ADDED Requirements

### Requirement: Malformed term source blocks posts
When the term source is read but does not parse as a term list, `redact-external-content` MUST block (exit 2) the same posts, commit messages and `mcp__*` calls that an unreadable one blocks, naming the path, the line of the error when the parser gives one, and the fix. The message MUST NOT carry the parser's own text, which can quote a value from the file. `redact-scan` MUST exit 1 with the same message, and `--validate-config` names the error in full.

#### Scenario: Term source that does not parse
- **WHEN** `redaction.toml` has a syntax error or a value of the wrong type and a Bash call posts any text or runs `git commit` with a message
- **THEN** the hook exits 2 and stderr names the path, the line and a `Fix:` line

#### Scenario: Command that posts nothing
- **WHEN** `redaction.toml` does not parse and a Bash call runs `ls -la`
- **THEN** the hook exits 0

#### Scenario: redact-scan on a term source that does not parse
- **WHEN** `redaction.toml` does not parse and `redact-scan` scans a clean body
- **THEN** it exits 1 and stderr carries the same message

## MODIFIED Requirements

### Requirement: Identity tier fails open on its own failure
When the term source is absent or carries zero terms, the identity tier SHALL be inert and the hook MUST allow on its account. The hook MUST NOT announce an inert state per post; `redact-scan --status` and `doctor` report it. When the tier is armed, or its term source is unusable, and a posted text could not be read (an unreadable `--body-file`, stdin), the hook SHALL say so on stderr without changing the verdict.

#### Scenario: Machine without a term source
- **WHEN** no `redaction.toml` exists and a post carries text that would match on another machine
- **THEN** the identity tier contributes nothing and the hook does not block on it

#### Scenario: Term source with no terms
- **WHEN** `redaction.toml` parses and lists no terms
- **THEN** the identity tier contributes nothing and the hook does not block on it

### Requirement: redact-scan CLI scan
`cadence-hooks cadence redact-scan` SHALL scan stdin or `--file <path>` with the same credential, identity and shaped tiers, printing shaped hits to stderr as `[<category>]:<line>:<snippet>`. Exit MUST be 0 when clean, 1 on a credential token, a shaped hit, an enforced identity hit or an unusable source, and 2 on usage errors (bad `--audience` or `--repo`, unreadable file). `--repo OWNER/REPO` sets the destination; audience resolves from `--audience`, `CADENCE_AUDIENCE`, config, then `public`.

#### Scenario: Clean body
- **WHEN** `echo "Fixes the parser" | cadence-hooks cadence redact-scan` runs
- **THEN** it exits 0 with no hit lines

#### Scenario: Shaped hit
- **WHEN** the scanned text mentions `tool_response` with no audience set
- **THEN** stderr carries `[harness-noun]:1:tool_response` and the exit status is 1

#### Scenario: Credential token
- **WHEN** the scanned text carries a GitHub token, at any `--audience`, in either identity mode, or with `CADENCE_ALLOW_SENSITIVE_TERMS=1` set
- **THEN** stderr carries the credential block and the exit status is 1

#### Scenario: Unarmed identity tier
- **WHEN** no term source exists
- **THEN** stderr carries one line saying the identity tier is not armed and the exit status is unchanged
