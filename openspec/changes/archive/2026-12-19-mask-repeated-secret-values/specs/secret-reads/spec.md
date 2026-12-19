## ADDED Requirements

### Requirement: Output masking covers repeated values
Once `redact-secret-output` masks a value anywhere in stdout or stderr, it SHALL mask every other occurrence of that value in both streams with the same marker, whatever name or text surrounds the occurrence. A value is matched trimmed and out of one pair of matching quotes. A value shorter than 6 bytes, spanning a line break, holding a control byte or a backslash, or that is a placeholder, a boolean or null, or a variable reference, SHALL NOT be matched elsewhere.

#### Scenario: The same secret under two keys
- **WHEN** a Bash command prints `{"api_token": "<secret>", "config": "<secret>"}`
- **THEN** the hook masks `<secret>` at both keys

#### Scenario: The same secret on stdout and stderr
- **WHEN** a Bash command prints `password=<secret>` on stdout and `retrying with <secret>` on stderr
- **THEN** the hook masks `<secret>` in both streams

#### Scenario: A short value
- **WHEN** a Bash command prints `password=abc12` and `label: abc12`
- **THEN** the hook masks the password and leaves `label: abc12` readable
