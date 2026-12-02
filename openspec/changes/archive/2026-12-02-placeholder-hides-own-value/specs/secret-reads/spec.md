## ADDED Requirements

### Requirement: A placeholder hides only its own value
When `redact-secret-output` reads several secret-named values on one line, a placeholder mark (`redacted`, `****`) in one value SHALL make only that value no secret. A later or earlier secret-named value on the same line, inside or outside a parenthesis, MUST still be judged on its own.

#### Scenario: A placeholder before a secret in a parenthesis
- **WHEN** a Bash command prints `INFO (user=bob auth=redacted token=<secret>)`
- **THEN** the hook masks the token and leaves `auth=redacted` as it is

#### Scenario: A placeholder after a secret
- **WHEN** a Bash command prints `x api_key=<secret> password=****`
- **THEN** the hook masks the `api_key` value and leaves `password=****` as it is

#### Scenario: Colon-separated fields
- **WHEN** a Bash command prints `Error: password: **** token: <secret>`
- **THEN** the hook masks the token
