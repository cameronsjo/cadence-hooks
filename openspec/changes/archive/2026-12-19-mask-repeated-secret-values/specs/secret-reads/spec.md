## ADDED Requirements

### Requirement: Output masking covers repeated values
Once `redact-secret-output` masks a credential-shaped value (8+ characters, not a plain word, number, duration, identifier, type, path, reference, timestamp or lowercase resource name) in stdout or stderr, it SHALL mask every other whole-word copy of the secret inside it in both streams with the same marker. It SHALL NOT match a value over 4 KiB, spanning lines, holding a control byte or backslash, or past the first 512 distinct values or 64 KiB.

#### Scenario: The same secret under two keys
- **WHEN** a Bash command prints `{"api_token": "<secret>", "config": "<secret>"}`
- **THEN** the hook masks `<secret>` at both keys

#### Scenario: The same secret on stdout and stderr
- **WHEN** a Bash command prints `password=<secret>` on stdout and `retrying with <secret>` on stderr
- **THEN** the hook masks `<secret>` in both streams

#### Scenario: A short value
- **WHEN** a Bash command prints `password=abc12` and `label: abc12`
- **THEN** the hook masks the password and leaves `label: abc12` readable

#### Scenario: An ordinary-word password
- **WHEN** a Bash command prints `DB_PASSWORD=postgres` and `psql postgres`
- **THEN** the hook masks the password and leaves `psql postgres` readable

#### Scenario: A password nested in a masked value
- **WHEN** a Bash command prints `DB_PASSWORD=postgres://app:<secret>@db/x` on stdout and `config: <secret>` on stderr
- **THEN** the hook masks `<secret>` on stderr too

#### Scenario: A value inside a longer word
- **WHEN** a Bash command prints `DB_PASSWORD=pg-2xK9q`, `psql pg-2xK9q` and `pg-2xK9qz://h/db`
- **THEN** the hook masks `pg-2xK9q` in the first two and leaves `pg-2xK9qz://h/db` readable

#### Scenario: Source code
- **WHEN** a Bash command prints a Go struct with `Token string` or `Secret []byte` and later uses `string` or `[]byte`, or an object literal ending `password: password` and later `function login(password)`
- **THEN** the hook leaves the later `string`, `[]byte` and `password` readable

#### Scenario: A path or resource name
- **WHEN** a Bash command prints `secret: web-tls-cert` and later `name: web-tls-cert`, or `secret: /run/secrets/api-token` or `secret: keys/deploy.pub` and later `cat` of the same path
- **THEN** the hook leaves the later copy readable

#### Scenario: A connection string
- **WHEN** a Bash command prints `Server=db;Password=<secret>;` and later `Login failed using <secret>`
- **THEN** the hook masks the later copy

#### Scenario: A typed declaration
- **WHEN** a Bash command prints `token: Optional[str]`, `PrivateKey [32]byte`, `password varchar(255)` or `secret: Uint8Array;` and later the same type
- **THEN** the hook leaves the later copy readable

#### Scenario: A secret after a scheme or before a comment
- **WHEN** a Bash command prints `Authorization: Bearer <secret>` or `password: <secret> # rotated` and later `<secret>`
- **THEN** the hook masks the later copy

#### Scenario: A lowercase hyphenated password
- **WHEN** a Bash command prints `password: correct-horse-battery`, or a lowercase UUID under a secret name, and later the same value
- **THEN** the hook masks the password and leaves the later copy readable, as it does a resource name

#### Scenario: A reference, optional type or timestamp
- **WHEN** a Bash command prints `secret: op://Private/github/token`, `secret: ghcr.io/acme/auth:v1.2.3`, `secret: AccessToken?` or `secret: 2026-12-22T10:00:00Z` and later the same text
- **THEN** the hook leaves the later copy readable

#### Scenario: An open call or a lowercase identifier
- **WHEN** a Bash command prints `secret: tokenizer.expect(` or `auth: oauth2Client,` and later the same text
- **THEN** the hook leaves the later copy readable

#### Scenario: A password shaped like a word and digits
- **WHEN** a Bash command prints `secret: Summer24` or `secret: password123` and later the same value
- **THEN** the hook masks the later copy

#### Scenario: Many distinct values
- **WHEN** a Bash command prints more than 512 distinct secret-named values
- **THEN** the hook masks each where it was found, and looks for other copies of only the first 512
