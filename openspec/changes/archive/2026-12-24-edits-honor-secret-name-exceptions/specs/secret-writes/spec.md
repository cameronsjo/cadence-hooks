## ADDED Requirements

### Requirement: Edits honor the published exceptions list
`prevent-secret-writes` SHALL allow the Write and Edit tools to change an existing `<stem>.env` in a git checkout when its name can be listed and `.cadence/secret-name-exceptions` on the remote-tracking default branch names its repo-relative path. A link is judged by its target. An unpushed entry MUST keep the block, and so MUST any Bash write or delete, whose new text the command may not show.

#### Scenario: Version bump in a listed file
- **WHEN** `origin/main`'s list names `deploy/pins.env` and the Edit tool changes a version in it, once or again before a push
- **THEN** the hook allows

#### Scenario: Shell write to a listed file
- **WHEN** a Bash command runs `sops -d s.yaml | tee deploy/pins.env`, `sed -i` on it or `rm deploy/pins.env`
- **THEN** the hook blocks, and the message names the Edit tool

#### Scenario: File not listed
- **WHEN** the Edit tool targets `deploy/pins.env` and the pushed list does not name it
- **THEN** the hook blocks, and the message names `.cadence/secret-name-exceptions`

### Requirement: A secret going into a listed file blocks
A Write or Edit of a listed file MUST keep the block when a line it adds or changes holds a live credential value, a URL with a login in it, or a setting named like a secret, singular or plural. A name that ends in a version or digest word is a pin, not a secret, and so is a phrase the guard exempts, as in `EXTERNAL_SECRETS`, `PUBLIC_KEY`, `CACHE_KEY_PREFIX` or `MAX_TOKENS`. An edit in several parts MUST block too, and so MUST an edit of a text the file repeats unless it replaces every copy.

#### Scenario: Password added
- **WHEN** the Edit tool adds `DB_PASSWORD=hunter2` to a listed file, or changes only the value of one already there
- **THEN** the hook blocks

#### Scenario: Plural or joined secret name
- **WHEN** the Edit tool adds `CLIENT_SECRETS=hunter2` or `clientSecretValue=hunter2` to a listed file
- **THEN** the hook blocks

#### Scenario: Pin with a secret word in it
- **WHEN** the Edit tool adds `TOKEN_SERVICE_VERSION=1.2`, `CERT_MANAGER=v1.14`, `HELM_EXTERNAL_SECRETS=0.9` or `MAX_TOKENS=4096` to a listed file
- **THEN** the hook allows
