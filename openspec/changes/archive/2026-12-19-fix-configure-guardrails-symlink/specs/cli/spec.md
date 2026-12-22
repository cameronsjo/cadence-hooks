## ADDED Requirements

### Requirement: Allowlist write keeps the settings file
`configure guardrails` SHALL replace the settings file atomically and MUST keep an existing file's permissions. When the settings path is a symlink it SHALL write the file the link resolves to and MUST leave the link in place. It MUST refuse to write through a link that does not resolve.

#### Scenario: Settings file symlinked into dotfiles
- **WHEN** `settings.json` is a link to a `0600` file in a dotfiles repo and `configure guardrails --yes --owners me` runs
- **THEN** the link is still a link, the dotfiles file holds the new allowlist, and its mode is still `0600`

#### Scenario: Dangling link
- **WHEN** `settings.json` is a link to a missing file
- **THEN** it reports the link and writes nothing
