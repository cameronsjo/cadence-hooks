## ADDED Requirements

### Requirement: Stale version-mismatch markers are pruned
`metrics rotate` SHALL remove `state/failopen-version-mismatch-<16 hex>` markers last modified more than 7 days ago. It MUST only remove regular files directly in `state/` whose name is that exact prefix followed by 16 lowercase hex digits, and MUST NOT remove a symlink, a directory or any other file.

#### Scenario: Old and current markers
- **WHEN** one version-pair marker was last written 8 days ago, another 400 days ago, and a third today
- **THEN** `metrics rotate` removes the first two and keeps the third

#### Scenario: Unrelated state files
- **WHEN** `state/` holds old files named `failopen-version-mismatch`, `failopen-version-mismatch-short`, an uppercase-hex marker name, and a marker-named directory or symlink
- **THEN** `metrics rotate` leaves every one of them, and the symlink's target, in place
