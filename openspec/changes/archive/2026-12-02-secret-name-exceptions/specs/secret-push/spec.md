## ADDED Requirements

### Requirement: A committed list spares reviewed secret-named paths
A repository MAY list exact repo-relative paths, one per line, in `.cadence/secret-name-exceptions`. The guard SHALL read the list from the tree of the commit that carries the file, so an entry MUST be committed with the file or before it. An absolute entry, or one holding a `..`, `.` or empty component, a backslash or a glob character, MUST be dropped. A listed path SHALL skip only the secret-name check, and its added lines MUST still be scanned.

#### Scenario: Listed pins file
- **WHEN** a published list names `k8s/deploy-pins.env` and a commit edits it, holding only versions
- **THEN** the push is allowed

#### Scenario: Entry added after the file
- **WHEN** the file's commit carries no entry and a later commit adds one
- **THEN** the push blocks on the earlier commit

### Requirement: Only a benign env-stem name can be listed
Only a `<stem>.env` name whose stem names no secret SHALL be listable. Canonical dotenv files, stems containing a secret word, key material and credential stores MUST block even when listed. In a content-exempt repository the list MUST be ignored, so no path skips both checks.

#### Scenario: Key material cannot be listed
- **WHEN** `certs/client.p12` is listed
- **THEN** the push blocks as a `secret-named file`

### Requirement: A listed environment-named file asks
A listed name whose stem is only an environment (`production`, `prod`, `staging`, `stage`, `development`, `dev`, `local`, `test`, `qa`, `uat`), or whose entry is in no boundary commit's list, SHALL ask the operator instead of allowing, naming each path. A blocking finding in the same push MUST still block, and asks MUST NOT count toward the five-hit cap.

#### Scenario: Listed environment file asks
- **WHEN** a listed `deploy/production.env` carries no credential token
- **THEN** the guard asks the operator, naming the path

#### Scenario: Entry new to every remote
- **WHEN** a push adds `k8s/deploy-pins.env` and its list entry together, and no remote has the entry
- **THEN** the guard asks the operator, naming the path

#### Scenario: Listed environment file with a token
- **WHEN** a listed `deploy/production.env` carries an AWS access key
- **THEN** the push blocks
