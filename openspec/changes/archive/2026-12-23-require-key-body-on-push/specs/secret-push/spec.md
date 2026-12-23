## MODIFIED Requirements

### Requirement: Credential tokens in outbound content block
The guard SHALL scan every outbound commit's added lines, including the root commit and what a merge introduces, so a secret added then removed inside the range is still caught. Content MUST be matched by token grammar (known prefix, charset, length), never a list of values. The message SHALL list findings as short sha, path, and kind, at most five then `...and more`, MUST NOT contain the value, and SHALL say to rotate the secret and rewrite the commit.

#### Scenario: AWS key in a committed file
- **WHEN** an outbound commit adds `key=AKIA…` to `src/cfg.txt`
- **THEN** the hook exits 2 and stderr contains `src/cfg.txt` and `AWS access key id` but not the key

#### Scenario: Token kinds
- **WHEN** outbound content holds a GitHub, GitLab, npm, Slack, Stripe live, Google API, or `sk-` key, or a PEM private key
- **THEN** the hook blocks naming the kind

#### Scenario: Added then removed
- **WHEN** one outbound commit adds a token and a later outbound commit deletes it
- **THEN** the hook blocks

## ADDED Requirements

### Requirement: A private-key header counts only with a body
The guard SHALL treat a private-key header as a secret only when key material follows it: an unbroken run of at least 40 base64 characters, within 600 characters and before the next `BEGIN` or `END` line. When the scan stopped at its finding cap, a header alone SHALL still block, since the rest was not read. The first line of an unencrypted private key SHALL also count with no header beside it, since a push can add it under a header already there. A body labelled `TESTING KEY` MUST NOT count.

#### Scenario: Placeholder replaced by a real key
- **WHEN** a pushed file holds a private-key header with placeholder text, and an outbound commit replaces only that text with a real key body
- **THEN** the hook blocks

#### Scenario: Search pattern
- **WHEN** an outbound commit adds a script that greps for `-----BEGIN RSA PRIVATE KEY-----` and holds no key body
- **THEN** the hook allows

#### Scenario: Real key
- **WHEN** an outbound commit adds a private key, plain, encrypted, indented, or as one line with `\n` escapes
- **THEN** the hook exits 2
