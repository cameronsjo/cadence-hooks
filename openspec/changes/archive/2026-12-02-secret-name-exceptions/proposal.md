## Why

`prevent-secret-push` blocks every push that adds or edits a secret-named file, including a `<stem>.env` file that holds only pins or digests. The only escape is `CADENCE_ALLOW_SECRET_PUSH`, which drops the whole guard for the repository (cameronsjo/cadence-hooks#1801).

## What Changes

- A repository can list exact repo-relative paths in `.cadence/secret-name-exceptions`, read from the tree of the commit that carries the file. A listed path skips only the name check; its content is still scanned.
- Only a `<stem>.env` name whose stem names no secret can be listed. Canonical dotenv files, key material and credential stores cannot be listed.
- A listed name whose stem is only an environment (`production.env`, `dev.env`), or whose entry no remote has yet, asks the operator instead of going ahead.
- In a content-exempt repository the list is ignored.

## Impact

- `crates/cadence/src/prevent_secret_push.rs`, `CHANGELOG.md`.
- A push with no blocked listable name does no extra work.
