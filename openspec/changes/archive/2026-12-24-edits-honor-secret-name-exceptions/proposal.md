## Why

A reviewed pins file such as `deploy/pins.env` can be pushed and read once `.cadence/secret-name-exceptions` lists it, but `prevent-secret-writes` still blocks every edit by name (#1905, #1436). A routine version bump needs a person.

## What Changes

- `prevent-secret-writes` (Write, Edit and Bash) allows a write to a file the published list names, by the same entry rules as reads.
- The file does not have to match its pushed copy, or a second edit would block until the first was pushed.
- In Bash only plain edits pass: `echo`, `printf`, `cat`, `tee`, `sed`, `perl` and `cp`. `find` (its `-name` also matches unlisted files), `git` (`-C` moves its operands), deletes, moves and programs whose output the command does not show (`sops -d`) keep blocking.
- New text that holds a live credential, a URL login or a secret-named setting (`DB_PASSWORD=`) keeps blocking, and so does a segment naming another secret file (`cp .env deploy/pins.env`). The push scan knows only token shapes, so a password would go out with the next push.
- The block message for a name the list could spare names the list.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-writes`: two requirements added.

## Impact

- A blocked write of a listable name costs up to four bounded git calls. Other writes pay nothing.
- After an edit, reading the file back blocks until the edit is pushed (`secret-reads`).
