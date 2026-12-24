## Why

A reviewed pins file such as `deploy/pins.env` can be pushed and read once `.cadence/secret-name-exceptions` lists it, but `prevent-secret-writes` still blocks every edit by name (#1905, #1436). A routine version bump needs a person.

## What Changes

- `prevent-secret-writes` (Write, Edit and Bash) allows a write to a file the published list names, by the same entry rules as reads.
- The file does not have to match its pushed copy, or a second edit would block until the first was pushed.
- A Bash segment that also names another secret file keeps blocking, so `cp .env deploy/pins.env` cannot move a secret into a file a push publishes. The live-secret scan of Write and Edit content still runs first.
- The block message for a name the list could spare names the list.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-writes`: one requirement added.

## Impact

- A blocked write of a listable name costs up to four bounded git calls. Other writes pay nothing.
- After an edit, reading the file back blocks until the edit is pushed (`secret-reads`).
