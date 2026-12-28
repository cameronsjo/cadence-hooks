## Why

A reviewed pins file such as `deploy/pins.env` can be pushed and read once `.cadence/secret-name-exceptions` lists it, but `prevent-secret-writes` still blocks every edit by name (#1905, #1436). A routine version bump needs a person.

## What Changes

- The Write and Edit tools may change a file the published list names, by the same entry rules as reads.
- The file does not have to match its pushed copy, or a second edit would block until the first was pushed.
- Every Bash write keeps blocking. A command often does not show the new text (`sops -d s.yaml | tee`, a loop, `cp`), and two reviews kept finding forms that a list of allowed commands missed.
- A changed line that holds a live credential, a URL login or a secret-named setting (`DB_PASSWORD=`) keeps blocking. The push scan knows only token shapes, so a password would go out with the next push.
- The block message for a name the list could spare names the list.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-writes`: two requirements added.

## Impact

- A blocked write of a listable name costs up to four bounded git calls. Other writes pay nothing.
- After an edit, reading the file back blocks until the edit is pushed (`secret-reads`).
