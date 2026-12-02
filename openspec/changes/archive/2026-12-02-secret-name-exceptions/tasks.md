## 1. Committed exceptions list

- [x] 1.1 Parse `.cadence/secret-name-exceptions` as literal paths, dropping absolute, `..`, backslash and glob entries
- [x] 1.2 Read each list from the carrying commit's tree, only when a name check would block
- [x] 1.3 Limit listable names to `<stem>.env` stems that name no secret
- [x] 1.4 Ask, never allow silently, for a listed bare environment stem, with asks kept out of the hit cap
- [x] 1.5 Tests for each, with a staged break per guard
- [x] 1.6 Ask for a listed path whose entry is in no boundary commit's list, so an entry the push adds is confirmed
