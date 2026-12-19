## Why

Four feedback issues in 30 days (#1905, #1790, #1849, #1436) report `prevent-secret-leaks` blocking a `<stem>.env` file that holds only public values (chart versions, image digests) by name alone. ADR-0046 rule 5 says a guard with two false-block reports in 30 days loses the leg that misfires until it is redesigned. `prevent-secret-push` already honors a reviewed list, `.cadence/secret-name-exceptions`; the read guard ignores it, so a listed file still could not be read or grepped.

## What Changes

- `prevent-secret-leaks` (Read, Grep and Bash reads) allows a secret-named file when all hold: the name is one the push guard can list (a `<stem>.env` whose stem names no secret), the stem is not only an environment name (`production.env` keeps blocking), the file's canonical path is inside its git checkout, the list on the remote default branch (`origin/HEAD`, then `origin/main`, `origin/master`) names its repo-relative path, and its current content holds no secret value the push scan flags.
- An entry only in the working tree or an unpushed commit spares nothing. The push that publishes it already asks the operator.
- A relative Bash operand after a `cd` in the same command is not resolved and keeps blocking (#308).
- The block message for a name the list could spare names the list.
- The list rules move from `prevent_secret_push.rs` into a shared `secret_name_exceptions` module; push behavior is unchanged.
- ADD "Reads honor the published exceptions list" to `secret-reads`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-reads`: one requirement added.

## Impact

- A blocked read of a listable name now costs one bounded `git cat-file` and one capped file read. Other reads pay nothing.
- `prevent-secret-writes` (Edit) is unchanged and is a separate change.
- Untracked scratch files (#1849's `context.env`) are not covered: no published list names them.
