## Why

Four feedback issues in 30 days (#1905, #1790, #1849, #1436) report `prevent-secret-leaks` blocking a `<stem>.env` file that holds only public values (chart versions, image digests) by name alone. ADR-0046 rule 5 says a guard with two false-block reports in 30 days loses the leg that misfires until it is redesigned. `prevent-secret-push` already honors a reviewed list, `.cadence/secret-name-exceptions`; the read guard ignores it, so a listed file still could not be read or grepped.

## What Changes

- `prevent-secret-leaks` (Read, Grep and Bash reads) allows a secret-named file when all hold: the name is one the push guard can list (a `<stem>.env` whose stem names no secret), the stem is not only an environment name (`production.env` keeps blocking), the file's canonical path is inside its git checkout, the list on the remote-tracking default branch (the first of `refs/remotes/origin/HEAD`, `…/main`, `…/master` that exists, spelled in full so a local branch named `origin/main` cannot stand in) names its repo-relative path, and the file matches that branch's blob, line endings aside. A read therefore shows only what is already published; a local edit blocks until it is pushed.
- An entry only in the working tree or an unpushed commit spares nothing. The push that publishes it already asks the operator.
- A relative Bash operand after a `cd` in the same command, or a read in a command another segment of which could rewrite the file, keeps blocking (#308, the `.envrc` carve-out's rule).
- The name judged is the link target's, so a `pins.env` link to `production.env` keeps blocking.
- The block message for a name the list could spare names the list.
- The list rules move from `prevent_secret_push.rs` into a shared `secret_name_exceptions` module; push behavior is unchanged.
- ADD "Reads honor the published exceptions list" to `secret-reads`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-reads`: one requirement added.

## Impact

- A blocked read of a listable name now costs up to five bounded git calls (three in the usual case: `rev-parse`, then `cat-file` for the list and the file). Other reads pay nothing.
- `prevent-secret-writes` (Edit) is unchanged and is a separate change.
- Untracked scratch files (#1849's `context.env`) are not covered: no published list names them.
