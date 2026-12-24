## ADDED Requirements

### Requirement: gh write in a subshell
`guard-gh-write` and `inject-gh-write-context` SHALL read a `gh` write directly after a subshell's opening parenthesis, `(gh …)`, as they read it after a blank, also behind `do`, `then`, `else`, `elif`, `while`, `until`, `if`, `!`, `time` or `{`, and SHALL NOT read the closing parenthesis as part of its last word.

#### Scenario: Unowned write glued to the paren
- **WHEN** the command is `(gh issue create -R evil/x --title t)`
- **THEN** `guard-gh-write` exits 2 naming `evil/x`

#### Scenario: Owned write glued to the paren
- **WHEN** the command is `(gh pr merge 5 -R cameronsjo/x)`, with or without a redirect such as `2>&1` after it, and only the repository `cameronsjo/x` is allowed
- **THEN** `guard-gh-write` allows

### Requirement: GH_REPO exported inside a child shell
`guard-gh-write` SHALL apply a literal `export GH_REPO=` in the script of a shell wrapper (`bash -c '…'`, `sh -c '…'`) to the later `gh` writes in that same script, beside the checkout. It MUST NOT apply it to a command after the wrapper. When the whole command is one single-quoted `bash -c` or `sh -c` script that is the export followed only by plain `gh` commands, the checkout SHALL NOT be judged, as when that script is typed.

#### Scenario: Export and write in one child shell
- **WHEN** the command is `bash -c 'export GH_REPO=evil/x; gh issue comment 1 --body hi'`, in a checkout of `cameronsjo/tool`
- **THEN** the hook exits 2 naming `evil/x`

#### Scenario: Owned export over an unowned checkout
- **WHEN** the command is `bash -c 'export GH_REPO=cameronsjo/x; gh pr merge 5'`, in a checkout whose `github` or `origin` remote is `evil/x`
- **THEN** the hook allows

#### Scenario: Export in a subshell
- **WHEN** the command is `(export GH_REPO=evil/x; gh pr merge 5)`, in a checkout of `cameronsjo/tool`
- **THEN** the hook allows, an accepted gap: an `export` in a parenthesized group is not read

### Requirement: Remote named github
In a checkout with no `upstream` remote, `guard-gh-write` SHALL judge an untargeted write on a remote named `github` as well as on `origin`, because gh ranks its remotes `upstream`, `github`, `origin`. The write MUST be owned on both, and a block SHALL name each remote. When git config has a `remote.<name>.gh-resolved` value (`gh repo set-default`) and `github`'s is not `base`, the `github` remote SHALL NOT be judged.

#### Scenario: Unowned github remote beside an owned origin
- **WHEN** the command is `gh issue create --title t`, in a checkout whose `origin` is `cameronsjo/x` and whose `github` remote is `evil/x`
- **THEN** the hook exits 2 naming both remotes and offering `-R cameronsjo/x` for `origin`

#### Scenario: Default repository set to origin
- **WHEN** the same command runs after `gh repo set-default` picked `origin`
- **THEN** the hook allows
