## ADDED Requirements

### Requirement: Run, cache, revert and unarchive writes
`guard-gh-write` SHALL treat `gh run delete`, `cancel` and `rerun`, `gh cache delete` and `gh pr revert` as writes, judged on the same targets as every other `-R` write. It SHALL treat `gh repo unarchive` as a write, judged on its argument, a URL included, or on the checkout when it has none. A bare name, which gh takes as a repo of the logged-in user, and an argument it cannot read MUST be allowed. With `--help` or `-h`, none of these six is a write.

#### Scenario: Run, cache and revert writes on an unowned repo
- **WHEN** the command is `gh run delete 1`, `gh run cancel 1`, `gh run rerun 1`, `gh cache delete --all` or `gh pr revert 1`, with `-R evil/x`
- **THEN** the hook exits 2 naming `evil/x`, and the fix names the allowed owner with `<repo>`, never the target's own name

#### Scenario: The same writes on an owned repo
- **WHEN** one of those commands has `-R cameronsjo/tool`, a no-value flag (`--force`, `--failed`) or an attached value (`-j7`) before it included, in a checkout of `evil/up`, or runs with no `-R` in a checkout of `cameronsjo/tool`
- **THEN** the hook allows

#### Scenario: Unarchive on an unowned repo
- **WHEN** the command is `gh repo unarchive evil/x --yes`
- **THEN** the hook exits 2, and the fix is `gh repo unarchive cameronsjo/<repo>`, because the verb has no `-R` flag

#### Scenario: Unarchive of an owned URL or a bare name
- **WHEN** the command is `gh repo unarchive https://github.com/cameronsjo/x --yes` or `gh repo unarchive x --yes`, in a checkout of `evil/up`
- **THEN** the hook allows

### Requirement: gh writes left out of the write set
`guard-gh-write` MUST allow, as an accepted gap, the gh writes outside its write set, whatever their target: `gh repo sync`, `gh pr update-branch`, `gh issue pin`, `unpin` and `develop`, and `gh discussion create`, `edit` and `comment`.

#### Scenario: Issue pin on an unowned repo
- **WHEN** the command is `gh issue pin 1 -R evil/x`
- **THEN** the hook allows

## REMOVED Requirements

### Requirement: gh writes the guard does not judge
**Reason**: Six of the listed verbs are now judged, its scenario's `gh run rerun` included.
**Migration**: None. The remaining gaps are under "gh writes left out of the write set".
