## MODIFIED Requirements

### Requirement: Protected branches
`git-safety` SHALL treat `main` and `master` as protected and block: a force push naming a protected destination; a `+` refspec to a protected branch; a force push of bare `HEAD` while on a protected branch; deleting a protected branch by `git push --delete`, a `:main` refspec, `git branch -d`/`-D` or `git update-ref -d`; and repointing a protected ref with `git update-ref`. A `git rebase` naming a protected branch MUST NOT block.

#### Scenario: Force push to main
- **WHEN** a Bash command is `git push --force origin main`
- **THEN** the hook exits 2 naming a force push to a protected branch

#### Scenario: Restacking onto main
- **WHEN** a Bash command is `git rebase --onto main old-base feature`
- **THEN** the command is not blocked

#### Scenario: Force push of the rebased branch
- **WHEN** a Bash command is `git rebase main && git push --force origin main`
- **THEN** the hook exits 2 naming a force push to a protected branch

#### Scenario: Force push of HEAD where git cannot name the branch
- **WHEN** a Bash command is `git push --force origin HEAD` and git cannot name the current branch (not a repository, a detached `HEAD`, or past the 16-directory lookup cap)
- **THEN** the command is not blocked
