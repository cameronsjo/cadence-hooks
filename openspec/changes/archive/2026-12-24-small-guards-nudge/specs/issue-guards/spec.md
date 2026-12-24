## RENAMED Requirements

- FROM: `### Requirement: HELD issues stay open`
- TO: `### Requirement: Closing a HELD issue nudges`
- FROM: `### Requirement: HELD matching errs toward blocking`
- TO: `### Requirement: HELD matching errs toward nudging`

## MODIFIED Requirements

### Requirement: Unreadable label value
`guard-critical-grade` SHALL block only on a label it reads literally. A label value the shell computes (`$X`, `$(...)`, backticks) or a `gh api` label body it cannot read (`--input -`, a missing file, a file that is not JSON) MUST be allowed. A JSON body SHALL be judged by its `labels` entries only. A literal Critical label beside a computed one MUST still block.

#### Scenario: Computed label
- **WHEN** the command is `gh issue edit 12 --add-label "impact:crit$X"`
- **THEN** the hook exits 0 with no output

#### Scenario: Critical label named only in the issue text
- **WHEN** the command is `gh api repos/o/r/issues --input b.json` and the file holds `{"body":"not impact:critical","labels":["bug"]}`
- **THEN** the hook exits 0 with no output

#### Scenario: Literal label beside a computed one
- **WHEN** the command is `gh issue edit 12 --add-label "$X,impact:critical"`
- **THEN** the hook exits 2

### Requirement: Closing a HELD issue nudges
`guard-held-close` (PreToolUse, Bash) SHALL nudge, never block, on a `gh issue close` when an issue it could name is on the HELD ledger, naming the issue and the `gh issue reopen` that undoes the close. The ledger is whitespace-separated `owner/repo#N` entries from `CADENCE_DRAIN_HELD` when non-empty, else the `--ledger <path>` file (`#` lines are comments). No ledger, or no valid entry, SHALL be silent.

#### Scenario: Held issue closed by repo flag
- **WHEN** the ledger holds `cameronsjo/cadence-ecosystem#354` and the command is `gh issue close 354 -R cameronsjo/cadence-ecosystem`
- **THEN** the hook exits 0 with a nudge naming `cameronsjo/cadence-ecosystem#354` and `gh issue reopen 354 -R cameronsjo/cadence-ecosystem`

#### Scenario: Ordinary close
- **WHEN** the ledger holds `cameronsjo/cadence#107` and the command is `gh issue close 108 -R cameronsjo/cadence`
- **THEN** the hook allows

#### Scenario: No ledger
- **WHEN** `CADENCE_DRAIN_HELD` is unset and no `--ledger` file is configured or readable
- **THEN** every `gh issue close` is allowed silently

### Requirement: HELD matching errs toward nudging
`guard-held-close` SHALL treat every issue-shaped operand (`N`, `#N`, an issue URL) as a candidate, flag values included. A number SHALL match against each `-R`/`--repo`/`GH_REPO=` value, else every remote of the checkout the close runs in, and against every ledger entry when no repository can be read. A non-literal selector (`$n`) SHALL search the whole command for a held number. The same number in an unheld repository SHALL be allowed. Closes across over 16 directories SHALL nudge.

#### Scenario: Loop over a held number
- **WHEN** the ledger holds `cameronsjo/cadence#107`, the checkout's remote is `cameronsjo/cadence`, and the command is `for n in 12 107; do gh issue close "$n"; done`
- **THEN** the hook exits 0 with a nudge naming `cameronsjo/cadence#107`

#### Scenario: Flag value that is a held number
- **WHEN** the ledger holds `cameronsjo/cadence#107`, the checkout's remote is `cameronsjo/cadence`, and the command is `gh issue close 12 --comment 107`
- **THEN** the hook exits 0 with a nudge naming `cameronsjo/cadence#107`

#### Scenario: Same number elsewhere
- **WHEN** the ledger holds `cameronsjo/cadence#107` and the command is `gh issue close 107 -R cameronsjo/forgectl`
- **THEN** the hook allows

## REMOVED Requirements

### Requirement: Confirmed HELD close
**Reason**: `guard-held-close` nudges, so there is no block for a retry to confirm (cameronsjo/cadence-hooks#1638).
**Migration**: None. "Closing a HELD issue nudges" replaces it.
