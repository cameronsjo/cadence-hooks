## MODIFIED Requirements

### Requirement: Session-start enforcement report
`cadence-hooks guardrails enforcement-status` SHALL run at SessionStart, MUST NOT block, and neither switch can silence it. It SHALL nudge with a report prefixed `[cadence-hooks enforcement-status]` when `CADENCE_BYPASS=1` is set, when `CADENCE_DISABLE` names a protected guard, or when an armed allow-switch is non-empty, and SHALL stay silent otherwise. It MUST print the `CADENCE_DISABLE` value only when it is a plain hook-name list of at most 120 characters, else `(value withheld)`.

#### Scenario: Bypass is reported
- **WHEN** a session starts with `CADENCE_BYPASS=1`
- **THEN** the context names every protected guard as switched off and says to check `.claude/settings.json`

#### Scenario: Armed allow-switches
- **WHEN** any of `CADENCE_ALLOW_SENSITIVE_TERMS`, `CADENCE_ALLOW_SECRET_OUTPUT`, `CADENCE_ALLOW_MAIN`, `CADENCE_NO_ENFORCE_WORKTREE`, `CADENCE_BYPASS`, `CADENCE_DISABLE`, `CADENCE_MARKER_DIR` or `CADENCE_METRICS_DIR` is non-empty
- **THEN** one line names each armed switch, except an acknowledged `CADENCE_ALLOW_MAIN`

#### Scenario: Normal session
- **WHEN** a session starts with no `CADENCE_*` switch set, outside a cloud session
- **THEN** it exits 0 with no output

## ADDED Requirements

### Requirement: Acknowledged allow-main switch
`enforcement-status` SHALL leave `CADENCE_ALLOW_MAIN` out of the armed-switch line when `.config/cadence/acknowledged-switches`, under the home the account database names, has the line `<absolute path> CADENCE_ALLOW_MAIN` and that path equals the payload's `cwd` after symlinks are resolved. Blank lines and `#` comments are ignored. No environment variable, `HOME` and `CLAUDE_PROJECT_DIR` included, SHALL move the file or name the folder. Every other switch MUST always be reported.

#### Scenario: Acknowledged folder
- **WHEN** the file lists `/p/notes` and a session starts in `/p/notes` with only `CADENCE_ALLOW_MAIN` set
- **THEN** it exits 0 with no output

#### Scenario: Any other folder
- **WHEN** the file lists `/p/notes` and a session with `CADENCE_ALLOW_MAIN` set starts in another repository, in `/p/notes/sub`, in a linked worktree of `/p/notes`, or with no `cwd`
- **THEN** the armed-switch line names `CADENCE_ALLOW_MAIN`

#### Scenario: Another switch in the acknowledged folder
- **WHEN** a session starts in `/p/notes` with `CADENCE_ALLOW_MAIN` and `CADENCE_BYPASS=1` set
- **THEN** the bypass report and an armed-switch line naming `CADENCE_BYPASS` both show

#### Scenario: Repository redirects the home
- **WHEN** a repository's settings set `HOME` to a folder that holds its own `.config/cadence/acknowledged-switches`
- **THEN** that file is not read, and the armed-switch line names `CADENCE_ALLOW_MAIN`

### Requirement: Untrusted acknowledgement file
An acknowledgement file SHALL acknowledge nothing when it is missing, a symlink, not a regular file, unreadable, over 64 KiB, not UTF-8, owned by another user, writable by group or others, or has any line that is not a comment, blank, or an absolute path with no `.`, `..` or trailing slash followed by `CADENCE_ALLOW_MAIN`. On a platform with no unix owner and mode it MUST acknowledge nothing.

#### Scenario: Group-writable file
- **WHEN** the file lists the session's folder and has mode `0660`
- **THEN** the armed-switch line names `CADENCE_ALLOW_MAIN`

#### Scenario: Entry for another switch
- **WHEN** the file lists the session's folder correctly and has a second line `/p/notes CADENCE_BYPASS`
- **THEN** the whole file is refused, and the armed-switch line names `CADENCE_ALLOW_MAIN`
