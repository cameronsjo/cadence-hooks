## ADDED Requirements

### Requirement: Desk watch reminder
`session nudge-desk-watch` SHALL, on UserPromptSubmit, read main-thread Bash calls and their output in the transcript tail and nudge once per session for each queued desk item no later watch covers: a `desk add FILE` by its printed `NN-<stem>` name (covered by `desk watch NAME`), a `desk ask` by its printed `ask-…` id (covered by `desk watch --responses <id>`). It MUST NOT block.

#### Scenario: Add with no watch
- **WHEN** the previous turn ran `forgectl desk add ./fix.sh --what a --why b`, which printed `name=17-fix`, and no watch followed
- **THEN** the hook nudges naming `forgectl desk watch 17-fix`, and does not name `17-fix` again that session

#### Scenario: Add then watch
- **WHEN** a later call ran `forgectl desk watch --deadline 540 17-fix`
- **THEN** the hook exits 0 with no message and writes no state

#### Scenario: Watch for a different name
- **WHEN** a later call ran `forgectl desk watch 18-other`
- **THEN** the hook nudges naming `17-fix`

#### Scenario: Ask with no watch
- **WHEN** the turn ran `forgectl desk ask --title "Go?"`, which printed `ask-1a2b3c4d`, and no `desk watch --responses ask-1a2b3c4d` followed
- **THEN** the hook nudges naming `forgectl desk watch --responses ask-1a2b3c4d`

#### Scenario: No forgectl
- **WHEN** the transcript tail holds no `forgectl desk` call
- **THEN** the hook exits 0 with no message and reads no state file

### Requirement: Desk watch reminder reads only what forgectl printed
`session nudge-desk-watch` SHALL NOT read a value-taking flag's value (such as `--deadline`, `--skip` or `--title`) as a name, SHALL NOT let `desk watch --responses` cover a script, and SHALL NOT track an ask with an unreadable id or `--notify`. When an add's output is unread, a watch named the stem or ending in `-<stem>` covers it.

#### Scenario: Responses watch and a script
- **WHEN** the turn ran a `desk add` and then `forgectl desk watch --responses`
- **THEN** the hook nudges for the script

#### Scenario: Self-notifying ask
- **WHEN** the turn ran `forgectl desk ask --title "Go?" --notify self` or `--notify "$HC_TERMINAL_ID"`
- **THEN** the hook tracks nothing for that ask

### Requirement: Desk watch reminder fails open
`session nudge-desk-watch` SHALL NOT block when its state file cannot be read or written, and SHALL NOT track a name outside `[A-Za-z0-9._:@+-]`, starting with `-`, or longer than 64 characters.

#### Scenario: Unreadable state never blocks
- **WHEN** the state path is a directory
- **THEN** the hook exits 0 with a nudge or nothing

#### Scenario: Unreadable file operand
- **WHEN** the turn ran `forgectl desk add "$FILE"` and its output printed no name
- **THEN** the hook tracks nothing for that call

#### Scenario: Failed add
- **WHEN** the turn ran `forgectl desk add ./fix.sh --why y`, whose result is an error (exit 2) and printed no name
- **THEN** the hook tracks nothing for that call

#### Scenario: Unreadable watch operand
- **WHEN** the turn ran a `desk add` that printed `name=17-fix` and then `forgectl desk watch "$name"`
- **THEN** the hook exits 0 with no message

#### Scenario: Bare watch
- **WHEN** the turn ran a `desk add` that printed `name=17-fix` and then `forgectl desk watch` with no name and no `--responses` (forgectl's usage error)
- **THEN** the hook nudges naming `17-fix`
