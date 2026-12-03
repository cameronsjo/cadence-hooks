## MODIFIED Requirements

### Requirement: Identity scan of file writes
On Write and Edit calls, `redact-external-content` SHALL run the identity tier only, over introduced text, blocking only on occurrences beyond those already in the edit's `old_string`. It MUST skip a code or config file proven local (a home dotfile, `~/.ssh/config`, `~/.config`, `~/.local`, `~/.cache` or a temp dir, outside any repo, sync tree or remote mount). A prose draft MUST still be scanned.

#### Scenario: Prose draft in a temp directory
- **WHEN** a Write to `/tmp/pr-body.md` introduces an identity term
- **THEN** the hook exits 2

#### Scenario: Term carried through an edit
- **WHEN** an Edit's `old_string` holds an identity term once and its `new_string` holds it once
- **THEN** the hook exits 0

## ADDED Requirements

### Requirement: Agent edits to the term source block
A Write or Edit to the term source by its literal path MUST block (exit 2) whatever the tier's state, with a message naming the operator's terminal and the `~` form of the path. When the term source exists, a path that resolves to it through symlinks MUST block too. A non-literal spelling of a term source that does not exist yet is not recognised: the check cannot resolve it, so it does not block. The block MUST apply before the local-config exemption.

#### Scenario: Agent edit to the term source
- **WHEN** a Write to the term source adds an allow entry
- **THEN** the hook exits 2 and the message names the operator's own terminal

#### Scenario: A file next to the term source
- **WHEN** a Write to `redaction.toml.bak` beside the term source carries the same content
- **THEN** the hook exits 0

#### Scenario: First write through a symlinked spelling
- **WHEN** the term source does not exist and a Write names it through a symlinked parent directory
- **THEN** the hook does not block on the term-source check
