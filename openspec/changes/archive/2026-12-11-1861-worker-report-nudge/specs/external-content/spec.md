## MODIFIED Requirements

### Requirement: Identity scan of file writes
On Write and Edit calls, `redact-external-content` SHALL run the identity tier only, over introduced text, blocking only on occurrences beyond those already in the edit's `old_string`. It MUST skip a code or config file proven local (a home dotfile, `~/.ssh/config`, `~/.config`, `~/.local`, `~/.cache` or a temp dir, outside any repo, sync tree or remote mount). A prose draft MUST still be scanned; a worker report nudges instead.

#### Scenario: Prose draft in a temp directory
- **WHEN** a Write to `/tmp/pr-body.md` introduces an identity term
- **THEN** the hook exits 2

#### Scenario: Worker report in its temp directory
- **WHEN** a Write to `<system temp root>/herdr-worker-<name>.<rand>/report.md` introduces an identity term
- **THEN** the hook exits 0 with a nudge

#### Scenario: Term carried through an edit
- **WHEN** an Edit's `old_string` holds an identity term once and its `new_string` holds it once
- **THEN** the hook exits 0

## ADDED Requirements

### Requirement: Worker reports nudge on identity hits
A worker report SHALL be a file whose name matches `^report(-[A-Za-z0-9._-]{1,64})?\.md$`, provably local, whose resolved path sits directly in a directory named `herdr-worker-<suffix>` that sits directly in a system temp root (`/tmp`, `/private/tmp`, or on macOS `/var/folders/<a>/<b>/T`). A prose draft of any other name in such a directory, briefs included, MUST still block. `CADENCE_ALLOW_SENSITIVE_TERMS` MUST take precedence over this nudge.

#### Scenario: Worker report nudge
- **WHEN** a Write to `<system temp root>/herdr-worker-<name>.<rand>/report.md` introduces an identity term
- **THEN** the hook exits 0 with a nudge naming the term, saying the write was not blocked, and saying to post the file only by passing its own path to `--body-file`, which is scanned at post time when under 1 MiB

#### Scenario: Brief or other file in a worker directory
- **WHEN** a Write to `brief.md` or `pr-body.md` in a `herdr-worker-*` directory introduces an identity term
- **THEN** the hook exits 2

#### Scenario: Worker directory below the temp root
- **WHEN** a Write to `/tmp/a/herdr-worker-x.B/report.md` introduces an identity term
- **THEN** the hook exits 2

#### Scenario: Bypass switch on a worker report
- **WHEN** `CADENCE_ALLOW_SENSITIVE_TERMS=1` is set and a Write to a worker report introduces an identity term
- **THEN** the hook exits 0 with the bypass switch's message and bypass row

### Requirement: Worker-report nudges are audited
Each worker-report nudge SHALL record a bypass row with kind `worker_scratch` and mechanism `worker-scratch`, carrying the matched term ids and hit count. The row MUST NOT carry the matched text or a path.

#### Scenario: Worker-report bypass row
- **WHEN** a Write to a worker report introduces one identity term once
- **THEN** a `bypasses.jsonl` row is written with mechanism `worker-scratch` and reason `terms: <id>; count: 1`

### Requirement: A block inside a work tree names the operator's path allow
When the identity tier blocks a Write or Edit to a file inside a version-controlled work tree, the message SHALL add a line saying the operator can allow a never-published repo with a `path` entry in the term source, and that agents cannot edit that file.

#### Scenario: Block inside a work tree
- **WHEN** a Write to a file inside a git work tree introduces an identity term
- **THEN** the hook exits 2 and the message names the term source's `path` allow
